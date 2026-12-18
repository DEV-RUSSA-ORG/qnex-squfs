// SPDX-License-Identifier: GPL-3.0
#include "squfs_rest.h"

#include "squfs01.h"
#include "squfs_crypto.h"
#include "squfs_cas.h"
#include "squfs_fs.h"
#include "squfs_image.h"
#include "squfs_llm.h"
#include "squfs_mtele.h"
#include "squfs_probe.h"
#include "squfs_rep.h"
#include "squfs_verify.h"
#include "squfs_wal.h"

#include <algorithm>
#include <cerrno>
#include <cctype>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace squfs {

namespace {

// ---------------------------------------------------------------- JSON ---
// Minimal JSON (requests are objects; responses are built with the quote
// helper). Recursive-descent parser, no dependencies.

struct JVal {
    enum Type { Null, Bool, Num, Str, Arr, Obj } type = Null;
    bool boolean = false;
    double num = 0;
    std::string str;
    std::vector<JVal> arr;
    std::map<std::string, JVal> obj;

    const JVal* get(const std::string& k) const {
        if (type != Obj) return nullptr;
        auto it = obj.find(k);
        return it == obj.end() ? nullptr : &it->second;
    }
    bool as_u64(uint64_t& out) const {
        if (type != Num || num < 0) return false;
        out = static_cast<uint64_t>(num);
        return true;
    }
    bool as_str(std::string& out) const {
        if (type != Str) return false;
        out = str;
        return true;
    }
};

const char* jskip_ws(const char* p, const char* end) {
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) ++p;
    return p;
}

bool jparse_val(const char*& p, const char* end, JVal& out, std::string& err);

bool jfail(std::string& err, const char* what) {
    err = what;
    return false;
}

bool jparse_str(const char*& p, const char* end, std::string& out, std::string& err) {
    ++p; // opening quote
    out.clear();
    while (p < end) {
        char c = *p;
        if (c == '"') { ++p; return true; }
        if (c == '\\') {
            if (p + 1 >= end) return jfail(err, "bad escape");
            char e = p[1];
            p += 2;
            switch (e) {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'u': {
                    if (p + 4 > end) return jfail(err, "bad \\u escape");
                    unsigned cp = 0;
                    for (int i = 0; i < 4; ++i) {
                        char h = p[i];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= unsigned(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= unsigned(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= unsigned(h - 'A' + 10);
                        else return jfail(err, "bad hex in \\u escape");
                    }
                    p += 4;
                    if (cp < 0x80) {
                        out += static_cast<char>(cp);
                    } else if (cp < 0x800) {
                        out += static_cast<char>(0xC0 | (cp >> 6));
                        out += static_cast<char>(0x80 | (cp & 0x3F));
                    } else {
                        out += static_cast<char>(0xE0 | (cp >> 12));
                        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
                        out += static_cast<char>(0x80 | (cp & 0x3F));
                    }
                    break;
                }
                default: return jfail(err, "unknown escape");
            }
            continue;
        }
        out += c;
        ++p;
    }
    return jfail(err, "unterminated string");
}

bool jparse_val(const char*& p, const char* end, JVal& out, std::string& err) {
    p = jskip_ws(p, end);
    if (p >= end) return jfail(err, "unexpected end");
    char c = *p;
    if (c == '{') {
        out.type = JVal::Obj;
        ++p;
        p = jskip_ws(p, end);
        if (p < end && *p == '}') { ++p; return true; }
        for (;;) {
            p = jskip_ws(p, end);
            if (p >= end || *p != '"') return jfail(err, "expected object key");
            std::string key;
            if (!jparse_str(p, end, key, err)) return false;
            p = jskip_ws(p, end);
            if (p >= end || *p != ':') return jfail(err, "expected ':'");
            ++p;
            JVal v;
            if (!jparse_val(p, end, v, err)) return false;
            out.obj[std::move(key)] = std::move(v);
            p = jskip_ws(p, end);
            if (p < end && *p == ',') { ++p; continue; }
            if (p < end && *p == '}') { ++p; return true; }
            return jfail(err, "expected ',' or '}'");
        }
    }
    if (c == '[') {
        out.type = JVal::Arr;
        ++p;
        p = jskip_ws(p, end);
        if (p < end && *p == ']') { ++p; return true; }
        for (;;) {
            JVal v;
            if (!jparse_val(p, end, v, err)) return false;
            out.arr.push_back(std::move(v));
            p = jskip_ws(p, end);
            if (p < end && *p == ',') { ++p; continue; }
            if (p < end && *p == ']') { ++p; return true; }
            return jfail(err, "expected ',' or ']'");
        }
    }
    if (c == '"') {
        out.type = JVal::Str;
        return jparse_str(p, end, out.str, err);
    }
    if (c == 't') {
        if (end - p >= 4 && std::memcmp(p, "true", 4) == 0) {
            p += 4; out.type = JVal::Bool; out.boolean = true; return true;
        }
        return jfail(err, "bad literal");
    }
    if (c == 'f') {
        if (end - p >= 5 && std::memcmp(p, "false", 5) == 0) {
            p += 5; out.type = JVal::Bool; out.boolean = false; return true;
        }
        return jfail(err, "bad literal");
    }
    if (c == 'n') {
        if (end - p >= 4 && std::memcmp(p, "null", 4) == 0) {
            p += 4; out.type = JVal::Null; return true;
        }
        return jfail(err, "bad literal");
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        char* nend = nullptr;
        out.num = std::strtod(p, &nend);
        if (nend == p || nend > end) return jfail(err, "bad number");
        p = nend;
        out.type = JVal::Num;
        return true;
    }
    return jfail(err, "unexpected character");
}

bool jparse(const std::string& text, JVal& out, std::string& err) {
    const char* p = text.data();
    const char* end = p + text.size();
    if (!jparse_val(p, end, out, err)) return false;
    p = jskip_ws(p, end);
    if (p != end) return jfail(err, "trailing data");
    return true;
}

std::string jquote(const std::string& s) {
    std::string out = "\"";
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char b[8];
                    std::snprintf(b, sizeof(b), "\\u%04x", c);
                    out += b;
                } else {
                    out += c;
                }
        }
    }
    out += '"';
    return out;
}

// ------------------------------------------------------------ base64 ---

const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string b64_encode(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = uint32_t(data[i]) << 16;
        if (i + 1 < len) v |= uint32_t(data[i + 1]) << 8;
        if (i + 2 < len) v |= uint32_t(data[i + 2]);
        out += kB64[(v >> 18) & 63];
        out += kB64[(v >> 12) & 63];
        out += (i + 1 < len) ? kB64[(v >> 6) & 63] : '=';
        out += (i + 2 < len) ? kB64[v & 63] : '=';
    }
    return out;
}

int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool b64_decode(const std::string& s, std::vector<uint8_t>& out) {
    if (s.size() % 4 != 0) return false;
    out.clear();
    out.reserve(s.size() / 4 * 3);
    for (size_t i = 0; i < s.size(); i += 4) {
        int a = b64_val(s[i]);
        int b = b64_val(s[i + 1]);
        int c = s[i + 2] == '=' ? 0 : b64_val(s[i + 2]);
        int d = s[i + 3] == '=' ? 0 : b64_val(s[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return false;
        uint32_t v = (uint32_t(a) << 18) | (uint32_t(b) << 12) | (uint32_t(c) << 6) | uint32_t(d);
        out.push_back(static_cast<uint8_t>(v >> 16));
        if (s[i + 2] != '=') out.push_back(static_cast<uint8_t>(v >> 8));
        if (s[i + 3] != '=') out.push_back(static_cast<uint8_t>(v));
    }
    return true;
}

// ---------------------------------------------------------- http wire ---

constexpr size_t kMaxHeader = 65536;
constexpr size_t kMaxBody = 16 * 1024 * 1024;

const char* status_text(int status) {
    switch (status) {
        case 200: return "OK";
        case 201: return "Created";
        case 400: return "Bad Request";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 409: return "Conflict";
        case 500: return "Internal Server Error";
        case 507: return "Insufficient Storage";
    }
    return "Status";
}

int errno_status(int eno) {
    switch (eno) {
        case EINVAL: return 400;
        case ENOENT: return 404;
        case EEXIST:
        case EADDRINUSE: return 409;
        case EPERM:
        case EROFS: return 403;
        case ENOSPC: return 507;
        case EBUSY:
        case ESTALE: return 409;
        case EBADMSG: return 400;
    }
    return 500;
}

bool send_all(int fd, const void* buf, size_t len) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    while (len > 0) {
        ssize_t n = ::send(fd, p, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        p += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

std::string percent_decode(const std::string& s, bool plus_as_space) {
    std::string out;
    auto hexv = [](char h) -> int {
        if (h >= '0' && h <= '9') return h - '0';
        if (h >= 'a' && h <= 'f') return h - 'a' + 10;
        if (h >= 'A' && h <= 'F') return h - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (c == '%' && i + 2 < s.size()) {
            int a = hexv(s[i + 1]);
            int b = hexv(s[i + 2]);
            if (a >= 0 && b >= 0) {
                out += static_cast<char>((a << 4) | b);
                i += 2;
                continue;
            }
        }
        if (plus_as_space && c == '+') {
            out += ' ';
            continue;
        }
        out += c;
    }
    return out;
}

std::vector<std::string> split_path(const std::string& path) {
    std::vector<std::string> segs;
    size_t i = 0;
    while (i < path.size()) {
        while (i < path.size() && path[i] == '/') ++i;
        size_t j = i;
        while (j < path.size() && path[j] != '/') ++j;
        if (j > i) segs.push_back(path.substr(i, j - i));
        i = j;
    }
    return segs;
}

void parse_query(const std::string& q, std::map<std::string, std::string>& out) {
    size_t i = 0;
    while (i <= q.size()) {
        size_t amp = q.find('&', i);
        std::string pair = q.substr(i, amp == std::string::npos ? std::string::npos : amp - i);
        if (!pair.empty()) {
            size_t eq = pair.find('=');
            if (eq == std::string::npos)
                out[percent_decode(pair, true)] = "";
            else
                out[percent_decode(pair.substr(0, eq), true)] =
                    percent_decode(pair.substr(eq + 1), true);
        }
        if (amp == std::string::npos) break;
        i = amp + 1;
    }
}

bool read_request(int fd, RestRequest& req, std::string& err) {
    std::string head;
    head.reserve(4096);
    char chunk[2048];
    size_t hdr_end = std::string::npos;
    while (head.size() < kMaxHeader) {
        ssize_t n = ::recv(fd, chunk, sizeof(chunk), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            err = "recv";
            return false;
        }
        if (n == 0) {
            err = "eof";
            return false;
        }
        head.append(chunk, static_cast<size_t>(n));
        hdr_end = head.find("\r\n\r\n");
        if (hdr_end != std::string::npos) break;
    }
    if (hdr_end == std::string::npos) {
        err = "header too large";
        return false;
    }
    std::string header_block = head.substr(0, hdr_end);
    size_t line_end = header_block.find("\r\n");
    std::string request_line = line_end == std::string::npos ? header_block : header_block.substr(0, line_end);
    size_t sp1 = request_line.find(' ');
    size_t sp2 = sp1 == std::string::npos ? sp1 : request_line.find(' ', sp1 + 1);
    if (sp1 == std::string::npos || sp2 == std::string::npos) {
        err = "bad request line";
        return false;
    }
    req.method = request_line.substr(0, sp1);
    std::string target = request_line.substr(sp1 + 1, sp2 - sp1 - 1);
    size_t qm = target.find('?');
    req.path = percent_decode(qm == std::string::npos ? target : target.substr(0, qm), false);
    if (qm != std::string::npos) parse_query(target.substr(qm + 1), req.query);
    size_t content_length = 0;
    size_t pos = line_end == std::string::npos ? header_block.size() : line_end + 2;
    while (pos < header_block.size()) {
        size_t eol = header_block.find("\r\n", pos);
        std::string h = header_block.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
        pos = eol == std::string::npos ? header_block.size() : eol + 2;
        size_t colon = h.find(':');
        if (colon == std::string::npos) continue;
        std::string name = h.substr(0, colon);
        std::transform(name.begin(), name.end(), name.begin(),
                       [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        std::string value = h.substr(colon + 1);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.erase(value.begin());
        if (name == "content-length") content_length = std::strtoul(value.c_str(), nullptr, 10);
    }
    if (content_length > kMaxBody) {
        err = "body too large";
        return false;
    }
    size_t have = head.size() - (hdr_end + 4);
    req.body = head.substr(hdr_end + 4, std::min(have, content_length));
    while (req.body.size() < content_length) {
        ssize_t n = ::recv(fd, chunk, sizeof(chunk), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            err = "recv";
            return false;
        }
        if (n == 0) {
            err = "eof in body";
            return false;
        }
        size_t take = std::min(static_cast<size_t>(n), content_length - req.body.size());
        req.body.append(chunk, take);
    }
    return true;
}

void write_response(int fd, const RestResponse& resp) {
    std::string head = "HTTP/1.1 " + std::to_string(resp.status) + " " + status_text(resp.status) +
                       "\r\nContent-Type: " + resp.content_type +
                       "\r\nContent-Length: " + std::to_string(resp.body.size()) +
                       "\r\nConnection: close\r\n\r\n";
    send_all(fd, head.data(), head.size());
    send_all(fd, resp.body.data(), resp.body.size());
}

// ---------------------------------------------------------- fs session ---

struct FsSession {
    std::unique_ptr<Image> img;
    std::unique_ptr<Image> raw;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
};

int open_session(const std::string& path, FsSession& s, std::string& err) {
    s.img = std::make_unique<Image>();
    if (s.img->open_rw(path, err) != 0) return -EIO;
    s.raw = std::make_unique<Image>();
    if (s.raw->open_rw(path, err) != 0) return -EIO;
    s.wal = std::make_unique<WalEngine>(*s.img);
    s.fs = std::make_unique<Fs>(*s.img, *s.wal);
    if (s.fs->mount() != 0) {
        err = "mount failed";
        return -EIO;
    }
    return 0;
}

bool parse_size_str(const std::string& s, uint64_t& out) {
    uint64_t mult = 1;
    std::string num = s;
    auto ends = [&](const char* suf) {
        size_t n = std::strlen(suf);
        return s.size() >= n && s.compare(s.size() - n, n, suf) == 0;
    };
    if (ends("KiB")) { mult = 1024ULL; num = s.substr(0, s.size() - 3); }
    else if (ends("MiB")) { mult = 1024ULL * 1024; num = s.substr(0, s.size() - 3); }
    else if (ends("GiB")) { mult = 1024ULL * 1024 * 1024; num = s.substr(0, s.size() - 3); }
    if (num.empty()) return false;
    for (char c : num)
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    out = std::strtoull(num.c_str(), nullptr, 10) * mult;
    return true;
}

} // namespace

// ============================================================ RestServer ===

RestServer::RestServer(std::string root) : root_(std::move(root)) {
    crypto_init();
    std::signal(SIGPIPE, SIG_IGN);
}

RestServer::~RestServer() { stop(); }

int RestServer::start(uint16_t port, std::string& err) {
    if (running_.load()) return -EBUSY;
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { err = "socket"; return -errno; }
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        err = "bind";
        int e = errno;
        ::close(fd);
        return -e;
    }
    if (::listen(fd, 64) != 0) {
        err = "listen";
        int e = errno;
        ::close(fd);
        return -e;
    }
    sockaddr_in bound{};
    socklen_t blen = sizeof(bound);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &blen);
    listen_fd_ = fd;
    port_ = ntohs(bound.sin_port);
    running_.store(true);
    accept_th_ = std::thread([this] { accept_loop(); });
    return 0;
}

void RestServer::stop() {
    if (!running_.load() && !accept_th_.joinable()) return;
    running_.store(false);
    // Wake the accept loop first, join it, and only then close the listener
    // (the fd must stay valid for the whole lifetime of accept()).
    if (listen_fd_ >= 0) ::shutdown(listen_fd_, SHUT_RDWR);
    if (accept_th_.joinable()) accept_th_.join();
    if (listen_fd_ >= 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    std::vector<std::thread> ths;
    {
        std::lock_guard<std::mutex> lk(conn_mu_);
        for (int cfd : conn_fds_) ::shutdown(cfd, SHUT_RDWR);
        ths.swap(conn_ths_);
    }
    for (auto& t : ths)
        if (t.joinable()) t.join();
}

std::string RestServer::base_url() const {
    return "http://127.0.0.1:" + std::to_string(port_);
}

void RestServer::accept_loop() {
    for (;;) {
        int fd = ::accept(listen_fd_, nullptr, nullptr);
        if (fd < 0) {
            if (!running_.load()) return;
            if (errno == EINTR) continue;
            if (errno == EBADF || errno == EINVAL) return;
            continue;
        }
        std::lock_guard<std::mutex> lk(conn_mu_);
        conn_fds_.insert(fd);
        conn_ths_.emplace_back([this, fd] { serve_conn(fd); });
    }
}

void RestServer::serve_conn(int fd) {
    RestRequest req;
    std::string err;
    if (read_request(fd, req, err)) {
        RestResponse resp;
        try {
            resp = handle(req);
        } catch (const std::exception& ex) {
            resp = err_json(500, std::string("handler exception: ") + ex.what());
        } catch (...) {
            resp = err_json(500, "handler exception");
        }
        write_response(fd, resp);
    }
    ::shutdown(fd, SHUT_RDWR);
    ::close(fd);
    std::lock_guard<std::mutex> lk(conn_mu_);
    conn_fds_.erase(fd);
}

std::mutex& RestServer::vol_mu(const std::string& name) {
    std::lock_guard<std::mutex> lk(vol_mus_mu_);
    auto it = vol_mus_.find(name);
    if (it == vol_mus_.end()) it = vol_mus_.emplace(name, std::make_shared<std::mutex>()).first;
    return *it->second;
}

std::string RestServer::vol_path(const std::string& name) const { return root_ + "/" + name + ".img"; }

bool RestServer::vol_known(const std::string& name) const {
    struct stat st {};
    return ::stat(vol_path(name).c_str(), &st) == 0;
}

RestResponse RestServer::err_json(int status, const std::string& msg, int eno) const {
    RestResponse r;
    r.status = status;
    r.body = "{\"ok\":false,\"error\":" + jquote(msg);
    if (eno != 0) r.body += ",\"errno\":" + std::to_string(eno);
    r.body += "}";
    return r;
}

RestResponse RestServer::handle(const RestRequest& req) {
    const auto t0 = std::chrono::steady_clock::now();
    RestResponse resp = route(req);
    if (metrics_ != nullptr) {
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
        std::string err;
        metrics_->counter_add("squfs_rest_ops_total", 1, err);
        metrics_->histogram_observe("squfs_rest_latency_ms", static_cast<uint64_t>(ms), err);
        if (resp.status >= 400) metrics_->counter_add("squfs_rest_errors_total", 1, err);
        auto segs = split_path(req.path);
        if (!segs.empty() && segs[0] != "metrics") {
            const std::string rname = segs.size() > 1 ? segs[1] : segs[0];
            metrics_->counter_add("squfs_rest_ops_" + rname + "_total", 1, err);
        }
    }
    return resp;
}

RestResponse RestServer::route(const RestRequest& req) {
    auto segs = split_path(req.path);
    // ----------------------------------------------------- /metrics ----
    if (segs.size() == 1 && segs[0] == "metrics") {
        if (req.method != "GET") return err_json(405, "method not allowed");
        if (metrics_ == nullptr) return err_json(404, "metrics registry not attached");
        if (failopen_ != nullptr) {
            // Fail-open markers reach the external observer through the
            // scrape itself (ADR-121 follow-up): refresh the squfs_failopen_*
            // gauges from the attached board on every scrape.
            std::string merr;
            metrics_from_emergency(*metrics_, *failopen_, merr);
        }
        RestResponse r;
        r.content_type = "text/plain; version=0.0.4; charset=utf-8";
        r.body = metrics_->scrape();
        return r;
    }
    if (segs.empty() || segs[0] != "v1") return err_json(404, "unknown route");
    auto qget = [&](const char* k) -> std::string {
        auto it = req.query.find(k);
        return it == req.query.end() ? std::string() : it->second;
    };
    auto body_json = [&](JVal& v) -> bool {
        std::string err;
        return jparse(req.body.empty() ? "{}" : req.body, v, err);
    };
    auto json_resp = [](std::string body) {
        RestResponse r;
        r.body = std::move(body);
        return r;
    };
    auto ok_status = [&json_resp](const std::string& msg) {
        return json_resp("{\"ok\":true,\"status\":" + jquote(msg) + "}");
    };

    // ---------------------------------------------------- /v1/volumes ----
    if (segs.size() == 2 && segs[1] == "volumes") {
        if (req.method == "POST") {
            JVal b;
            if (!body_json(b)) return err_json(400, "invalid JSON body");
            std::string name, size_s, label = "squfs01";
            if (!b.get("name") || !b.get("name")->as_str(name) || name.empty())
                return err_json(400, "name required");
            if (b.get("label") && !b.get("label")->as_str(label)) return err_json(400, "bad label");
            uint64_t size = 0;
            if (!b.get("size") || !b.get("size")->as_str(size_s) || !parse_size_str(size_s, size))
                return err_json(400, "size required (bytes|KiB|MiB|GiB)");
            if (name.find('/') != std::string::npos || name == "." || name == "..")
                return err_json(400, "illegal volume name");
            std::lock_guard<std::mutex> lk(vol_mu(name));
            if (vol_known(name)) return err_json(409, "volume exists", EEXIST);
            std::string err;
            int rc = Image::create(vol_path(name), size, label, err);
            if (rc != 0) return err_json(errno_status(-rc), err, -rc);
            RestResponse r;
            r.status = 201;
            r.body = "{\"ok\":true,\"name\":" + jquote(name) + ",\"size\":" + std::to_string(size) +
                     ",\"label\":" + jquote(label) +
                     ",\"quantum\":" + std::to_string(SQUFS_QUANTUM_BYTES) +
                     ",\"extent\":" + std::to_string(SQUFS_EXTENT_BYTES) + "}";
            return r;
        }
        if (req.method == "GET") {
            DIR* d = ::opendir(root_.c_str());
            if (!d) return err_json(500, "cannot open root");
            std::vector<std::string> names;
            while (dirent* de = ::readdir(d)) {
                std::string n = de->d_name;
                if (n.size() > 4 && n.compare(n.size() - 4, 4, ".img") == 0)
                    names.push_back(n.substr(0, n.size() - 4));
            }
            ::closedir(d);
            std::sort(names.begin(), names.end());
            if (metrics_ != nullptr) {
                std::string merr;
                metrics_->gauge_set("squfs_volumes_total", static_cast<int64_t>(names.size()), merr);
            }
            std::string body = "{\"ok\":true,\"volumes\":[";
            bool first = true;
            for (const auto& n : names) {
                std::lock_guard<std::mutex> lk(vol_mu(n));
                VerifyReport rep;
                int rc = verify_image_ro(vol_path(n), rep);
                if (!first) body += ",";
                first = false;
                body += "{\"name\":" + jquote(n) + ",\"ok\":" + (rep.ok ? "true" : "false") +
                        ",\"size\":" + std::to_string(rep.total_bytes) +
                        ",\"verify_rc\":" + std::to_string(rc) + "}";
            }
            body += "]}";
            return json_resp(body);
        }
        return err_json(405, "method not allowed");
    }
    // --------------------------------------------- /v1/volumes/{name} ----
    if (segs.size() == 3 && segs[1] == "volumes") {
        if (req.method != "GET") return err_json(405, "method not allowed");
        const std::string name = segs[2];
        std::lock_guard<std::mutex> lk(vol_mu(name));
        if (!vol_known(name)) return err_json(404, "no such volume", ENOENT);
        VerifyReport rep;
        verify_image_ro(vol_path(name), rep);
        return json_resp(rep.to_json());
    }
    // -------------------------------------- /v1/volumes/{name}/ns ops ----
    if (segs.size() == 4 && segs[1] == "volumes" && segs[3] == "namespace") {
        const std::string name = segs[2];
        std::lock_guard<std::mutex> lk(vol_mu(name));
        if (!vol_known(name)) return err_json(404, "no such volume", ENOENT);
        FsSession s;
        std::string err;
        int mrc = open_session(vol_path(name), s, err);
        if (mrc != 0) return err_json(errno_status(-mrc), err, -mrc);
        if (req.method == "POST") {
            JVal b;
            if (!body_json(b)) return err_json(400, "invalid JSON body");
            std::string op, path, src, dst;
            if (!b.get("op") || !b.get("op")->as_str(op)) return err_json(400, "op required");
            if (b.get("path") && !b.get("path")->as_str(path)) return err_json(400, "bad path");
            if (b.get("src") && !b.get("src")->as_str(src)) return err_json(400, "bad src");
            if (b.get("dst") && !b.get("dst")->as_str(dst)) return err_json(400, "bad dst");
            uint64_t num = 0;
            if (b.get("size") && !b.get("size")->as_u64(num)) return err_json(400, "bad size");
            uint64_t mode = 0644;
            if (b.get("mode") && !b.get("mode")->as_u64(mode)) return err_json(400, "bad mode");
            int rc;
            if (op == "create") rc = s.fs->create(path, static_cast<uint32_t>(mode));
            else if (op == "mkdir") rc = s.fs->mkdir(path, static_cast<uint32_t>(mode));
            else if (op == "link") rc = s.fs->link(src, dst);
            else if (op == "unlink") rc = s.fs->unlink(path);
            else if (op == "rename") rc = s.fs->rename(src, dst);
            else if (op == "truncate") rc = s.fs->truncate(path, num);
            else return err_json(400, "unknown op");
            if (rc != 0) return err_json(errno_status(-rc), "namespace op failed: " + op, -rc);
            return json_resp("{\"ok\":true,\"op\":" + jquote(op) + "}");
        }
        if (req.method == "GET") {
            const std::string op = qget("op");
            const std::string path = qget("path");
            if (op == "ls") {
                std::vector<DirEntryView> entries;
                int rc = s.fs->ls(path, entries);
                if (rc != 0) return err_json(errno_status(-rc), "ls failed", -rc);
                std::string body = "{\"ok\":true,\"entries\":[";
                bool first = true;
                for (const auto& e : entries) {
                    if (!first) body += ",";
                    first = false;
                    body += "{\"ino\":" + std::to_string(e.ino) + ",\"flags\":" +
                            std::to_string(e.flags) + ",\"name\":" + jquote(e.name) + "}";
                }
                body += "]}";
                return json_resp(body);
            }
            if (op == "stat" || op == "map") {
                InodeV1 st{};
                int rc = s.fs->stat(path, st);
                if (rc != 0) return err_json(errno_status(-rc), "stat failed", -rc);
                std::string body = "{\"ok\":true";
                body += ",\"mode\":" + std::to_string(st.mode & 07777);
                body += ",\"type\":";
                body += ((st.mode & S_IFMT) == S_IFDIR) ? "\"dir\"" : "\"reg\"";
                body += ",\"size\":" + std::to_string(st.size);
                body += ",\"uid\":" + std::to_string(st.uid);
                body += ",\"gid\":" + std::to_string(st.gid);
                body += ",\"nlink\":" + std::to_string(st.nlink);
                body += ",\"extent_count\":" + std::to_string(st.extent_count);
                body += ",\"data_offset\":" + std::to_string(s.fs->data_offset());
                if (op == "map") {
                    body += ",\"extents\":[";
                    for (uint32_t i = 0; i < st.extent_count; ++i) {
                        if (i) body += ",";
                        body += std::to_string(st.extents[i]);
                    }
                    body += "]";
                }
                body += "}";
                return json_resp(body);
            }
            return err_json(400, "op must be ls|stat|map");
        }
        return err_json(405, "method not allowed");
    }
    // ------------------------------------ /v1/volumes/{name}/raw I/O -----
    if (segs.size() == 4 && segs[1] == "volumes" && segs[3] == "raw") {
        const std::string name = segs[2];
        std::lock_guard<std::mutex> lk(vol_mu(name));
        if (!vol_known(name)) return err_json(404, "no such volume", ENOENT);
        uint64_t offset = 0, len = 0;
        {
            std::string o = qget("offset"), l = qget("len");
            if (o.empty() || l.empty() || !parse_size_str(o, offset) || !parse_size_str(l, len) ||
                len == 0)
                return err_json(400, "offset and len required");
        }
        if (req.method == "PUT") {
            // CLI write semantics: rev1 raw extent I/O (8 KiB / 64 KiB units).
            if (len != SQUFS_QUANTUM_BYTES && len != SQUFS_EXTENT_BYTES)
                return err_json(400, "len must be 8192 or 65536");
            if (req.body.size() != len) return err_json(400, "body size != len");
            Image img;
            std::string err;
            if (img.open_rw(vol_path(name), err) != 0) return err_json(404, err, ENOENT);
            int rc = img.write_at(offset, req.body.data(), static_cast<size_t>(len));
            if (rc != 0) return err_json(errno_status(-rc), "write failed", -rc);
            img.sync();
            return json_resp("{\"ok\":true,\"written\":" + std::to_string(len) + "}");
        }
        if (req.method == "GET") {
            if (len > SQUFS_EXTENT_BYTES) return err_json(400, "len too large");
            Image img;
            std::string err;
            if (img.open_ro(vol_path(name), err) != 0) return err_json(404, err, ENOENT);
            std::vector<uint8_t> buf(static_cast<size_t>(len));
            int rc = img.read_at(offset, buf.data(), static_cast<size_t>(len));
            if (rc != 0) return err_json(errno_status(-rc), "read failed", -rc);
            RestResponse r;
            r.content_type = "application/octet-stream";
            r.body.assign(reinterpret_cast<const char*>(buf.data()), buf.size());
            return r;
        }
        return err_json(405, "method not allowed");
    }
    // ------------------------------------------------- /v1/snapshots -----
    if (segs.size() == 2 && segs[1] == "snapshots") {
        if (req.method == "GET" || req.method == "POST") {
            std::string name;
            if (req.method == "GET") {
                name = qget("volume");
            } else {
                JVal b;
                if (!body_json(b)) return err_json(400, "invalid JSON body");
                if (!b.get("volume") || !b.get("volume")->as_str(name) || name.empty())
                    return err_json(400, "volume required");
                std::string snap;
                if (!b.get("name") || !b.get("name")->as_str(snap) || snap.empty())
                    return err_json(400, "name required");
                std::lock_guard<std::mutex> lk(vol_mu(name));
                if (!vol_known(name)) return err_json(404, "no such volume", ENOENT);
                FsSession s;
                std::string err;
                int mrc = open_session(vol_path(name), s, err);
                if (mrc != 0) return err_json(errno_status(-mrc), err, -mrc);
                int rc = s.fs->snapshot_create(snap);
                if (rc != 0) return err_json(errno_status(-rc), "snapshot create failed", -rc);
                RestResponse r;
                r.status = 201;
                r.body = "{\"ok\":true,\"name\":" + jquote(snap) + "}";
                return r;
            }
            std::lock_guard<std::mutex> lk(vol_mu(name));
            if (!vol_known(name)) return err_json(404, "no such volume", ENOENT);
            FsSession s;
            std::string err;
            int mrc = open_session(vol_path(name), s, err);
            if (mrc != 0) return err_json(errno_status(-mrc), err, -mrc);
            std::vector<SnapInfo> list;
            int rc = s.fs->snapshot_list(list);
            if (rc != 0) return err_json(errno_status(-rc), "snapshot list failed", -rc);
            if (metrics_ != nullptr) {
                std::string merr;
                metrics_->gauge_set("squfs_snapshots_" + name + "_total",
                                    static_cast<int64_t>(list.size()), merr);
            }
            std::string body = "{\"ok\":true,\"snapshots\":[";
            bool first = true;
            for (const auto& si : list) {
                if (!first) body += ",";
                first = false;
                body += "{\"name\":" + jquote(si.name) +
                        ",\"created_unix\":" + std::to_string(si.created_unix) +
                        ",\"wal_epoch\":" + std::to_string(si.wal_epoch) + "}";
            }
            body += "]}";
            return json_resp(body);
        }
        return err_json(405, "method not allowed");
    }
    if (segs.size() == 3 && segs[1] == "snapshots") {
        const std::string snap = segs[2];
        const std::string name = qget("volume");
        if (name.empty()) return err_json(400, "volume query param required");
        std::lock_guard<std::mutex> lk(vol_mu(name));
        if (!vol_known(name)) return err_json(404, "no such volume", ENOENT);
        FsSession s;
        std::string err;
        int mrc = open_session(vol_path(name), s, err);
        if (mrc != 0) return err_json(errno_status(-mrc), err, -mrc);
        if (req.method == "DELETE") {
            int rc = s.fs->snapshot_rm(snap);
            if (rc != 0) return err_json(errno_status(-rc), "snapshot rm failed", -rc);
            return json_resp("{\"ok\":true,\"removed\":" + jquote(snap) + "}");
        }
        if (req.method == "POST") {
            JVal b;
            if (!body_json(b)) return err_json(400, "invalid JSON body");
            std::string op;
            if (!b.get("op") || !b.get("op")->as_str(op)) return err_json(400, "op required");
            if (op != "rollback") return err_json(400, "op must be rollback");
            int rc = s.fs->snapshot_rollback(snap);
            if (rc != 0) return err_json(errno_status(-rc), "rollback failed", -rc);
            return json_resp("{\"ok\":true,\"rolled_back\":" + jquote(snap) + "}");
        }
        return err_json(405, "method not allowed");
    }
    // ------------------------------------------------------ /v1/probe ----
    if (segs.size() == 2 && segs[1] == "probe") {
        if (req.method != "GET" && req.method != "POST") return err_json(405, "method not allowed");
        std::string name = qget("volume");
        bool system = qget("system") == "1";
        if (req.method == "POST") {
            JVal b;
            if (!body_json(b)) return err_json(400, "invalid JSON body");
            if (b.get("volume") && !b.get("volume")->as_str(name)) return err_json(400, "bad volume");
            if (b.get("system") && b.get("system")->type == JVal::Bool) system = b.get("system")->boolean;
        }
        ProbeOptions opt;
        if (!name.empty()) {
            if (!vol_known(name)) return err_json(404, "no such volume", ENOENT);
            opt.image_path = vol_path(name);
        } else if (!system) {
            return err_json(400, "volume or system=1 required");
        }
        opt.scan_system = system;
        std::string body = probe_json(opt);
        if (failopen_ != nullptr) {
            // explicit degraded markers (squfs-failopen/1) composed into the
            // probe document, ahead of the final closing brace.
            const std::string frag = failopen_->probe_json();
            const size_t close = body.find_last_of('}');
            if (close != std::string::npos) {
                std::string merged = body.substr(0, close);
                merged += ",\n  \"failopen\": ";
                merged += frag;
                merged += "\n";
                merged += body.substr(close);
                body = std::move(merged);
            }
        }
        return json_resp(body);
    }
    // --------------------------------------------------- /v1/teleport ----
    if (segs.size() == 2 && segs[1] == "teleport") {
        if (req.method != "POST") return err_json(405, "method not allowed");
        JVal b;
        if (!body_json(b)) return err_json(400, "invalid JSON body");
        std::string op, name;
        if (!b.get("op") || !b.get("op")->as_str(op)) return err_json(400, "op required");
        if (!b.get("volume") || !b.get("volume")->as_str(name) || name.empty())
            return err_json(400, "volume required");
        std::lock_guard<std::mutex> lk(vol_mu(name));
        if (!vol_known(name)) return err_json(404, "no such volume", ENOENT);
        FsSession s;
        std::string err;
        int mrc = open_session(vol_path(name), s, err);
        if (mrc != 0) return err_json(errno_status(-mrc), err, -mrc);
        if (op == "export") {
            CasStore cas;
            MteleManifest man;
            if (mtele_export(*s.fs, *s.raw, cas, man, 1, err) != 0)
                return err_json(500, "export failed: " + err);
            std::vector<uint8_t> wire;
            if (mtele_serialize(wire, man, err) != 0)
                return err_json(500, "serialize failed: " + err);
            if (metrics_ != nullptr) {
                std::string merr;
                metrics_from_cas_store(*metrics_, cas, 0, merr);
            }
            // Self-contained bundle: the manifest references CAS addresses;
            // ship every non-stub payload so an import can rebuild the store.
            std::map<std::string, const CasAddr*> uniq;
            for (const auto& e : man.entries)
                for (const auto& a : e.quanta)
                    if (a.kind != static_cast<uint8_t>(CasKind::ZeroQuantum) &&
                        a.kind != static_cast<uint8_t>(CasKind::ZeroExtent))
                        uniq.emplace(a.to_hex(), &a);
            std::string bundle = "[";
            bool first = true;
            uint64_t bundle_bytes = 0;
            for (const auto& kv : uniq) {
                std::vector<uint8_t> content;
                if (!cas.get(*kv.second, content)) continue;
                if (!first) bundle += ",";
                first = false;
                bundle += "{\"addr\":" + jquote(kv.first) + ",\"len\":" +
                          std::to_string(content.size()) + ",\"b64\":" +
                          jquote(b64_encode(content.data(), content.size())) + "}";
                bundle_bytes += content.size();
            }
            bundle += "]";
            uint64_t files = 0, total = 0;
            for (const auto& e : man.entries) {
                if (e.is_dir) continue;
                files++;
                total += e.size;
            }
            std::string body = "{\"ok\":true";
            body += ",\"manifest_b64\":" + jquote(b64_encode(wire.data(), wire.size()));
            body += ",\"cas_b64\":" + bundle;
            body += ",\"digest_hex\":" + jquote(hex_encode(man.data_digest, 32));
            body += ",\"entries\":" + std::to_string(man.entries.size());
            body += ",\"files\":" + std::to_string(files);
            body += ",\"bytes\":" + std::to_string(total);
            body += ",\"cas_payloads\":" + std::to_string(uniq.size());
            body += ",\"cas_payload_bytes\":" + std::to_string(bundle_bytes);
            body += "}";
            return json_resp(body);
        }
        if (op == "import") {
            std::string mb64;
            if (!b.get("manifest_b64") || !b.get("manifest_b64")->as_str(mb64))
                return err_json(400, "manifest_b64 required");
            std::vector<uint8_t> wire;
            if (!b64_decode(mb64, wire)) return err_json(400, "manifest_b64 not base64");
            MteleManifest man;
            if (mtele_deserialize(man, wire.data(), wire.size(), err) != 0)
                return err_json(400, "manifest decode failed: " + err);
            CasStore cas;
            const JVal* bundle = b.get("cas_b64");
            if (bundle) {
                // Wire form: a JSON array of {addr, len, b64} (the export
                // emits it inline). A string carrying the same JSON text is
                // accepted for transport through stricter proxies.
                JVal parsed;
                const JVal* arr = bundle;
                if (bundle->type == JVal::Str) {
                    if (!jparse(bundle->str, parsed, err) || parsed.type != JVal::Arr)
                        return err_json(400, "cas_b64 must decode to a JSON array");
                    arr = &parsed;
                } else if (bundle->type != JVal::Arr) {
                    return err_json(400, "cas_b64 must be a JSON array");
                }
                for (const auto& item : arr->arr) {
                    std::string ab, bb;
                    if (!item.get("addr") || !item.get("addr")->as_str(ab) || !item.get("b64") ||
                        !item.get("b64")->as_str(bb))
                        return err_json(400, "bad cas bundle entry");
                    std::vector<uint8_t> content;
                    if (!b64_decode(bb, content)) return err_json(400, "cas payload not base64");
                    CasAddr out;
                    CasError ce = CasError::None;
                    if (!cas.put(content.data(), content.size(), out, &ce))
                        return err_json(400, "cas payload refused");
                    if (out.to_hex() != ab)
                        return err_json(400, "cas payload digest mismatch");
                }
            }
            if (mtele_import(*s.fs, *s.raw, cas, man, err) != 0)
                return err_json(errno_status(EIO), "import failed: " + err, EIO);
            uint64_t files = 0;
            for (const auto& e : man.entries)
                if (!e.is_dir) files++;
            std::string body = "{\"ok\":true";
            body += ",\"digest_hex\":" + jquote(hex_encode(man.data_digest, 32));
            body += ",\"files\":" + std::to_string(files);
            body += "}";
            return json_resp(body);
        }
        return err_json(400, "op must be export|import");
    }
    // -------------------------------------------------------- /v1/rep ----
    if (segs.size() == 2 && segs[1] == "rep") {
        static RepGroup group;
        static std::mutex rep_mu;
        static bool configured = false;
        static uint32_t n_param = 0;
        std::lock_guard<std::mutex> lk(rep_mu);
        if (req.method == "GET") {
            if (metrics_ != nullptr) {
                std::string merr;
                metrics_->gauge_set("squfs_rep_members", static_cast<int64_t>(group.size()), merr);
                metrics_->gauge_set("squfs_rep_quorum", static_cast<int64_t>(group.quorum()), merr);
                metrics_->gauge_set("squfs_rep_membership_epoch",
                                    static_cast<int64_t>(group.membership_epoch()), merr);
            }
            std::string body = "{\"ok\":true,\"configured\":";
            body += configured ? "true" : "false";
            if (configured) {
                body += ",\"n\":" + std::to_string(n_param);
                body += ",\"size\":" + std::to_string(group.size());
                body += ",\"quorum\":" + std::to_string(group.quorum());
                body += ",\"membership_epoch\":" + std::to_string(group.membership_epoch());
                body += ",\"members\":[";
                bool first = true;
                for (const auto& nd : group.members()) {
                    if (!first) body += ",";
                    first = false;
                    body += "{\"id\":" + std::to_string(nd.id) + ",\"plane\":";
                    body += nd.plane == RepPlane::A    ? "\"A\""
                            : nd.plane == RepPlane::B  ? "\"B\""
                                                       : "\"Observer\"";
                    body += ",\"addr\":" + jquote(nd.addr) + "}";
                }
                body += "]";
            }
            body += "}";
            return json_resp(body);
        }
        if (req.method == "POST") {
            JVal b;
            if (!body_json(b)) return err_json(400, "invalid JSON body");
            std::string op;
            if (!b.get("op") || !b.get("op")->as_str(op)) return err_json(400, "op required");
            if (op == "configure") {
                uint64_t n = 0;
                if (!b.get("n") || !b.get("n")->as_u64(n) || n < 1)
                    return err_json(400, "n >= 1 required");
                int rc = group.configure(static_cast<uint32_t>(n));
                if (rc != 0) return err_json(errno_status(-rc), "configure failed", -rc);
                configured = true;
                n_param = static_cast<uint32_t>(n);
                return ok_status("configured");
            }
            if (op == "join" || op == "leave") {
                if (!configured) return err_json(409, "group not configured", EBUSY);
                uint64_t id = 0;
                if (!b.get("node_id") || !b.get("node_id")->as_u64(id))
                    return err_json(400, "node_id required");
                int rc;
                if (op == "leave") {
                    rc = group.leave(static_cast<uint32_t>(id));
                } else {
                    std::string plane_s = "A", addr;
                    if (b.get("plane") && !b.get("plane")->as_str(plane_s)) return err_json(400, "bad plane");
                    if (b.get("addr") && !b.get("addr")->as_str(addr)) return err_json(400, "bad addr");
                    RepNode nd;
                    nd.id = static_cast<uint32_t>(id);
                    nd.plane = plane_s == "B" ? RepPlane::B
                               : plane_s == "Observer" || plane_s == "observer"
                                   ? RepPlane::Observer
                                   : RepPlane::A;
                    nd.addr = addr.empty() ? "127.0.0.1:4700" + std::to_string(id) : addr;
                    rc = group.join(nd);
                }
                if (rc != 0) return err_json(errno_status(-rc), op + " failed", -rc);
                return ok_status(op + " ok");
            }
            if (op == "validate") {
                std::string verr;
                int rc = configured ? group.validate(verr) : -EINVAL;
                if (rc != 0) return err_json(errno_status(-rc), verr.empty() ? "validate failed" : verr, -rc);
                return ok_status("group valid");
            }
            if (op == "epoch_next" || op == "epoch_bump_term" || op == "epoch_adopt") {
                uint64_t node = 0;
                if (!b.get("node") || !b.get("node")->as_u64(node))
                    return err_json(400, "node required");
                std::string epath = root_ + "/rep-epoch-node" + std::to_string(node) + ".bin";
                EpochStore es;
                std::string eerr;
                if (es.open(epath, true, eerr) != 0) return err_json(500, eerr);
                RepEpoch out{};
                int rc = 0;
                if (op == "epoch_next") rc = es.next(out);
                else if (op == "epoch_bump_term") rc = es.bump_term(out);
                else {
                    uint64_t term = 0, counter = 0;
                    if (!b.get("term") || !b.get("term")->as_u64(term) || !b.get("counter") ||
                        !b.get("counter")->as_u64(counter))
                        return err_json(400, "term and counter required");
                    RepEpoch foreign{term, counter};
                    rc = es.adopt(foreign);
                    out = es.current();
                }
                if (rc != 0) return err_json(errno_status(-rc), "epoch op failed", -rc);
                if (metrics_ != nullptr) {
                    std::string merr;
                    metrics_->gauge_set("squfs_rep_epoch_term",
                                        static_cast<int64_t>(out.term), merr);
                    metrics_->gauge_set("squfs_rep_epoch_counter",
                                        static_cast<int64_t>(out.counter), merr);
                }
                char eb[48];
                epoch_format(out, eb);
                return ok_status(eb);
            }
            return err_json(400, "unknown op");
        }
        return err_json(405, "method not allowed");
    }
    return err_json(404, "unknown route");
}

} // namespace squfs
