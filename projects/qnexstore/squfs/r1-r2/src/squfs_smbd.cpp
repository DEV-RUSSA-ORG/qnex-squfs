// SPDX-License-Identifier: GPL-3.0
#include "squfs_smbd.h"
#include "squfs_nfsd.h"   // IExportFs adapter — the same contract as NFSv3 (ADR-112)

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <random>
#include <set>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace squfs {

namespace {

// ---- big-endian helpers (self-contained, mirrors squfs_nfsd.cpp) ----
inline uint16_t get_be16(const uint8_t* p) { return uint16_t((uint32_t(p[0]) << 8) | uint32_t(p[1])); }
inline uint32_t get_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
inline uint64_t get_be64(const uint8_t* p) { return (uint64_t(get_be32(p)) << 32) | uint64_t(get_be32(p + 4)); }
inline void put_be16(uint8_t* p, uint16_t v) { p[0] = uint8_t(v >> 8); p[1] = uint8_t(v); }
inline void put_be32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v >> 24); p[1] = uint8_t(v >> 16); p[2] = uint8_t(v >> 8); p[3] = uint8_t(v);
}
inline void put_be64(uint8_t* p, uint64_t v) { put_be32(p, uint32_t(v >> 32)); put_be32(p + 4, uint32_t(v)); }

// ---- blocking I/O primitives with poll-based deadlines (qtafs inheritance matrix) ----
int wait_fd(int fd, short events, int tmo_ms) {
    struct pollfd pfd { fd, events, 0 };
    int rc;
    do { rc = poll(&pfd, 1, tmo_ms); } while (rc < 0 && errno == EINTR);
    return rc > 0 ? 0 : -1;
}
int read_full_to(int fd, void* buf, size_t n, int tmo_ms) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < n) {
        if (wait_fd(fd, POLLIN, tmo_ms) != 0) return -1;
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) return -1;
        got += size_t(r);
    }
    return 0;
}
int write_full_to(int fd, const void* buf, size_t n, int tmo_ms) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < n) {
        if (wait_fd(fd, POLLOUT, tmo_ms) != 0) return -1;
        ssize_t w = write(fd, p + sent, n - sent);
        if (w <= 0) return -1;
        sent += size_t(w);
    }
    return 0;
}
int tcp_listen_on(const std::string& ip, uint16_t port, int backlog, std::string* err) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { if (err) *err = "socket: " + std::string(strerror(errno)); return -1; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa {};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) != 1) sa.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) != 0) {
        if (err) *err = "bind " + ip + ":" + std::to_string(port) + ": " + strerror(errno);
        close(fd); return -1;
    }
    if (listen(fd, backlog) != 0) { if (err) *err = "listen: " + std::string(strerror(errno)); close(fd); return -1; }
    return fd;
}

// ---- NT status codes (MS-ERREF / MS-SMB2) ----
constexpr uint32_t ST_SUCCESS                    = 0x00000000;
constexpr uint32_t ST_BUFFER_OVERFLOW            = 0x80000005;
constexpr uint32_t ST_NO_MORE_FILES              = 0x80000006;
constexpr uint32_t ST_NOT_IMPLEMENTED            = 0xC0000002;
constexpr uint32_t ST_INVALID_HANDLE             = 0xC0000008;
constexpr uint32_t ST_INVALID_PARAMETER          = 0xC000000D;
constexpr uint32_t ST_INVALID_DEVICE_REQUEST     = 0xC0000010;
constexpr uint32_t ST_END_OF_FILE                = 0xC0000011;
constexpr uint32_t ST_MORE_PROCESSING_REQUIRED   = 0xC0000016;
constexpr uint32_t ST_ACCESS_DENIED              = 0xC0000022;
constexpr uint32_t ST_OBJECT_NAME_INVALID        = 0xC0000033;
constexpr uint32_t ST_OBJECT_NAME_NOT_FOUND      = 0xC0000034;
constexpr uint32_t ST_OBJECT_NAME_COLLISION      = 0xC0000035;
constexpr uint32_t ST_OBJECT_PATH_NOT_FOUND      = 0xC000003A;
constexpr uint32_t ST_DELETE_PENDING             = 0xC0000052;
constexpr uint32_t ST_FILE_IS_A_DIRECTORY        = 0xC00000BA;
constexpr uint32_t ST_BAD_NETWORK_NAME           = 0xC00000CC;
constexpr uint32_t ST_NETWORK_NAME_DELETED       = 0xC00000CD;
constexpr uint32_t ST_MEDIA_WRITE_PROTECTED      = 0xC00000A2;
constexpr uint32_t ST_DIRECTORY_NOT_EMPTY        = 0xC0000101;
constexpr uint32_t ST_NOT_A_DIRECTORY            = 0xC0000103;
constexpr uint32_t ST_FILE_CLOSED                = 0xC0000128;
constexpr uint32_t ST_USER_SESSION_DELETED       = 0xC0000203;

uint32_t errno_to_nt(int e) {
    switch (e) {
        case ENOENT: return ST_OBJECT_NAME_NOT_FOUND;
        case EEXIST: return ST_OBJECT_NAME_COLLISION;
        case EACCES: case EPERM: return ST_ACCESS_DENIED;
        case EROFS: return ST_MEDIA_WRITE_PROTECTED;
        case ENOTDIR: return ST_NOT_A_DIRECTORY;
        case EISDIR: return ST_FILE_IS_A_DIRECTORY;
        case ENOTEMPTY: return ST_DIRECTORY_NOT_EMPTY;
        case ENAMETOOLONG: return ST_OBJECT_NAME_INVALID;
        case EINVAL: return ST_INVALID_PARAMETER;
        case EOPNOTSUPP: return ST_NOT_IMPLEMENTED;
        case ELOOP: return ST_OBJECT_PATH_NOT_FOUND;
        default: return 0xC00000E9; // STATUS_UNEXPECTED_IO_ERROR
    }
}

// ---- SMB2 constants (MS-SMB2, layouts verified against linux-6.18 fs/smb) ----
constexpr uint32_t SMB2_FLAGS_SERVER_TO_REDIR = 0x00000001;

constexpr uint16_t SMB2_NEGOTIATE       = 0x0000;
constexpr uint16_t SMB2_SESSION_SETUP   = 0x0001;
constexpr uint16_t SMB2_LOGOFF          = 0x0002;
constexpr uint16_t SMB2_TREE_CONNECT    = 0x0003;
constexpr uint16_t SMB2_TREE_DISCONNECT = 0x0004;
constexpr uint16_t SMB2_CREATE          = 0x0005;
constexpr uint16_t SMB2_CLOSE           = 0x0006;
constexpr uint16_t SMB2_FLUSH           = 0x0007;
constexpr uint16_t SMB2_READ            = 0x0008;
constexpr uint16_t SMB2_WRITE           = 0x0009;
constexpr uint16_t SMB2_ECHO            = 0x000B;
constexpr uint16_t SMB2_QUERY_DIRECTORY = 0x000E;
constexpr uint16_t SMB2_QUERY_INFO      = 0x0010;

constexpr uint16_t SMB2_DIALECT_202 = 0x0202;
constexpr uint16_t SMB2_DIALECT_210 = 0x0210;

constexpr uint32_t FILE_WRITE_DATA       = 0x00000002;
constexpr uint32_t FILE_APPEND_DATA      = 0x00000004;
constexpr uint32_t FILE_WRITE_ATTRIBUTES = 0x00000100;
constexpr uint32_t FILE_DELETE           = 0x00010000;
constexpr uint32_t GENERIC_WRITE         = 0x40000000;
constexpr uint32_t GENERIC_ALL           = 0x10000000;

constexpr uint32_t FILE_DIRECTORY_FILE     = 0x00000001;
constexpr uint32_t FILE_NON_DIRECTORY_FILE = 0x00000040;
constexpr uint32_t FILE_DELETE_ON_CLOSE    = 0x00001000;

constexpr uint32_t FILE_SUPERSEDE    = 0x00000000;
constexpr uint32_t FILE_OPEN         = 0x00000001;
constexpr uint32_t FILE_CREATE       = 0x00000002;
constexpr uint32_t FILE_OPEN_IF      = 0x00000003;
constexpr uint32_t FILE_OVERWRITE    = 0x00000004;
constexpr uint32_t FILE_OVERWRITE_IF = 0x00000005;

constexpr uint32_t FILE_SUPERSEDED  = 0x00000000;
constexpr uint32_t FILE_OPENED      = 0x00000001;
constexpr uint32_t FILE_CREATED     = 0x00000002;
constexpr uint32_t FILE_OVERWRITTEN = 0x00000003;

constexpr uint32_t FILE_ATTR_READONLY  = 0x00000001;
constexpr uint32_t FILE_ATTR_DIRECTORY = 0x00000010;
constexpr uint32_t FILE_ATTR_ARCHIVE   = 0x00000020;

constexpr uint8_t SL_RESTART_SCAN        = 0x01;
constexpr uint8_t SL_RETURN_SINGLE_ENTRY = 0x02;
constexpr uint8_t SL_INDEX_SPECIFIED     = 0x04;

// FileInformationClass values (MS-FSCC); fixed sizes = bytes before FileName
constexpr uint8_t FC_FILE_DIRECTORY_INFORMATION      = 0x01; // fixed 64
constexpr uint8_t FC_FILE_FULL_DIRECTORY_INFORMATION = 0x02; // fixed 68
constexpr uint8_t FC_FILE_BOTH_DIRECTORY_INFORMATION = 0x03; // fixed 94
constexpr uint8_t FC_FILE_NAMES_INFORMATION          = 0x0C; // fixed 12
constexpr uint8_t FC_FILE_ID_BOTH_DIRECTORY_INFORMATION = 0x25; // fixed 104

constexpr uint8_t FC_FILE_BASIC_INFORMATION        = 0x04;
constexpr uint8_t FC_FILE_STANDARD_INFORMATION     = 0x05;
constexpr uint8_t FC_FILE_INTERNAL_INFORMATION     = 0x06;
constexpr uint8_t FC_FILE_NAME_INFORMATION         = 0x09;
constexpr uint8_t FC_FILE_ALL_INFORMATION          = 0x12;
constexpr uint8_t FC_FILE_NETWORK_OPEN_INFORMATION = 0x22;

constexpr uint32_t MAXTransact = 1024 * 1024, MAXRead = 1024 * 1024, MAXWrite = 1024 * 1024;
constexpr size_t SMB2_MAX_MSG = 8 * 1024 * 1024;
constexpr size_t SMB2_HDR = 64;
constexpr uint32_t FID_MAGIC = 0x53515342;   // "SQSB" — SQUFS SMB file id

// unix seconds/nanoseconds -> FILETIME (100 ns ticks since 1601-01-01)
inline uint64_t to_filetime(int64_t sec, int32_t nsec) {
    return (uint64_t(sec + 11644473600LL) * 10000000ULL) + uint64_t(nsec) / 100ULL;
}
inline uint64_t alloc_round(uint64_t size) { return (size + 65535ULL) & ~65535ULL; }

// UTF-16LE (ASCII/BMP subset) -> UTF-8
std::string utf16_to_utf8(const uint8_t* p, size_t bytes) {
    std::string out;
    if (bytes & 1u) return out;
    for (size_t i = 0; i + 1 < bytes; i += 2) {
        uint32_t c = uint32_t(p[i]) | (uint32_t(p[i + 1]) << 8);
        if (c < 0x80) { out.push_back(char(c)); continue; }
        if (c < 0x800) {
            out.push_back(char(0xC0 | (c >> 6)));
            out.push_back(char(0x80 | (c & 0x3F)));
            continue;
        }
        if (c >= 0xD800 && c <= 0xDBFF && i + 3 < bytes) {
            uint32_t lo = uint32_t(p[i + 2]) | (uint32_t(p[i + 3]) << 8);
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                uint32_t cp = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00);
                out.push_back(char(0xF0 | (cp >> 18)));
                out.push_back(char(0x80 | ((cp >> 12) & 0x3F)));
                out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back(char(0x80 | (cp & 0x3F)));
                i += 2;
                continue;
            }
        }
        out.push_back(char(0xE0 | (c >> 12)));
        out.push_back(char(0x80 | ((c >> 6) & 0x3F)));
        out.push_back(char(0x80 | (c & 0x3F)));
    }
    return out;
}
std::string utf8_to_utf16le(const std::string& s) {
    std::string out;
    for (char c : s) { out.push_back(c); out.push_back(0); }
    return out;
}

// DOS-style wildcard match ('*' any run, '?' one char), case-sensitive
bool wild_match(const std::string& pat, const std::string& s) {
    size_t pi = 0, si = 0, star = std::string::npos, mark = 0;
    while (si < s.size()) {
        if (pi < pat.size() && (pat[pi] == '?' || pat[pi] == s[si])) { ++pi; ++si; }
        else if (pi < pat.size() && pat[pi] == '*') { star = pi++; mark = si; }
        else if (star != std::string::npos) { pi = star + 1; si = ++mark; }
        else return false;
    }
    while (pi < pat.size() && pat[pi] == '*') ++pi;
    return pi == pat.size();
}

void trace(const char* fmt, ...) {
    if (!getenv("SQSMBD_TRACE")) return;
    va_list ap; va_start(ap, fmt);
    std::vfprintf(stderr, fmt, ap); std::fputc('\n', stderr);
    va_end(ap);
}

} // namespace

// ===========================================================================
// Smb2Server implementation (MS-SMB2 dialect 2.1)
// ===========================================================================
struct Smb2Server::Impl {
    explicit Impl(SmbdOptions o) : opts(std::move(o)) {}

    SmbdOptions opts;
    std::unique_ptr<IExportFs> fs;
    uint32_t export_id = 1;
    uint16_t bound_port = 0;
    std::atomic<bool> stop { false };
    std::atomic<int> tcp_l { -1 };
    std::thread accept_th;
    std::mutex conns_mu;
    std::set<int> conns;
    std::vector<std::thread> conn_ths;

    std::mutex mu;                 // all mutable session state below
    std::atomic<uint64_t> next_session { 1 };
    std::atomic<uint32_t> next_tree { 1 };
    std::atomic<uint64_t> next_open { 1 };
    struct Session { bool guest = false; bool pending = false; };
    std::unordered_map<uint64_t, Session> sessions;
    struct Tree { uint64_t sid = 0; };
    std::unordered_map<uint32_t, Tree> trees;
    struct Open {
        std::string rel;
        bool is_dir = false;
        bool delete_on_close = false;
        uint32_t tree_id = 0;
        size_t dir_index = 0;      // QUERY_DIRECTORY resume position
    };
    std::unordered_map<uint64_t, Open> opens;

    uint8_t server_guid[16] {};
    uint64_t start_time = 0;

    // ---- file id codec: {magic(4), export-id(4), open-id(8)} ----
    void encode_fid(uint8_t fid[16], uint64_t open_id) const {
        put_be32(fid + 0, FID_MAGIC);
        put_be32(fid + 4, export_id);
        put_be64(fid + 8, open_id);
    }
    uint32_t decode_fid(const uint8_t fid[16], uint64_t* open_id) {
        if (get_be32(fid + 0) != FID_MAGIC || get_be32(fid + 4) != export_id) return ST_INVALID_HANDLE;
        *open_id = get_be64(fid + 8);
        std::lock_guard<std::mutex> lk(mu);
        return opens.count(*open_id) ? ST_SUCCESS : ST_FILE_CLOSED;
    }
    bool have_session(uint64_t sid) {
        std::lock_guard<std::mutex> lk(mu);
        return sessions.count(sid) != 0;
    }
    // tree must exist and belong to the given session
    uint32_t tree_check(uint32_t tid, uint64_t sid) {
        std::lock_guard<std::mutex> lk(mu);
        auto t = trees.find(tid);
        if (t == trees.end()) return ST_NETWORK_NAME_DELETED;
        return t->second.sid == sid ? ST_SUCCESS : ST_NETWORK_NAME_DELETED;
    }

    // Normalize an SMB path (UTF-16LE, '\'-separated) into the
    // single-component-chain relative path of IExportFs ('/'-separated).
    // "" = export root. Returns an NT status (SUCCESS / OBJECT_NAME_INVALID).
    uint32_t normalize_path(const uint8_t* p, size_t bytes, std::string* rel) {
        std::string u8 = utf16_to_utf8(p, bytes);
        std::vector<std::string> comps;
        size_t i = 0;
        while (i < u8.size()) {
            while (i < u8.size() && u8[i] == '\\') ++i;
            size_t j = i;
            while (j < u8.size() && u8[j] != '\\') ++j;
            std::string c = u8.substr(i, j - i);
            i = j;
            if (c.empty() || c == ".") continue;
            if (c == ".." || c.size() > 255 || c.find('/') != std::string::npos)
                return ST_OBJECT_NAME_INVALID;
            comps.push_back(std::move(c));
        }
        std::string out;
        for (size_t k = 0; k < comps.size(); ++k) {
            if (k) out += '/';
            out += comps[k];
        }
        *rel = std::move(out);
        return ST_SUCCESS;
    }

    // ---- attribute encoders ----
    static uint32_t attr_of(const ExportAttr& a) {
        return a.type == 2 ? FILE_ATTR_DIRECTORY : FILE_ATTR_ARCHIVE;
    }
    static void put_times(uint8_t* p, const ExportAttr& a) {
        put_be64(p + 0, to_filetime(a.ctime_sec, a.ctime_nsec));
        put_be64(p + 8, to_filetime(a.atime_sec, a.atime_nsec));
        put_be64(p + 16, to_filetime(a.mtime_sec, a.mtime_nsec));
        put_be64(p + 24, to_filetime(a.ctime_sec, a.ctime_nsec));
    }
    static void put_alloc_eof(uint8_t* p, const ExportAttr& a) {
        put_be64(p + 0, alloc_round(a.size));
        put_be64(p + 8, a.size);
    }

    int stat_rel(const std::string& rel, ExportAttr* a) { return fs->stat(rel, a); }

    // ---- NTLMSSP minimal state machine (anonymous/guest context only) ----
    static bool is_ntlmssp(const uint8_t* p, size_t n) {
        return n >= 12 && std::memcmp(p, "NTLMSSP\0", 8) == 0;
    }
    static std::vector<uint8_t> ntlm_challenge(uint32_t req_flags) {
        // NTLMSSP CHALLENGE (type 2): empty target name/info, 8-byte challenge
        std::vector<uint8_t> b(48, 0);
        std::memcpy(b.data(), "NTLMSSP\0", 8);
        put_be32(b.data() + 8, 2);
        put_be32(b.data() + 20, req_flags | 0x00000205); // NTLM|UNICODE|REQUEST_TARGET
        std::random_device rd;
        uint64_t chal = (uint64_t(rd()) << 32) | uint64_t(rd());
        for (int i = 0; i < 8; ++i) b[24 + i] = uint8_t(chal >> (56 - 8 * i));
        return b;
    }
    static void put_sess_setup_rsp(std::vector<uint8_t>* out, uint16_t flags,
                                   const std::vector<uint8_t>& blob) {
        out->resize(8, 0);
        put_be16(out->data() + 0, 9);
        put_be16(out->data() + 2, flags);
        put_be16(out->data() + 4, uint16_t(SMB2_HDR + 8));
        put_be16(out->data() + 6, uint16_t(blob.size()));
        out->insert(out->end(), blob.begin(), blob.end());
    }

    // ---- command handlers; `body` is the request payload after the 64-byte
    // header; `out` receives the response payload. Returns the NT status. ----
    uint32_t h_negotiate(const uint8_t* body, size_t n, std::vector<uint8_t>* out) {
        if (n < 36) return ST_INVALID_PARAMETER;
        uint16_t dcount = get_be16(body + 2);
        if (n < 36 + size_t(dcount) * 2) return ST_INVALID_PARAMETER;
        uint16_t chosen = 0;
        for (uint16_t i = 0; i < dcount; ++i) {
            uint16_t d = get_be16(body + 36 + i * 2);
            if (d == SMB2_DIALECT_210) { chosen = d; break; }
            if (d == SMB2_DIALECT_202) chosen = d;
        }
        if (!chosen) return ST_INVALID_PARAMETER;
        out->clear();
        auto w16 = [&](uint16_t v) { size_t o = out->size(); out->resize(o + 2); put_be16(out->data() + o, v); };
        auto w32 = [&](uint32_t v) { size_t o = out->size(); out->resize(o + 4); put_be32(out->data() + o, v); };
        auto w64 = [&](uint64_t v) { size_t o = out->size(); out->resize(o + 8); put_be64(out->data() + o, v); };
        w16(65);                              // StructureSize (MS-SMB2 2.2.4)
        w16(1);                               // SecurityMode: signing enabled, not required
        w16(chosen);                          // DialectRevision
        w16(0);                               // NegotiateContextCount (MBZ pre-3.1.1)
        for (int i = 0; i < 16; ++i) out->push_back(server_guid[i]);
        w32(0);                               // Capabilities
        w32(MAXTransact); w32(MAXRead); w32(MAXWrite);
        struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
        w64(to_filetime(ts.tv_sec, int32_t(ts.tv_nsec)));
        w64(start_time);
        w16(uint16_t(SMB2_HDR + 64));         // SecurityBufferOffset
        w16(0);                               // SecurityBufferLength (empty; NTLMSSP via SESSION_SETUP)
        w32(0);                               // NegotiateContextOffset (Reserved pre-3.1.1)
        return ST_SUCCESS;
    }

    uint32_t h_session_setup(uint64_t* session_id, const uint8_t* body, size_t n,
                             std::vector<uint8_t>* out) {
        if (n < 24) return ST_INVALID_PARAMETER;
        uint16_t blob_off = get_be16(body + 12);
        uint16_t blob_len = get_be16(body + 14);
        const uint8_t* blob = nullptr;
        if (blob_len) {
            // offsets are absolute from the SMB2 header start (i.e. body - 64)
            if (blob_off < SMB2_HDR + 24 || size_t(blob_off) - SMB2_HDR + blob_len > n)
                return ST_INVALID_PARAMETER;
            blob = body + (blob_off - SMB2_HDR);
        }
        uint32_t req_flags = (blob && blob_len >= 16 && is_ntlmssp(blob, blob_len))
                                 ? get_be32(blob + 12) : 0;
        std::lock_guard<std::mutex> lk(mu);
        auto it = sessions.find(*session_id);
        if (it == sessions.end()) {
            *session_id |= (next_session.fetch_add(1) << 32) | 0x5350000000000000ULL;
            if (*session_id == 0) *session_id = 1;
            sessions[*session_id] = Session {};
            it = sessions.find(*session_id);
        }
        if (blob && blob_len >= 12 && is_ntlmssp(blob, blob_len)) {
            uint32_t type = get_be32(blob + 8);
            if (type == 1) {
                // NTLMSSP NEGOTIATE -> CHALLENGE; session stays pending
                it->second.pending = true;
                put_sess_setup_rsp(out, 0, ntlm_challenge(req_flags));
                return ST_MORE_PROCESSING_REQUIRED;
            }
            if (type == 3) {
                // NTLMSSP AUTHENTICATE -> guest context: no secrets are kept or
                // checked anywhere (Canon; ADR-119 §2.3)
                it->second.pending = false;
                it->second.guest = true;
                put_sess_setup_rsp(out, 1, {});   // SMB2_SESSION_FLAG_IS_GUEST
                return ST_SUCCESS;
            }
            return ST_INVALID_PARAMETER;
        }
        if (it->second.pending) return ST_MORE_PROCESSING_REQUIRED;
        // empty security buffer: anonymous null session (v1)
        it->second.guest = true;
        put_sess_setup_rsp(out, 3, {});           // IS_GUEST | IS_NULL
        return ST_SUCCESS;
    }

    uint32_t h_tree_connect(uint64_t sid, const uint8_t* body, size_t n, uint32_t* tree_id,
                            std::vector<uint8_t>* out) {
        if (n < 8) return ST_INVALID_PARAMETER;
        uint16_t off = get_be16(body + 4);
        uint16_t len = get_be16(body + 6);
        if (len == 0 || off < SMB2_HDR + 8 || size_t(off) - SMB2_HDR + len > n)
            return ST_INVALID_PARAMETER;
        std::string path = utf16_to_utf8(body + (off - SMB2_HDR), len);
        size_t pos = path.rfind('\\');
        std::string share = pos == std::string::npos ? path : path.substr(pos + 1);
        if (share != opts.share_name) return ST_BAD_NETWORK_NAME;
        uint32_t tid;
        {
            std::lock_guard<std::mutex> lk(mu);
            tid = next_tree.fetch_add(1);
            trees[tid] = Tree { sid };
        }
        *tree_id = tid;
        out->resize(16, 0);
        put_be16(out->data() + 0, 16);
        out->at(2) = 0x01;                    // SMB2_SHARE_TYPE_DISK
        out->at(3) = 0;
        put_be32(out->data() + 4, 0x30);      // ShareFlags (informational)
        put_be32(out->data() + 8, 0);         // Capabilities
        put_be32(out->data() + 12, 0x001F01FF); // MaximalAccess: FILE_ALL_ACCESS
        return ST_SUCCESS;
    }

    // create/open disposition engine against IExportFs
    uint32_t do_create(uint32_t tree_id, const std::string& rel, uint32_t access, uint32_t dispo,
                       uint32_t options, uint64_t* open_id, uint32_t* create_action,
                       ExportAttr* result) {
        const bool want_dir = options & FILE_DIRECTORY_FILE;
        const bool want_file = options & FILE_NON_DIRECTORY_FILE;
        const bool del_on_close = options & FILE_DELETE_ON_CLOSE;
        const bool need_write = access & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES |
                                          GENERIC_WRITE | GENERIC_ALL | FILE_DELETE);
        if (opts.readonly && (need_write || del_on_close)) return ST_MEDIA_WRITE_PROTECTED;

        ExportAttr ex {};
        int rc = stat_rel(rel, &ex);
        const bool exists = rc == 0;
        if (rc != 0 && rc != -ENOENT) return errno_to_nt(-rc);
        if (exists && ex.type == 2 && want_file) return ST_FILE_IS_A_DIRECTORY;
        if (exists && ex.type != 2 && want_dir) return ST_NOT_A_DIRECTORY;

        uint32_t action = FILE_OPENED;
        switch (dispo) {
        case FILE_SUPERSEDE:
            if (exists) {
                if (opts.readonly) return ST_MEDIA_WRITE_PROTECTED;
                rc = ex.type == 2 ? fs->rmdir(rel) : fs->remove(rel);
                if (rc != 0) return errno_to_nt(-rc);
            }
            rc = want_dir ? fs->mkdir(rel, 0755) : fs->create(rel, 0644, false);
            if (rc != 0) return errno_to_nt(-rc);
            action = FILE_CREATED;
            break;
        case FILE_OPEN:
            if (!exists) return ST_OBJECT_NAME_NOT_FOUND;
            break;
        case FILE_CREATE:
            if (exists) return ST_OBJECT_NAME_COLLISION;
            rc = want_dir ? fs->mkdir(rel, 0755) : fs->create(rel, 0644, false);
            if (rc != 0) return errno_to_nt(-rc);
            action = FILE_CREATED;
            break;
        case FILE_OPEN_IF:
            if (!exists) {
                rc = want_dir ? fs->mkdir(rel, 0755) : fs->create(rel, 0644, false);
                if (rc != 0) return errno_to_nt(-rc);
                action = FILE_CREATED;
            }
            break;
        case FILE_OVERWRITE:
            if (!exists) return ST_OBJECT_NAME_NOT_FOUND;
            if (opts.readonly) return ST_MEDIA_WRITE_PROTECTED;
            {
                ExportSetattr sa {}; sa.set_size = true; sa.size = 0;
                rc = fs->setattr(rel, sa);
                if (rc != 0) return errno_to_nt(-rc);
            }
            action = FILE_OVERWRITTEN;
            break;
        case FILE_OVERWRITE_IF:
            if (exists) {
                if (opts.readonly) return ST_MEDIA_WRITE_PROTECTED;
                ExportSetattr sa {}; sa.set_size = true; sa.size = 0;
                rc = fs->setattr(rel, sa);
                if (rc != 0) return errno_to_nt(-rc);
                action = FILE_OVERWRITTEN;
            } else {
                rc = want_dir ? fs->mkdir(rel, 0755) : fs->create(rel, 0644, false);
                if (rc != 0) return errno_to_nt(-rc);
                action = FILE_CREATED;
            }
            break;
        default:
            return ST_INVALID_PARAMETER;
        }
        ExportAttr post {};
        rc = stat_rel(rel, &post);
        if (rc != 0) return errno_to_nt(-rc);
        const uint64_t oid = next_open.fetch_add(1);
        {
            std::lock_guard<std::mutex> lk(mu);
            Open op {};
            op.rel = rel;
            op.is_dir = post.type == 2;
            op.delete_on_close = del_on_close;
            op.tree_id = tree_id;
            opens[oid] = std::move(op);
        }
        *open_id = oid;
        *create_action = action;
        *result = post;
        return ST_SUCCESS;
    }

    uint32_t h_create(uint32_t tree_id, const uint8_t* body, size_t n, std::vector<uint8_t>* out) {
        if (n < 56) return ST_INVALID_PARAMETER;
        uint32_t access = get_be32(body + 24);
        uint32_t dispo = get_be32(body + 36);
        uint32_t options = get_be32(body + 40);
        uint16_t name_off = get_be16(body + 44);
        uint16_t name_len = get_be16(body + 46);
        uint32_t cc_len = get_be32(body + 52);
        if (cc_len != 0) return ST_NOT_IMPLEMENTED;   // create contexts: v1 limitation
        if (name_len == 0 || name_off < SMB2_HDR + 56 || size_t(name_off) - SMB2_HDR + name_len > n)
            return ST_INVALID_PARAMETER;
        std::string rel;
        uint32_t st = normalize_path(body + (name_off - SMB2_HDR), name_len, &rel);
        if (st != ST_SUCCESS) return st;
        uint64_t oid = 0; uint32_t action = 0; ExportAttr res {};
        st = do_create(tree_id, rel, access, dispo, options, &oid, &action, &res);
        if (st != ST_SUCCESS) return st;
        uint8_t fid[16]; encode_fid(fid, oid);
        out->resize(88, 0);                    // StructureSize 89 counts itself
        put_be16(out->data() + 0, 89);
        out->at(2) = 0;                        // OplockLevel: NONE
        out->at(3) = 0;
        put_be32(out->data() + 4, action);
        put_times(out->data() + 8, res);
        put_alloc_eof(out->data() + 40, res);
        put_be32(out->data() + 56, attr_of(res));
        put_be32(out->data() + 60, 0);         // Reserved2
        std::memcpy(out->data() + 64, fid, 16);
        put_be32(out->data() + 80, 0);         // CreateContextsOffset
        put_be32(out->data() + 84, 0);         // CreateContextsLength
        return ST_SUCCESS;
    }

    uint32_t h_read(const uint8_t* body, size_t n, std::vector<uint8_t>* out) {
        if (n < 48) return ST_INVALID_PARAMETER;
        uint32_t len = get_be32(body + 4);
        uint64_t off = get_be64(body + 8);
        uint64_t oid = 0;
        uint32_t st = decode_fid(body + 16, &oid);
        if (st != ST_SUCCESS) return st;
        if (len > MAXRead) return ST_INVALID_PARAMETER;
        Open op;
        {
            std::lock_guard<std::mutex> lk(mu);
            op = opens[oid];
        }
        if (op.is_dir) return ST_INVALID_PARAMETER;
        int fd = fs->open(op.rel, O_RDONLY, 0);
        if (fd < 0) return errno_to_nt(-fd);
        std::vector<uint8_t> data(len);
        ssize_t got = len ? fs->read(fd, off, data.data(), len) : 0;
        fs->close(fd);
        if (got < 0) return errno_to_nt(int(-got));
        out->resize(16 + size_t(got), 0);
        put_be16(out->data() + 0, 17);
        out->at(2) = uint8_t(SMB2_HDR + 16);   // DataOffset
        out->at(3) = 0;
        put_be32(out->data() + 4, uint32_t(got));
        put_be32(out->data() + 8, 0);          // DataRemaining
        put_be32(out->data() + 12, 0);         // Flags
        std::memcpy(out->data() + 16, data.data(), size_t(got));
        if (got == 0 && len != 0) return ST_END_OF_FILE;   // at or beyond EOF: header, no data
        return ST_SUCCESS;
    }

    uint32_t h_write(const uint8_t* body, size_t n, std::vector<uint8_t>* out) {
        if (n < 48) return ST_INVALID_PARAMETER;
        uint16_t data_off = get_be16(body + 2);
        uint32_t len = get_be32(body + 4);
        uint64_t off = get_be64(body + 8);
        uint64_t oid = 0;
        uint32_t st = decode_fid(body + 16, &oid);
        if (st != ST_SUCCESS) return st;
        if (len > MAXWrite) return ST_INVALID_PARAMETER;
        if (len && (data_off < SMB2_HDR + 48 || size_t(data_off) - SMB2_HDR + len > n))
            return ST_INVALID_PARAMETER;
        Open op;
        {
            std::lock_guard<std::mutex> lk(mu);
            op = opens[oid];
        }
        if (op.is_dir) return ST_FILE_IS_A_DIRECTORY;
        if (opts.readonly) return ST_MEDIA_WRITE_PROTECTED;
        int fd = fs->open(op.rel, O_WRONLY, 0);
        if (fd < 0) return errno_to_nt(-fd);
        ssize_t wr = len ? fs->write(fd, off, body + (data_off - SMB2_HDR), len) : 0;
        int flush_rc = wr >= 0 ? fs->flush(fd) : 0;
        fs->close(fd);
        if (wr < 0) return errno_to_nt(int(-wr));
        if (flush_rc != 0) return errno_to_nt(-flush_rc);
        out->resize(16, 0);
        put_be16(out->data() + 0, 17);
        out->at(2) = 0;
        out->at(3) = 0;
        put_be32(out->data() + 4, uint32_t(wr));   // DataLength
        return ST_SUCCESS;
    }

    uint32_t h_close(const uint8_t* body, size_t n, std::vector<uint8_t>* out) {
        if (n < 24) return ST_INVALID_PARAMETER;
        uint16_t flags = get_be16(body + 2);
        uint64_t oid = 0;
        uint32_t st = decode_fid(body + 8, &oid);
        if (st != ST_SUCCESS) return st;
        Open op;
        {
            std::lock_guard<std::mutex> lk(mu);
            op = opens[oid];
            opens.erase(oid);
        }
        bool deleted = false;
        if (op.delete_on_close) {
            if (opts.readonly) return ST_MEDIA_WRITE_PROTECTED;
            int rc = op.is_dir ? fs->rmdir(op.rel) : fs->remove(op.rel);
            if (rc != 0 && rc != -ENOENT) return errno_to_nt(-rc);
            deleted = true;
        }
        ExportAttr a {};
        const bool want_attr = (flags & 0x0001) && !deleted;   // SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB
        const bool have = want_attr && stat_rel(op.rel, &a) == 0;
        out->resize(60, 0);
        put_be16(out->data() + 0, 60);
        put_be16(out->data() + 2, deleted ? 0x0001 : 0x0000);
        put_be32(out->data() + 4, 0);          // Reserved
        if (have) {
            put_times(out->data() + 8, a);
            put_alloc_eof(out->data() + 40, a);
            put_be32(out->data() + 56, attr_of(a));
        }
        return ST_SUCCESS;
    }

    uint32_t h_flush(const uint8_t* body, size_t n, std::vector<uint8_t>* out) {
        if (n < 20) return ST_INVALID_PARAMETER;
        uint64_t oid = 0;
        uint32_t st = decode_fid(body + 8, &oid);
        if (st != ST_SUCCESS) return st;
        (void)oid;
        out->resize(4, 0);
        put_be16(out->data() + 0, 4);
        put_be16(out->data() + 2, 0);
        return ST_SUCCESS;
    }

    uint32_t h_query_directory(const uint8_t* body, size_t n, std::vector<uint8_t>* out) {
        if (n < 32) return ST_INVALID_PARAMETER;
        uint8_t info_class = body[2];
        uint8_t flags = body[3];
        uint32_t file_index = get_be32(body + 4);
        uint64_t oid = 0;
        uint32_t st = decode_fid(body + 8, &oid);
        if (st != ST_SUCCESS) return st;
        uint16_t name_off = get_be16(body + 24);
        uint16_t name_len = get_be16(body + 26);
        uint32_t out_len = get_be32(body + 28);
        if (out_len == 0 || out_len > SMB2_MAX_MSG) return ST_INVALID_PARAMETER;
        std::string pattern = "*";
        if (name_len) {
            if (name_off < SMB2_HDR + 32 || size_t(name_off) - SMB2_HDR + name_len > n)
                return ST_INVALID_PARAMETER;
            pattern = utf16_to_utf8(body + (name_off - SMB2_HDR), name_len);
            if (pattern.empty()) pattern = "*";
        }
        Open op;
        {
            std::lock_guard<std::mutex> lk(mu);
            op = opens[oid];
        }
        if (!op.is_dir) return ST_INVALID_PARAMETER;
        std::vector<ExportDirent> ents;
        int rc = fs->readdir(op.rel, &ents);
        if (rc != 0) return errno_to_nt(-rc);
        size_t start;
        {
            std::lock_guard<std::mutex> lk(mu);
            auto it = opens.find(oid);
            start = (flags & SL_INDEX_SPECIFIED) ? size_t(file_index) : it->second.dir_index;
            if (flags & SL_RESTART_SCAN) start = 0;
        }
        if (start > ents.size()) return ST_NO_MORE_FILES;

        size_t fixed;
        switch (info_class) {
        case FC_FILE_NAMES_INFORMATION: fixed = 12; break;
        case FC_FILE_DIRECTORY_INFORMATION: fixed = 64; break;
        case FC_FILE_FULL_DIRECTORY_INFORMATION: fixed = 68; break;
        case FC_FILE_BOTH_DIRECTORY_INFORMATION: fixed = 94; break;
        case FC_FILE_ID_BOTH_DIRECTORY_INFORMATION: fixed = 104; break;
        default: return ST_INVALID_PARAMETER;
        }

        std::vector<uint8_t> buf;
        size_t prev = std::string::npos;
        size_t i = start;
        bool emitted = false;
        for (; i < ents.size(); ++i) {
            if (!wild_match(pattern, ents[i].name)) continue;
            const std::string child = op.rel.empty() ? ents[i].name : op.rel + "/" + ents[i].name;
            ExportAttr ea {};
            const bool have = stat_rel(child, &ea) == 0;
            const uint32_t attr = have ? attr_of(ea) : FILE_ATTR_ARCHIVE;
            const uint64_t eof = have ? ea.size : 0;
            const uint64_t alloc = alloc_round(eof);
            const uint64_t fid = have ? ea.file_id : ents[i].file_id;
            const std::string u16 = utf8_to_utf16le(ents[i].name);
            const size_t esz = (fixed + u16.size() + 7u) & ~size_t(7u);
            if (buf.size() + esz > out_len) {
                if (!emitted) return ST_BUFFER_OVERFLOW;
                break;
            }
            const size_t base = buf.size();
            buf.resize(base + esz, 0);
            if (prev != std::string::npos) put_be32(buf.data() + prev, uint32_t(base - prev));
            put_be32(buf.data() + base + 0, 0);            // NextEntryOffset (patched by next entry)
            put_be32(buf.data() + base + 4, uint32_t(i));  // FileIndex
            if (fixed >= 64) {
                put_be64(buf.data() + base + 8, have ? to_filetime(ea.ctime_sec, ea.ctime_nsec) : 0);
                put_be64(buf.data() + base + 16, have ? to_filetime(ea.atime_sec, ea.atime_nsec) : 0);
                put_be64(buf.data() + base + 24, have ? to_filetime(ea.mtime_sec, ea.mtime_nsec) : 0);
                put_be64(buf.data() + base + 32, have ? to_filetime(ea.ctime_sec, ea.ctime_nsec) : 0);
                put_be64(buf.data() + base + 40, alloc);
                put_be64(buf.data() + base + 48, eof);
                put_be32(buf.data() + base + 56, attr);
                put_be32(buf.data() + base + 60, uint32_t(u16.size()));
            }
            if (fixed >= 68 && fixed < 94) put_be32(buf.data() + base + 64, 0);   // EaSize
            if (fixed == 94) { put_be32(buf.data() + base + 64, 0); buf[base + 68] = 0; } // EaSize, ShortNameLength
            if (fixed == 104) {
                put_be32(buf.data() + base + 64, 0);       // EaSize
                buf[base + 68] = 0;                        // ShortNameLength
                put_be64(buf.data() + base + 96, fid);     // FileId
            }
            std::memcpy(buf.data() + base + fixed, u16.data(), u16.size());
            prev = base;
            emitted = true;
            if (flags & SL_RETURN_SINGLE_ENTRY) { ++i; break; }
        }
        if (!emitted) return ST_NO_MORE_FILES;
        {
            std::lock_guard<std::mutex> lk(mu);
            auto it = opens.find(oid);
            if (it != opens.end()) it->second.dir_index = i;
        }
        out->resize(8, 0);
        put_be16(out->data() + 0, 9);
        put_be16(out->data() + 2, uint16_t(SMB2_HDR + 8));
        put_be32(out->data() + 4, uint32_t(buf.size()));
        out->insert(out->end(), buf.begin(), buf.end());
        return ST_SUCCESS;
    }

    uint32_t h_query_info(const uint8_t* body, size_t n, std::vector<uint8_t>* out) {
        if (n < 37) return ST_INVALID_PARAMETER;   // packed fixed part (linux-6.18 fs/smb)
        uint8_t info_type = body[2];
        uint8_t info_class = body[3];
        uint32_t out_len = get_be32(body + 4);
        uint64_t oid = 0;
        uint32_t st = decode_fid(body + 21, &oid);
        if (st != ST_SUCCESS) return st;
        if (info_type != 0x01) return ST_NOT_IMPLEMENTED;   // FILESYSTEM/SECURITY/QUOTA: v1 limitation
        Open op;
        {
            std::lock_guard<std::mutex> lk(mu);
            op = opens[oid];
        }
        ExportAttr a {};
        int rc = stat_rel(op.rel, &a);
        if (rc != 0) return errno_to_nt(-rc);
        std::vector<uint8_t> buf;
        auto fits = [&](size_t sz) { return sz <= out_len; };
        switch (info_class) {
        case FC_FILE_BASIC_INFORMATION: {
            if (!fits(40)) return ST_BUFFER_OVERFLOW;
            buf.resize(40, 0);
            put_times(buf.data(), a);
            put_be32(buf.data() + 36, attr_of(a));
            break; }
        case FC_FILE_STANDARD_INFORMATION: {
            if (!fits(24)) return ST_BUFFER_OVERFLOW;
            buf.resize(24, 0);
            put_alloc_eof(buf.data(), a);
            put_be32(buf.data() + 16, 1);                 // number of links
            buf[20] = 0; buf[21] = a.type == 2 ? 1 : 0;   // delete pending / directory
            break; }
        case FC_FILE_INTERNAL_INFORMATION: {
            if (!fits(8)) return ST_BUFFER_OVERFLOW;
            buf.resize(8, 0);
            put_be64(buf.data(), a.file_id);
            break; }
        case FC_FILE_NETWORK_OPEN_INFORMATION: {
            if (!fits(56)) return ST_BUFFER_OVERFLOW;
            buf.resize(56, 0);
            put_times(buf.data(), a);
            put_alloc_eof(buf.data() + 32, a);
            put_be32(buf.data() + 48, attr_of(a));
            put_be32(buf.data() + 52, 0);
            break; }
        case FC_FILE_ALL_INFORMATION: {
            const std::string u16 = utf8_to_utf16le(op.rel);
            const size_t fixed = 40 + 24 + 8 + 4 + 4 + 8 + 4 + 4 + 4;   // 100, then FileName
            if (!fits(fixed + u16.size())) return ST_BUFFER_OVERFLOW;
            buf.assign(fixed + u16.size(), 0);
            put_times(buf.data(), a);
            put_be32(buf.data() + 36, attr_of(a));
            put_alloc_eof(buf.data() + 40, a);
            put_be32(buf.data() + 64, 1);                 // number of links
            buf[68] = 0; buf[69] = a.type == 2 ? 1 : 0;
            put_be64(buf.data() + 72, a.file_id);         // internal information
            put_be32(buf.data() + 80, 0x001F01FF);        // access flags
            put_be64(buf.data() + 88, 0);                 // position
            put_be32(buf.data() + 96, uint32_t(u16.size())); // name information length
            std::memcpy(buf.data() + 100, u16.data(), u16.size());
            break; }
        case FC_FILE_NAME_INFORMATION: {
            const std::string u16 = utf8_to_utf16le(op.rel);
            if (!fits(4 + u16.size())) return ST_BUFFER_OVERFLOW;
            buf.resize(4 + u16.size(), 0);
            put_be32(buf.data(), uint32_t(u16.size()));
            std::memcpy(buf.data() + 4, u16.data(), u16.size());
            break; }
        default:
            return ST_NOT_IMPLEMENTED;
        }
        out->resize(8, 0);
        put_be16(out->data() + 0, 9);
        put_be16(out->data() + 2, uint16_t(SMB2_HDR + 8));
        put_be32(out->data() + 4, uint32_t(buf.size()));
        out->insert(out->end(), buf.begin(), buf.end());
        return ST_SUCCESS;
    }

    // ---- dispatch one request message; fills `resp` (header + payload) ----
    void dispatch(const uint8_t* msg, size_t n, std::vector<uint8_t>* resp) {
        uint32_t status = ST_SUCCESS;
        std::vector<uint8_t> payload;
        uint16_t cmd = 0, credit_req = 1;
        uint32_t tree_id = 0;
        uint64_t msg_id = 0, session_id = 0;

        if (n < SMB2_HDR || std::memcmp(msg, "\xfeSMB", 4) != 0 || get_be16(msg + 4) != SMB2_HDR) {
            // cannot build a meaningful SMB2 reply (garbage): drop at the caller
            resp->clear();
            return;
        }
        cmd = get_be16(msg + 12);
        credit_req = get_be16(msg + 14);
        msg_id = get_be64(msg + 24);
        tree_id = get_be32(msg + 36);
        session_id = get_be64(msg + 40);
        const uint8_t* body = msg + SMB2_HDR;
        const size_t blen = n - SMB2_HDR;

        switch (cmd) {
        case SMB2_NEGOTIATE:
            status = h_negotiate(body, blen, &payload);
            break;
        case SMB2_SESSION_SETUP: {
            uint64_t sid = session_id;
            status = h_session_setup(&sid, body, blen, &payload);
            session_id = sid;
            break; }
        case SMB2_LOGOFF: {
            if (!have_session(session_id)) { status = ST_USER_SESSION_DELETED; break; }
            std::vector<uint32_t> tids;
            {
                std::lock_guard<std::mutex> lk(mu);
                sessions.erase(session_id);
                for (const auto& t : trees) if (t.second.sid == session_id) tids.push_back(t.first);
                for (uint32_t t : tids) trees.erase(t);
                for (auto o = opens.begin(); o != opens.end();) {
                    bool hit = std::find(tids.begin(), tids.end(), o->second.tree_id) != tids.end();
                    o = hit ? opens.erase(o) : ++o;
                }
            }
            payload.resize(4, 0); put_be16(payload.data(), 4); put_be16(payload.data() + 2, 0);
            break; }
        case SMB2_TREE_CONNECT:
            if (!have_session(session_id)) { status = ST_USER_SESSION_DELETED; break; }
            status = h_tree_connect(session_id, body, blen, &tree_id, &payload);
            break;
        case SMB2_TREE_DISCONNECT: {
            uint32_t vst = tree_check(tree_id, session_id);
            if (vst != ST_SUCCESS) { status = vst; break; }
            std::lock_guard<std::mutex> lk(mu);
            trees.erase(tree_id);
            for (auto o = opens.begin(); o != opens.end();) {
                o = o->second.tree_id == tree_id ? opens.erase(o) : ++o;
            }
            payload.resize(4, 0); put_be16(payload.data(), 4); put_be16(payload.data() + 2, 0);
            break; }
        case SMB2_CREATE: {
            uint32_t vst = tree_check(tree_id, session_id);
            if (vst != ST_SUCCESS) { status = vst; break; }
            status = h_create(tree_id, body, blen, &payload);
            break; }
        case SMB2_CLOSE: {
            uint32_t vst = tree_check(tree_id, session_id);
            if (vst != ST_SUCCESS) { status = vst; break; }
            status = h_close(body, blen, &payload);
            break; }
        case SMB2_FLUSH: {
            uint32_t vst = tree_check(tree_id, session_id);
            if (vst != ST_SUCCESS) { status = vst; break; }
            status = h_flush(body, blen, &payload);
            break; }
        case SMB2_READ: {
            uint32_t vst = tree_check(tree_id, session_id);
            if (vst != ST_SUCCESS) { status = vst; break; }
            status = h_read(body, blen, &payload);
            break; }
        case SMB2_WRITE: {
            uint32_t vst = tree_check(tree_id, session_id);
            if (vst != ST_SUCCESS) { status = vst; break; }
            status = h_write(body, blen, &payload);
            break; }
        case SMB2_ECHO:
            payload.resize(blen < 4 ? 4 : blen, 0);
            put_be16(payload.data(), 4); put_be16(payload.data() + 2, 0);
            if (blen > 4) std::memcpy(payload.data() + 4, body + 4, blen - 4);
            break;
        case SMB2_QUERY_DIRECTORY: {
            uint32_t vst = tree_check(tree_id, session_id);
            if (vst != ST_SUCCESS) { status = vst; break; }
            status = h_query_directory(body, blen, &payload);
            break; }
        case SMB2_QUERY_INFO: {
            uint32_t vst = tree_check(tree_id, session_id);
            if (vst != ST_SUCCESS) { status = vst; break; }
            status = h_query_info(body, blen, &payload);
            break; }
        default:
            status = ST_INVALID_DEVICE_REQUEST;
            break;
        }

        resp->assign(SMB2_HDR, 0);
        std::memcpy(resp->data(), "\xfeSMB", 4);
        put_be16(resp->data() + 4, SMB2_HDR);
        put_be16(resp->data() + 6, 0);                       // credit charge
        put_be32(resp->data() + 8, status);
        put_be16(resp->data() + 12, cmd);
        put_be16(resp->data() + 14, credit_req ? credit_req : 1); // credit grant
        put_be32(resp->data() + 16, SMB2_FLAGS_SERVER_TO_REDIR);
        put_be32(resp->data() + 20, 0);                      // next command
        put_be64(resp->data() + 24, msg_id);
        put_be32(resp->data() + 32, 0);                      // reserved / async id
        put_be32(resp->data() + 36, tree_id);
        put_be64(resp->data() + 40, session_id);
        // signature (16 bytes at 48) stays zero: signing not negotiated (v1)
        resp->insert(resp->end(), payload.begin(), payload.end());
        trace("SQSMBD cmd=0x%04x status=0x%08x msg=%llu tree=%u payload=%zu",
              cmd, status, (unsigned long long)msg_id, tree_id, payload.size());
    }

    void serve_conn(int c) {
        {
            std::lock_guard<std::mutex> lk(conns_mu);
            conns.insert(c);
        }
        uint8_t nb[4];
        while (!stop.load()) {
            if (read_full_to(c, nb, 4, 15000) != 0) break;
            if (nb[0] != 0x00) break;                          // NBSS session message only
            uint32_t mlen = (uint32_t(nb[1]) << 16) | (uint32_t(nb[2]) << 8) | uint32_t(nb[3]);
            if (mlen < SMB2_HDR || mlen > SMB2_MAX_MSG) break;
            std::vector<uint8_t> req(mlen);
            if (read_full_to(c, req.data(), mlen, 10000) != 0) break;
            // compound chain: walk NextCommand, answer each request sequentially
            std::vector<uint8_t> chain;
            uint32_t off = 0;
            int hops = 0;
            bool garbled = false;
            while (off + SMB2_HDR <= mlen && hops++ < 16) {
                uint32_t next = get_be32(req.data() + off + 20);
                uint32_t cur_len = next ? next : (mlen - off);
                std::vector<uint8_t> resp;
                dispatch(req.data() + off, cur_len, &resp);
                if (resp.empty()) { garbled = true; break; }
                size_t base = chain.size();
                chain.insert(chain.end(), resp.begin(), resp.end());
                if (next) {
                    size_t aligned = (resp.size() + 7u) & ~size_t(7u);
                    chain.resize(base + aligned, 0);
                    put_be32(chain.data() + base + 20, uint32_t(aligned));
                    off += next;
                } else {
                    break;
                }
            }
            if (garbled || chain.empty()) break;               // garbage -> drop (qtafs model)
            uint8_t out_nb[4];
            out_nb[0] = 0x00;
            out_nb[1] = uint8_t(chain.size() >> 16);
            out_nb[2] = uint8_t(chain.size() >> 8);
            out_nb[3] = uint8_t(chain.size());
            if (write_full_to(c, out_nb, 4, 3000) != 0 || write_full_to(c, chain.data(), chain.size(), 15000) != 0) break;
        }
        close(c);
        std::lock_guard<std::mutex> lk(conns_mu);
        conns.erase(c);
    }

    void accept_loop() {
        while (!stop.load()) {
            const int l = tcp_l.load();
            if (l < 0) break;
            if (wait_fd(l, POLLIN, 200) != 0) continue;
            int c = accept4(l, nullptr, nullptr, SOCK_CLOEXEC);
            if (c < 0) continue;
            int one = 1;
            setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            std::lock_guard<std::mutex> lk(conns_mu);
            conn_ths.emplace_back([this, c] { serve_conn(c); });
        }
    }

    int start(std::string* err) {
        std::string e;
        if (opts.export_fs) {
            // ownership transfers to the server (same lifetime as a built one)
            fs = std::unique_ptr<IExportFs>(opts.export_fs);
        } else {
            fs = make_export_fs(opts.backend, opts.export_path, opts.readonly, &e);
        }
        if (!fs) { if (err) *err = e; return -1; }
        const int l = tcp_listen_on(opts.bind_ip, opts.port, 64, &e);
        tcp_l.store(l);
        if (l < 0) { if (err) *err = e; return -1; }
        struct sockaddr_in la {};
        socklen_t ll = sizeof(la);
        if (getsockname(l, reinterpret_cast<struct sockaddr*>(&la), &ll) == 0)
            bound_port = ntohs(la.sin_port);
        std::random_device rd;
        for (int i = 0; i < 16; ++i) server_guid[i] = uint8_t(rd());
        struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
        start_time = to_filetime(ts.tv_sec, int32_t(ts.tv_nsec));
        signal(SIGPIPE, SIG_IGN);
        accept_th = std::thread([this] { accept_loop(); });
        std::fprintf(stderr, "SQSMBD-READY port=%u backend=%s export=%s share=%s readonly=%d\n",
                     unsigned(bound_port), fs->name(), opts.export_path.c_str(),
                     opts.share_name.c_str(), int(opts.readonly));
        return 0;
    }

    void stop_all() {
        if (stop.exchange(true)) return;
        const int l = tcp_l.exchange(-1);
        if (l >= 0) { shutdown(l, SHUT_RDWR); close(l); }
        {
            std::lock_guard<std::mutex> lk(conns_mu);
            for (int c : conns) shutdown(c, SHUT_RDWR);
        }
        if (accept_th.joinable()) accept_th.join();
        std::vector<std::thread> ths;
        {
            std::lock_guard<std::mutex> lk(conns_mu);
            ths.swap(conn_ths);
        }
        for (auto& t : ths) if (t.joinable()) t.join();
    }
};

Smb2Server::Smb2Server(SmbdOptions opts) : impl_(new Impl(std::move(opts))) {}
Smb2Server::~Smb2Server() { impl_->stop_all(); delete impl_; }
int Smb2Server::start(std::string* err) { return impl_->start(err); }
void Smb2Server::stop() { impl_->stop_all(); }
bool Smb2Server::running() const { return impl_->tcp_l.load() >= 0 && !impl_->stop.load(); }
uint16_t Smb2Server::port() const { return impl_->bound_port; }
const SmbdOptions& Smb2Server::options() const { return impl_->opts; }

} // namespace squfs
