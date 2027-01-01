// SPDX-License-Identifier: GPL-3.0
// test_rest — SQUFS REST gateway (Stage 5, task b): E2E over a live embedded
// HTTP server on 127.0.0.1: the full CLI workflow through the API
// (mkimg -> publish(create/truncate/raw-write) -> raw read-back -> snapshot ->
// probe -> teleport export/import -> rep group/epoch ops), error mapping
// (400/404/409), and a concurrent read fan-in against the multithreaded
// server (TSan contour target).
#include "squfs_rest.h"
#include "squfs01.h"
#include "test_util.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <map>
#include <string>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace squfs;

namespace {

struct HttpResp {
    int status = 0;
    std::string body;
};

class HttpClient {
public:
    explicit HttpClient(uint16_t port) : port_(port) {}

    HttpResp request(const std::string& method, const std::string& target,
                     const std::string& body = "") {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd >= 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port_);
        CHECK(::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
        CHECK(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        std::string req = method + " " + target + " HTTP/1.1\r\nHost: 127.0.0.1\r\n";
        if (!body.empty()) req += "Content-Type: application/json\r\n";
        req += "Content-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n";
        req += body;
        size_t off = 0;
        while (off < req.size()) {
            ssize_t n = ::send(fd, req.data() + off, req.size() - off, MSG_NOSIGNAL);
            CHECK(n > 0);
            off += static_cast<size_t>(n);
        }
        std::string resp;
        char buf[8192];
        for (;;) {
            ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            resp.append(buf, static_cast<size_t>(n));
        }
        ::close(fd);
        size_t hend = resp.find("\r\n\r\n");
        CHECK(hend != std::string::npos);
        HttpResp r;
        CHECK(std::sscanf(resp.c_str(), "HTTP/1.1 %d", &r.status) == 1);
        r.body = resp.substr(hend + 4);
        return r;
    }

private:
    uint16_t port_;
};

bool has(const std::string& body, const std::string& needle) {
    return body.find(needle) != std::string::npos;
}

std::vector<uint8_t> pattern_buf(uint32_t seed, size_t len) {
    std::vector<uint8_t> b(len);
    fill_pattern(b.data(), b.size(), seed);
    return b;
}

// Extract "\"<key>\": <number>" (with either spacing) from a flat JSON body.
uint64_t json_u64(const std::string& body, const std::string& key) {
    std::string pat = "\"" + key + "\":";
    size_t p = body.find(pat);
    CHECK(p != std::string::npos);
    p += pat.size();
    while (p < body.size() && (body[p] == ' ' || body[p] == '\t')) ++p;
    size_t e = p;
    while (e < body.size() && (std::isdigit(static_cast<unsigned char>(body[e])))) ++e;
    CHECK(e > p);
    return std::strtoull(body.substr(p, e - p).c_str(), nullptr, 10);
}

std::string json_str(const std::string& body, const std::string& key) {
    std::string pat = "\"" + key + "\":";
    size_t p = body.find(pat);
    CHECK(p != std::string::npos);
    p += pat.size();
    while (p < body.size() && (body[p] == ' ' || body[p] == '\t')) ++p;
    CHECK(p < body.size() && body[p] == '"');
    ++p;
    size_t e = body.find('"', p);
    CHECK(e != std::string::npos);
    return body.substr(p, e - p);
}

} // namespace

int main() {
    crypto_init();
    const std::string dir = make_temp_dir("rest");
    {
        RestServer srv(dir);
        std::string err;
        CHECK(srv.start(0, err) == 0);
        CHECK(srv.running());
        HttpClient h(srv.port());
        std::cout << "server at " << srv.base_url() << "\n";

        // ---- mkimg -------------------------------------------------------
        HttpResp r = h.request("POST", "/v1/volumes",
                               "{\"name\":\"vol1\",\"size\":\"8MiB\",\"label\":\"rest-test\"}");
        CHECK(r.status == 201);
        CHECK(has(r.body, "\"ok\":true"));
        CHECK(has(r.body, "\"quantum\":8192"));
        CHECK(has(r.body, "\"extent\":65536"));
        r = h.request("POST", "/v1/volumes",
                      "{\"name\":\"vol1\",\"size\":\"8MiB\"}");
        CHECK(r.status == 409);
        r = h.request("POST", "/v1/volumes", "{\"name\":\"bad/name\",\"size\":\"1MiB\"}");
        CHECK(r.status == 400);
        r = h.request("POST", "/v1/volumes", "{\"name\":\"x\"}");
        CHECK(r.status == 400);
        r = h.request("POST", "/v1/volumes", "not json");
        CHECK(r.status == 400);
        std::cout << "ok: mkimg 201/409/400 mapping\n";

        // ---- list + verify ------------------------------------------------
        r = h.request("GET", "/v1/volumes");
        CHECK(r.status == 200);
        CHECK(has(r.body, "\"name\":\"vol1\""));
        CHECK(has(r.body, "\"ok\":true"));
        r = h.request("GET", "/v1/volumes/vol1");
        CHECK(r.status == 200);
        CHECK(has(r.body, "\"ok\": true"));
        CHECK(has(r.body, "\"root_ok\": true"));
        r = h.request("GET", "/v1/volumes/ghost");
        CHECK(r.status == 404);
        std::cout << "ok: list + verify report\n";

        // ---- publish: create/truncate/write/read --------------------------
        r = h.request("POST", "/v1/volumes/vol1/namespace",
                      "{\"op\":\"mkdir\",\"path\":\"/pub\",\"mode\":493}");
        CHECK(r.status == 200);
        r = h.request("POST", "/v1/volumes/vol1/namespace",
                      "{\"op\":\"create\",\"path\":\"/pub/f1\",\"mode\":420}");
        CHECK(r.status == 200);
        r = h.request("POST", "/v1/volumes/vol1/namespace",
                      "{\"op\":\"create\",\"path\":\"/pub/f1\"}");
        CHECK(r.status == 409); // EEXIST
        r = h.request("POST", "/v1/volumes/vol1/namespace",
                      "{\"op\":\"truncate\",\"path\":\"/pub/f1\",\"size\":24576}");
        CHECK(r.status == 200);
        r = h.request("GET", "/v1/volumes/vol1/namespace?op=map&path=/pub/f1");
        CHECK(r.status == 200);
        CHECK(has(r.body, "\"extent_count\":1"));
        CHECK(has(r.body, "\"data_offset\":"));
        const uint64_t data_off = json_u64(r.body, "data_offset");
        uint32_t exts[1];
        {
            const std::string kExt = "\"extents\":[";
            size_t cp = r.body.find(kExt);
            CHECK(cp != std::string::npos);
            cp += kExt.size();
            for (int i = 0; i < 1; ++i) {
                size_t ce = r.body.find_first_of(",]", cp);
                exts[i] = static_cast<uint32_t>(
                    std::strtoul(r.body.substr(cp, ce - cp).c_str(), nullptr, 10));
                cp = ce + 1;
            }
        }
        auto quantum_off = [&](uint32_t e, uint64_t qi) {
            // qi is the file's linear quantum index; one 64 KiB extent holds
            // SQUFS_QUANTA_PER_EXT quanta (rev1 never rewrites in place).
            const uint64_t aq = static_cast<uint64_t>(e) * SQUFS_QUANTA_PER_EXT +
                                (qi % SQUFS_QUANTA_PER_EXT);
            return data_off + aq * SQUFS_QUANTUM_BYTES;
        };
        std::vector<std::vector<uint8_t>> golden(3);
        for (uint64_t qi = 0; qi < 3; ++qi) {
            golden[qi] = pattern_buf(7000 + static_cast<uint32_t>(qi), SQUFS_QUANTUM_BYTES);
            HttpResp w = h.request("PUT", "/v1/volumes/vol1/raw?offset=" +
                                             std::to_string(quantum_off(exts[0], qi)) +
                                             "&len=" + std::to_string(SQUFS_QUANTUM_BYTES),
                                   std::string(reinterpret_cast<const char*>(golden[qi].data()),
                                               golden[qi].size()));
            CHECK(w.status == 200);
            CHECK(has(w.body, "\"written\":8192"));
        }
        for (uint64_t qi = 0; qi < 3; ++qi) {
            HttpResp g = h.request("GET", "/v1/volumes/vol1/raw?offset=" +
                                             std::to_string(quantum_off(exts[0], qi)) +
                                             "&len=" + std::to_string(SQUFS_QUANTUM_BYTES));
            CHECK(g.status == 200);
            CHECK(g.body.size() == SQUFS_QUANTUM_BYTES);
            CHECK(std::memcmp(g.body.data(), golden[qi].data(), SQUFS_QUANTUM_BYTES) == 0);
        }
        // ls/stat views
        r = h.request("GET", "/v1/volumes/vol1/namespace?op=ls&path=/pub");
        CHECK(r.status == 200);
        CHECK(has(r.body, "\"name\":\"f1\""));
        r = h.request("GET", "/v1/volumes/vol1/namespace?op=stat&path=/pub/f1");
        CHECK(r.status == 200);
        CHECK(has(r.body, "\"size\":24576"));
        std::cout << "ok: publish (create/truncate/raw write/read-back byte-exact)\n";

        // ---- snapshots -----------------------------------------------------
        // Snapshot = metadata consistency point (ADR-116): raw extent writes
        // are out-of-band and never rolled back; the journaled rollback
        // restores namespace + allocation state.
        r = h.request("POST", "/v1/snapshots", "{\"volume\":\"vol1\",\"name\":\"s1\"}");
        CHECK(r.status == 201);
        r = h.request("POST", "/v1/snapshots", "{\"volume\":\"vol1\",\"name\":\"s1\"}");
        CHECK(r.status == 409);
        r = h.request("GET", "/v1/snapshots?volume=vol1");
        CHECK(r.status == 200);
        CHECK(has(r.body, "\"name\":\"s1\""));
        // delete the published file (metadata op), then roll back and observe
        // the file with its data extents intact
        r = h.request("POST", "/v1/volumes/vol1/namespace", "{\"op\":\"unlink\",\"path\":\"/pub/f1\"}");
        CHECK(r.status == 200);
        CHECK(h.request("GET", "/v1/volumes/vol1/namespace?op=stat&path=/pub/f1").status == 404);
        r = h.request("POST", "/v1/snapshots/s1?volume=vol1", "{\"op\":\"rollback\"}");
        CHECK(r.status == 200);
        HttpResp m = h.request("GET", "/v1/volumes/vol1/namespace?op=map&path=/pub/f1");
        CHECK(m.status == 200);
        CHECK(has(m.body, "\"size\":24576"));
        {
            const std::string kExt = "\"extents\":[";
            size_t cp = m.body.find(kExt) + kExt.size();
            size_t ce = m.body.find_first_of(",]", cp);
            uint32_t e0 = static_cast<uint32_t>(
                std::strtoul(m.body.substr(cp, ce - cp).c_str(), nullptr, 10));
            HttpResp g = h.request("GET", "/v1/volumes/vol1/raw?offset=" +
                                             std::to_string(quantum_off(e0, 0)) +
                                             "&len=" + std::to_string(SQUFS_QUANTUM_BYTES));
            CHECK(g.status == 200);
            CHECK(std::memcmp(g.body.data(), golden[0].data(), SQUFS_QUANTUM_BYTES) == 0);
        }
        r = h.request("DELETE", "/v1/snapshots/s1?volume=vol1");
        CHECK(r.status == 200);
        r = h.request("GET", "/v1/snapshots?volume=vol1");
        CHECK(!has(r.body, "\"name\":\"s1\""));
        r = h.request("DELETE", "/v1/snapshots/s1?volume=vol1");
        CHECK(r.status == 404);
        std::cout << "ok: snapshot create/list/rollback (metadata point)/rm\n";

        // ---- probe ----------------------------------------------------------
        r = h.request("GET", "/v1/probe?volume=vol1");
        CHECK(r.status == 200);
        CHECK(has(r.body, "\"format\": \"SQUFS01\""));
        r = h.request("GET", "/v1/probe");
        CHECK(r.status == 400);
        r = h.request("GET", "/v1/probe?system=1");
        CHECK(r.status == 200);
        CHECK(has(r.body, "\"schema\": \"squfs-probe/1\""));
        std::cout << "ok: probe image/system\n";

        // ---- teleport export/import -----------------------------------------
        r = h.request("POST", "/v1/teleport", "{\"op\":\"export\",\"volume\":\"vol1\"}");
        CHECK(r.status == 200);
        CHECK(has(r.body, "\"manifest_b64\":\""));
        CHECK(has(r.body, "\"digest_hex\":\""));
        const std::string digest = json_str(r.body, "digest_hex");
        const std::string mb64 = json_str(r.body, "manifest_b64");
        // cas_b64 is a raw array (not a string); splice it out via markers
        size_t cb = r.body.find("\"cas_b64\":[");
        CHECK(cb != std::string::npos);
        size_t ce2 = r.body.find("],\"digest_hex\"", cb);
        CHECK(ce2 != std::string::npos);
        const std::string cas_json = r.body.substr(cb + std::strlen("\"cas_b64\":"), ce2 - cb - std::strlen("\"cas_b64\":") + 1);
        r = h.request("POST", "/v1/volumes", "{\"name\":\"vol2\",\"size\":\"8MiB\"}");
        CHECK(r.status == 201);
        r = h.request("POST", "/v1/teleport", "{\"op\":\"import\",\"volume\":\"vol2\",\"manifest_b64\":\"" + mb64 + "\",\"cas_b64\":" + cas_json + "}");
        if (r.status != 200) std::cerr << "IMPORT-DBG: " << r.status << " " << r.body.substr(0, 400) << "\n";
        CHECK(r.status == 200);
        CHECK(has(r.body, "\"digest_hex\":\"" + digest + "\""));
        m = h.request("GET", "/v1/volumes/vol2/namespace?op=map&path=/pub/f1");
        CHECK(m.status == 200);
        CHECK(has(m.body, "\"size\":24576"));
        {
            const std::string kExt = "\"extents\":[";
            size_t cp = m.body.find(kExt) + kExt.size();
            size_t ce = m.body.find_first_of(",]", cp);
            uint32_t e0 = static_cast<uint32_t>(
                std::strtoul(m.body.substr(cp, ce - cp).c_str(), nullptr, 10));
            const uint64_t doff2 = json_u64(m.body, "data_offset");
            const uint64_t aq = static_cast<uint64_t>(e0) * SQUFS_QUANTA_PER_EXT;
            HttpResp g = h.request("GET", "/v1/volumes/vol2/raw?offset=" +
                                             std::to_string(doff2 + aq * SQUFS_QUANTUM_BYTES) +
                                             "&len=" + std::to_string(SQUFS_QUANTUM_BYTES));
            CHECK(std::memcmp(g.body.data(), golden[0].data(), SQUFS_QUANTUM_BYTES) == 0);
        }
        std::cout << "ok: teleport export/import byte-exact across volumes\n";

        // ---- rep group + epochs ----------------------------------------------
        r = h.request("GET", "/v1/rep");
        CHECK(r.status == 200);
        CHECK(has(r.body, "\"configured\":false"));
        r = h.request("POST", "/v1/rep", "{\"op\":\"configure\",\"n\":2}");
        CHECK(r.status == 200);
        CHECK(h.request("POST", "/v1/rep", "{\"op\":\"join\",\"node_id\":1,\"plane\":\"A\",\"addr\":\"10.0.0.1:4701\"}").status == 200);
        CHECK(h.request("POST", "/v1/rep", "{\"op\":\"join\",\"node_id\":2,\"plane\":\"B\",\"addr\":\"10.0.0.1:4702\"}").status == 200);
        CHECK(h.request("POST", "/v1/rep", "{\"op\":\"join\",\"node_id\":3,\"plane\":\"Observer\",\"addr\":\"10.0.0.1:4703\"}").status == 200);
        CHECK(h.request("POST", "/v1/rep", "{\"op\":\"join\",\"node_id\":4,\"plane\":\"A\",\"addr\":\"10.0.0.1:4704\"}").status == 200);
        r = h.request("POST", "/v1/rep", "{\"op\":\"join\",\"node_id\":5,\"plane\":\"B\",\"addr\":\"10.0.0.1:4705\"}");
        CHECK(r.status == 200);
        CHECK(h.request("POST", "/v1/rep", "{\"op\":\"join\",\"node_id\":9,\"plane\":\"A\",\"addr\":\"10.0.0.1:4709\"}").status == 507); // full: ENOSPC
        r = h.request("POST", "/v1/rep", "{\"op\":\"validate\"}");
        CHECK(r.status == 200);
        CHECK(has(r.body, "\"status\":\"group valid\""));
        r = h.request("GET", "/v1/rep");
        CHECK(has(r.body, "\"quorum\":3"));
        CHECK(has(r.body, "\"membership_epoch\":5"));
        CHECK(has(r.body, "\"size\":5"));
        CHECK(h.request("POST", "/v1/rep", "{\"op\":\"join\",\"node_id\":9,\"plane\":\"A\",\"addr\":\"10.0.0.1:4701\"}").status == 507); // capacity first
        CHECK(h.request("POST", "/v1/rep", "{\"op\":\"leave\",\"node_id\":5}").status == 200);
        CHECK(h.request("POST", "/v1/rep", "{\"op\":\"join\",\"node_id\":9,\"plane\":\"A\",\"addr\":\"10.0.0.1:4701\"}").status == 409); // dup addr now visible
        CHECK(h.request("POST", "/v1/rep", "{\"op\":\"join\",\"node_id\":5,\"plane\":\"B\",\"addr\":\"10.0.0.1:4705\"}").status == 200);
        r = h.request("POST", "/v1/rep", "{\"op\":\"epoch_next\",\"node\":1}");
        CHECK(has(r.body, "\"status\":\"t0:c1\""));
        r = h.request("POST", "/v1/rep", "{\"op\":\"epoch_next\",\"node\":1}");
        CHECK(has(r.body, "\"status\":\"t0:c2\""));
        r = h.request("POST", "/v1/rep", "{\"op\":\"epoch_bump_term\",\"node\":1}");
        CHECK(has(r.body, "\"status\":\"t1:c0\""));
        CHECK(h.request("POST", "/v1/rep", "{\"op\":\"epoch_adopt\",\"node\":1,\"term\":2,\"counter\":0}").status == 200);
        r = h.request("POST", "/v1/rep", "{\"op\":\"epoch_adopt\",\"node\":1,\"term\":1,\"counter\":9}");
        CHECK(r.status == 409); // -ESTALE regression refused
        r = h.request("POST", "/v1/rep", "{\"op\":\"epoch_next\",\"node\":2}");
        CHECK(has(r.body, "\"status\":\"t0:c1\"")); // per-node store
        std::cout << "ok: rep configure/join/validate/epochs (persistent, monotonic)\n";

        // ---- concurrency fan-in (multithreaded server) -----------------------
        {
            std::atomic<int> done{0};
            std::atomic<bool> fail{false};
            std::vector<std::thread> ths;
            for (int t = 0; t < 8; ++t) {
                ths.emplace_back([&]() {
                    HttpClient hc(srv.port());
                    for (int i = 0; i < 25; ++i) {
                        HttpResp g = hc.request("GET", "/v1/volumes/vol1");
                        if (g.status != 200 || !has(g.body, "\"ok\": true")) fail = true;
                        g = hc.request("GET", "/v1/volumes/vol1/namespace?op=stat&path=/pub/f1");
                        if (g.status != 200) fail = true;
                    }
                    done++;
                });
            }
            for (auto& th : ths) th.join();
            CHECK(done == 8);
            CHECK(!fail.load());
            std::cout << "ok: concurrent fan-in 8x25 requests, all 200\n";
        }

        srv.stop();
        CHECK(!srv.running());
    }
    remove_tree(dir);
    std::cout << "TEST-REST-SUMMARY: ALL PASS\n";
    return 0;
}
