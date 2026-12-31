// SPDX-License-Identifier: GPL-3.0
// test_metrics — SQUFS Prometheus metrics (Stage 5, task d): deterministic
// scrape of the flat registry (byte-exact exposition), CAS dedup/GC feeding,
// TierPool distribution feeding, and the REST /metrics endpoint end-to-end
// (op counters, latency histogram counts, error mapping, volume/snapshot/
// rep gauges) including a concurrent scrape fan-in (registry is mutex-guarded
// and ships in the TSan contour via this target).
#include "squfs_llm.h"
#include "squfs_metrics.h"
#include "squfs_cas.h"
#include "squfs_backend.h"
#include "squfs_tier.h"
#include "squfs_rest.h"
#include "squfs01.h"
#include "test_util.h"

#include <atomic>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <string>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <thread>
#include <vector>

using namespace squfs;

namespace {

bool has(const std::string& body, const std::string& needle) {
    return body.find(needle) != std::string::npos;
}

struct HttpResp {
    int status = 0;
    std::string body;
};

HttpResp http_get(uint16_t port, const std::string& target) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    CHECK(::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
    CHECK(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    std::string req = "GET " + target + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    CHECK(::send(fd, req.data(), req.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(req.size()));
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

uint64_t line_val(const std::string& scrape, const std::string& line_prefix) {
    const std::string pat = "\n" + line_prefix;
    size_t p = scrape.find(pat);
    CHECK(p != std::string::npos);
    p += pat.size();
    size_t e = scrape.find('\n', p);
    CHECK(e != std::string::npos);
    while (p < e && scrape[p] == ' ') ++p;
    return std::strtoull(scrape.substr(p, e - p).c_str(), nullptr, 10);
}

} // namespace

int main() {
    crypto_init();
    // ---- deterministic registry scrape (byte-exact) ----------------------
    {
        MetricsRegistry reg;
        std::string err;
        CHECK(reg.counter_add("squfs_test_ops_total", 3, err) == 0);
        CHECK(reg.gauge_set("squfs_test_gauge", -5, err) == 0);
        CHECK(reg.histogram_observe("squfs_test_latency_ms", 1, err) == 0);
        CHECK(reg.histogram_observe("squfs_test_latency_ms", 5, err) == 0);
        CHECK(reg.histogram_observe("squfs_test_latency_ms", 5, err) == 0);
        CHECK(reg.histogram_observe("squfs_test_latency_ms", 5000, err) == 0);
        // determinism: two scrapes identical
        const std::string s1 = reg.scrape();
        const std::string s2 = reg.scrape();
        CHECK(s1 == s2);
        const char* expected =
            "# HELP squfs_test_gauge squfs metric\n"
            "# TYPE squfs_test_gauge gauge\n"
            "squfs_test_gauge -5\n"
            "# HELP squfs_test_latency_ms squfs metric\n"
            "# TYPE squfs_test_latency_ms histogram\n"
            "squfs_test_latency_ms_bucket{le=\"1\"} 1\n"
            "squfs_test_latency_ms_bucket{le=\"2\"} 1\n"
            "squfs_test_latency_ms_bucket{le=\"5\"} 3\n"
            "squfs_test_latency_ms_bucket{le=\"10\"} 3\n"
            "squfs_test_latency_ms_bucket{le=\"20\"} 3\n"
            "squfs_test_latency_ms_bucket{le=\"50\"} 3\n"
            "squfs_test_latency_ms_bucket{le=\"100\"} 3\n"
            "squfs_test_latency_ms_bucket{le=\"200\"} 3\n"
            "squfs_test_latency_ms_bucket{le=\"500\"} 3\n"
            "squfs_test_latency_ms_bucket{le=\"1000\"} 3\n"
            "squfs_test_latency_ms_bucket{le=\"+Inf\"} 4\n"
            "squfs_test_latency_ms_sum 5011\n"
            "squfs_test_latency_ms_count 4\n"
            "# HELP squfs_test_ops_total squfs metric\n"
            "# TYPE squfs_test_ops_total counter\n"
            "squfs_test_ops_total 3\n";
        if (s1 != expected) {
            std::cerr << "scrape mismatch:\n--- got ---\n" << s1 << "--- want ---\n" << expected;
            CHECK(false);
        }
        std::cout << "ok: deterministic byte-exact scrape (counter/gauge/histogram)\n";
    }
    // ---- registry validation ---------------------------------------------
    {
        MetricsRegistry reg;
        std::string err;
        CHECK(reg.counter_add("9bad", 1, err) == -EINVAL);
        CHECK(reg.counter_add("bad-name", 1, err) == -EINVAL);
        CHECK(reg.counter_add("", 1, err) == -EINVAL);
        CHECK(reg.counter_add("good_name", 1, err) == 0);
        CHECK(reg.gauge_set("good_name", 1, err) == -EINVAL); // type clash
        CHECK(reg.counter_get("good_name") == 1);
        CHECK(reg.counter_get("never_seen") == 0);
        CHECK(reg.gauge_get("never_seen") == 0);
        CHECK(reg.histogram_count("never_seen") == 0);
        std::cout << "ok: name validation + type clash + zero reads\n";
    }
    // ---- CAS feeding -------------------------------------------------------
    {
        MetricsRegistry reg;
        CasStore cas;
        std::vector<uint8_t> q(SQUFS_QUANTUM_BYTES);
        fill_pattern(q.data(), q.size(), 42);
        CasAddr a1, a2;
        CHECK(cas.put(q.data(), q.size(), a1)); // stored (content_stored=1)
        CHECK(cas.put(q.data(), q.size(), a2)); // dedup hit
        CHECK(a1 == a2);
        std::vector<uint8_t> z(SQUFS_QUANTUM_BYTES, 0);
        CasAddr az;
        CHECK(cas.put(z.data(), z.size(), az)); // zero elided
        std::string err;
        CHECK(metrics_from_cas_store(reg, cas, 0, err) == 0);
        CHECK(reg.gauge_get("squfs_cas_dedup_ratio") == 50); // 1 hit / 2 puts
        CHECK(reg.gauge_get("squfs_cas_stored_bytes") == SQUFS_QUANTUM_BYTES);
        CHECK(reg.gauge_get("squfs_cas_entries") == 1);
        CHECK(reg.counter_get("squfs_cas_zero_elided_total") == 1);
        CHECK(reg.gauge_get("squfs_cas_gc_phase") == 0);
        // one full GC cycle: reset marks, pin the live root, sweep the rest
        cas.gc_reset_marks();
        CHECK(cas.gc_mark(a1));
        CHECK(cas.gc_sweep() == 0); // pinned entry survives
        CHECK(cas.gc_phase() == GcPhase::Idle);
        CHECK(metrics_from_cas_store(reg, cas, 1, err) == 0); // 1 cycle since prev
        CHECK(reg.counter_get("squfs_cas_gc_cycles_total") == 1);
        std::cout << "ok: CAS dedup ratio 50%, zero-elision, GC cycle feed\n";
    }
    // ---- TierPool distribution ---------------------------------------------
    {
        const std::string dir = make_temp_dir("metrics-tier");
        std::string err;
        std::unique_ptr<IBackend> hot = make_file_backend(dir + "/hot.img", false, &err);
        std::unique_ptr<IBackend> warm = make_file_backend(dir + "/warm.img", false, &err);
        CHECK(hot && warm);
        TierPoolOptions opts;
        opts.extent_bytes = 65536;
        opts.stripe_bytes = 131072;
        opts.hot_capacity_extents = 2;
        opts.warm_capacity_extents = 2;
        opts.archive_path = dir + "/lto.arc";
        TierPool pool(hot.get(), warm.get(), opts, &err);
        std::vector<uint8_t> ebuf(65536);
        for (uint64_t e = 0; e < 4; ++e) {
            fill_pattern(ebuf.data(), ebuf.size(), 100 + static_cast<uint32_t>(e));
            CHECK(pool.write(e, ebuf.data()) == 65536);
        }
        CHECK(pool.migrate() >= 1); // hot over watermark -> warm
        CHECK(pool.stub_out(3) == 0);
        MetricsRegistry reg;
        CHECK(metrics_from_tier_pool(reg, pool, err) == 0);
        // LRU kept {2,3} hot after migrate; stub_out(3) moved extent 3 offline
        CHECK(reg.gauge_get("squfs_tier_hot_extents") == 1);
        CHECK(reg.gauge_get("squfs_tier_warm_extents") == 2);
        CHECK(reg.gauge_get("squfs_tier_cold_extents") == 0);
        CHECK(reg.gauge_get("squfs_tier_stub_extents") == 1);
        remove_tree(dir);
        std::cout << "ok: tier distribution hot=1 warm=2 cold=0 stub=1\n";
    }
    // ---- REST /metrics endpoint E2E ----------------------------------------
    {
        const std::string dir = make_temp_dir("metrics-rest");
        MetricsRegistry reg;
        metrics_register_defaults(reg);
        RestServer srv(dir);
        srv.attach_metrics(&reg);
        std::string err;
        CHECK(srv.start(0, err) == 0);
        const uint16_t port = srv.port();

        // deterministic request sequence (8 requests, 1 error)
        struct R {
            const char* method;
            const char* target;
            const char* body;
        };
        const R seq[] = {
            {"POST", "/v1/volumes", "{\"name\":\"volm\",\"size\":\"4MiB\"}"},
            {"GET", "/v1/volumes", ""},
            {"GET", "/v1/volumes/volm", ""},
            {"POST", "/v1/volumes/volm/namespace", "{\"op\":\"mkdir\",\"path\":\"/a\"}"},
            {"GET", "/v1/snapshots?volume=volm", ""},
            {"GET", "/v1/probe?volume=volm", ""},
            {"GET", "/v1/rep", ""},
            {"GET", "/v1/volumes/ghost", ""},
        };
        for (const auto& r : seq) {
            RestRequest req;
            req.method = r.method;
            const std::string target = r.target;
            size_t qm = target.find('?');
            req.path = qm == std::string::npos ? target : target.substr(0, qm);
            if (qm != std::string::npos) {
                // only the "key=value" form is used above
                const std::string kv = target.substr(qm + 1);
                size_t eq = kv.find('=');
                CHECK(eq != std::string::npos);
                req.query[kv.substr(0, eq)] = kv.substr(eq + 1);
            }
            req.body = r.body;
            RestResponse resp = srv.handle(req);
            CHECK(resp.status < 500);
        }
        // over-the-wire scrape (the real endpoint)
        HttpResp s = http_get(port, "/metrics");
        CHECK(s.status == 200);
        CHECK(has(s.body, "# TYPE squfs_rest_latency_ms histogram"));
        CHECK(line_val(s.body, "squfs_rest_ops_total ") == 8);
        CHECK(line_val(s.body, "squfs_rest_errors_total ") == 1);
        CHECK(line_val(s.body, "squfs_rest_ops_volumes_total ") == 5); // incl. namespace op
        CHECK(line_val(s.body, "squfs_rest_ops_snapshots_total ") == 1);
        CHECK(line_val(s.body, "squfs_rest_ops_probe_total ") == 1);
        CHECK(line_val(s.body, "squfs_rest_ops_rep_total ") == 1);
        CHECK(line_val(s.body, "squfs_volumes_total ") == 1);
        CHECK(line_val(s.body, "squfs_snapshots_volm_total ") == 0);
        CHECK(line_val(s.body, "squfs_rep_membership_epoch ") == 0);
        CHECK(line_val(s.body, "squfs_rest_latency_ms_count ") == 8);
        CHECK(has(s.body, "squfs_rest_latency_ms_bucket{le=\"1000\"} "));
        std::cout << "ok: /metrics scrape after 8 requests (ops/errors/per-route/gauges)\n";

        // a second scrape sees the previous scrape as one more op
        s = http_get(port, "/metrics");
        CHECK(line_val(s.body, "squfs_rest_ops_total ") == 9);
        std::cout << "ok: scrape is itself metered (ops_total 9 on 2nd scrape)\n";

        // concurrency fan-in over the registry via the live server
        {
            std::atomic<int> done{0};
            std::atomic<bool> fail{false};
            std::vector<std::thread> ths;
            for (int t = 0; t < 4; ++t) {
                ths.emplace_back([&]() {
                    for (int i = 0; i < 25; ++i) {
                        HttpResp g = http_get(port, "/metrics");
                        if (g.status != 200 || g.body.find("# TYPE") == std::string::npos)
                            fail = true;
                    }
                    done++;
                });
            }
            for (auto& th : ths) th.join();
            CHECK(done == 4);
            CHECK(!fail.load());
        }
        std::cout << "ok: concurrent scrape fan-in 4x25\n";

        srv.stop();
        remove_tree(dir);
    }

    // ---- fail-open gauges on /metrics (release-audit wave, ADR-121 f2) ------
    {
        const std::string dir = make_temp_dir("metrics-failopen");
        MetricsRegistry reg;
        EmergencyMode em;
        std::string sem;
        CHECK(em.set_service(ServiceId::Llm, true, sem) == 0);
        CHECK(em.set_service(ServiceId::Kms, true, sem) == 0);
        CHECK(em.set_service(ServiceId::Gpu, true, sem) == 0);
        RestServer srv(dir);
        srv.attach_metrics(&reg);
        srv.attach_failopen(&em);
        std::string err;
        CHECK(srv.start(0, err) == 0);

        HttpResp s = http_get(srv.port(), "/metrics");
        CHECK(s.status == 200);
        CHECK(line_val(s.body, "squfs_failopen_llm_up ") == 1);
        CHECK(line_val(s.body, "squfs_failopen_kms_up ") == 1);
        CHECK(line_val(s.body, "squfs_failopen_gpu_up ") == 1);
        CHECK(line_val(s.body, "squfs_failopen_emergency ") == 0);
        CHECK(line_val(s.body, "squfs_failopen_degraded_services ") == 0);
        CHECK(line_val(s.body, "squfs_failopen_rep_degraded ") == 0);

        // llm + gpu down -> emergency markers visible to the observer
        std::string e1, e2;
        CHECK(em.set_service(ServiceId::Llm, false, e1) == 0);
        CHECK(em.set_service(ServiceId::Gpu, false, e2) == 0);
        em.set_rep_degraded(true);
        s = http_get(srv.port(), "/metrics");
        CHECK(line_val(s.body, "squfs_failopen_llm_up ") == 0);
        CHECK(line_val(s.body, "squfs_failopen_kms_up ") == 1);
        CHECK(line_val(s.body, "squfs_failopen_gpu_up ") == 0);
        CHECK(line_val(s.body, "squfs_failopen_emergency ") == 1);
        CHECK(line_val(s.body, "squfs_failopen_degraded_services ") == 2);
        CHECK(line_val(s.body, "squfs_failopen_rep_degraded ") == 1);
        std::cout << "ok: squfs_failopen_* gauges on /metrics (up/emergency/degraded/rep)\n";

        srv.stop();
        remove_tree(dir);
    }
    std::cout << "TEST-METRICS-SUMMARY: ALL PASS\n";
    return 0;
}
