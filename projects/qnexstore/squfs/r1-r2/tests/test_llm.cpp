// SPDX-License-Identifier: GPL-3.0
// test_llm — SQUFS LLM policy hooks + fail-open recovery (Stage 5, task f):
// policy router fail-open contract (no engine / engine error / timeout /
// service down -> static fallback with degraded markers and an audit
// trail), emergency-mode service board with explicit probe markers, the KMS
// offline-key recovery lane (fail-open data access; fail-closed without the
// cache), and the REST composition: with LLM/KMS/GPU all down the data path
// still serves byte-exact reads while /v1/probe carries degraded markers.
#include "squfs_llm.h"
#include "squfs_rest.h"
#include "squfs01.h"
#include "test_util.h"

#include <cerrno>
#include <cctype>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using namespace squfs;

namespace {

class HealthyEngine : public LlmEngine {
public:
    int classify(const std::string&, std::string& out) override {
        out = "llm-class";
        return 0;
    }
    int decide_tier(uint64_t, uint64_t, uint64_t, std::string& out) override {
        out = "llm-tier";
        return 0;
    }
    int detect_anomaly(const std::string&, std::string& out) override {
        out = "llm-clean";
        return 0;
    }
};

class FailingEngine : public LlmEngine {
public:
    explicit FailingEngine(int rc) : rc_(rc) {}
    int classify(const std::string&, std::string&) override { return rc_; }
    int decide_tier(uint64_t, uint64_t, uint64_t, std::string&) override { return rc_; }
    int detect_anomaly(const std::string&, std::string&) override { return rc_; }
private:
    int rc_;
};

bool has(const std::string& body, const std::string& needle) {
    return body.find(needle) != std::string::npos;
}

// Deterministic audit dump: the whole decision trail as one canonical string
// (kind, value, degraded, source, reason, seq) — used to prove run-to-run
// determinism of the policy hooks.
std::string audit_dump(const std::vector<PolicyDecision>& a) {
    std::string out;
    for (const auto& d : a) {
        out += std::to_string(static_cast<int>(d.kind)) + "|" + d.value + "|" +
               (d.degraded ? "1" : "0") + "|" + d.source + "|" + d.reason + "|" +
               std::to_string(d.seq) + "\n";
    }
    return out;
}

void run_policy_sequence(LlmEngine* engine, bool llm_up, std::string* dump_out) {
    EmergencyMode em;
    std::string err;
    CHECK(em.set_service(ServiceId::Llm, llm_up, err) == 0);
    PolicyRouter router(em);
    router.set_engine(engine);
    PolicyDecision d;
    CHECK(router.decide(PolicyKind::Classify, "QNEX-SECRET data", d) == 0);
    CHECK(router.decide(PolicyKind::Classify, "ordinary", d) == 0);
    CHECK(router.decide_tier(0, 8, 100000, d) == 0);
    CHECK(router.decide_tier(0, 2, 3600000, d) == 0);
    CHECK(router.detect_anomaly("", d) == 0);
    CHECK(router.detect_anomaly("clean subject", d) == 0);
    *dump_out = audit_dump(router.audit());
}

} // namespace

int main() {
    // ---- StaticPolicy rules ----------------------------------------------
    {
        CHECK(StaticPolicy::classify("hdr QNEX-SECRET payload") == "secret");
        std::string sparse(64, '\0');
        sparse[0] = 'x';
        CHECK(StaticPolicy::classify(sparse) == "sparse");
        CHECK(StaticPolicy::classify(std::string(2 * 1024 * 1024, 'a')) == "bulk");
        CHECK(StaticPolicy::classify("ordinary path sample") == "internal");
        CHECK(StaticPolicy::decide_tier(0, 8, 100000) == "hot");          // hot by accesses
        CHECK(StaticPolicy::decide_tier(0, 1, 10) == "hot");              // hot by age
        CHECK(StaticPolicy::decide_tier(0, 0, 90000000) == "cold");       // cold: idle > 1 day
        CHECK(StaticPolicy::decide_tier(0, 2, 3600000) == "warm");
        CHECK(StaticPolicy::detect_anomaly("") == "anomaly");
        CHECK(StaticPolicy::detect_anomaly("tamper evidence") == "anomaly");
        CHECK(StaticPolicy::detect_anomaly("normal ops") == "clean");
        std::cout << "ok: static policies (classify/tier/anomaly)\n";
    }
    // ---- EmergencyMode board ----------------------------------------------
    {
        EmergencyMode em;
        std::string err;
        CHECK(!em.emergency());
        CHECK(em.degraded().empty());
        CHECK(em.set_service(ServiceId::Llm, false, err) == 0);
        CHECK(em.emergency());
        CHECK(em.degraded().size() == 1 && em.degraded()[0] == ServiceId::Llm);
        const std::string pj = em.probe_json();
        CHECK(has(pj, "\"schema\": \"squfs-failopen/1\""));
        CHECK(has(pj, "\"emergency_mode\": true"));
        CHECK(has(pj, "\"llm\": \"down\""));
        CHECK(has(pj, "\"kms\": \"up\""));
        CHECK(has(pj, "\"gpu\": \"up\""));
        CHECK(has(pj, "\"degraded\": [\"llm\"]"));
        CHECK(has(pj, "\"policy\": \"degraded\""));
        CHECK(has(pj, "\"cas\": \"ok\""));
        CHECK(em.set_service(ServiceId::Llm, true, err) == 0);
        CHECK(!em.emergency());
        CHECK(has(em.probe_json(), "\"emergency_mode\": false"));
        CHECK(em.set_service(static_cast<ServiceId>(9), false, err) == -EINVAL);
        // rep lane composes from the caller (stage-4 quorum view)
        em.set_rep_degraded(true);
        CHECK(has(em.probe_json(), "\"rep\": \"degraded\""));
        std::cout << "ok: emergency board (toggles, probe markers, rep lane)\n";
    }
    // ---- PolicyRouter fail-open contract -----------------------------------
    {
        EmergencyMode em;
        PolicyRouter router(em);
        PolicyDecision d;
        // no engine -> static everywhere, degraded
        CHECK(router.decide(PolicyKind::Classify, "QNEX-SECRET data", d) == 0);
        CHECK(d.value == "secret" && d.degraded && d.source == "static" && d.reason == "no_engine");
        CHECK(router.decide_tier(0, 2, 3600000, d) == 0);
        CHECK(d.value == "warm" && d.degraded && d.reason == "no_engine");
        CHECK(router.detect_anomaly("tamper", d) == 0);
        CHECK(d.value == "anomaly" && d.degraded && d.reason == "no_engine");
        CHECK(router.audit().size() == 3);
        for (size_t i = 0; i < 3; ++i) CHECK(router.audit()[i].seq == i + 1);
        std::cout << "ok: no-engine -> static fallback (degraded, audited)\n";

        HealthyEngine good;
        router.set_engine(&good);
        CHECK(router.decide(PolicyKind::Classify, "anything", d) == 0);
        CHECK(d.value == "llm-class" && !d.degraded && d.source == "llm" && d.reason.empty());
        CHECK(router.decide_tier(1, 2, 3, d) == 0);
        CHECK(d.value == "llm-tier" && !d.degraded);
        CHECK(router.detect_anomaly("x", d) == 0);
        CHECK(d.value == "llm-clean" && !d.degraded);
        std::cout << "ok: healthy engine -> llm decisions (not degraded)\n";

        FailingEngine err_engine(-EIO);
        router.set_engine(&err_engine);
        CHECK(router.decide(PolicyKind::Classify, "QNEX-SECRET", d) == 0);
        CHECK(d.value == "secret" && d.degraded && d.reason == "llm_error");
        FailingEngine slow_engine(-ETIMEDOUT);
        router.set_engine(&slow_engine);
        CHECK(router.detect_anomaly("tamper", d) == 0);
        CHECK(d.value == "anomaly" && d.degraded && d.reason == "llm_timeout");
        std::cout << "ok: engine error/timeout -> static + llm_error/llm_timeout\n";

        HealthyEngine good2;
        router.set_engine(&good2);
        std::string e2;
        CHECK(em.set_service(ServiceId::Llm, false, e2) == 0); // service down with engine attached
        CHECK(router.decide(PolicyKind::Classify, "x", d) == 0);
        CHECK(d.value == "internal" && d.degraded && d.reason == "llm_down");
        CHECK(em.set_service(ServiceId::Llm, true, e2) == 0); // heal -> llm again
        CHECK(router.decide(PolicyKind::Classify, "x", d) == 0);
        CHECK(d.value == "llm-class" && !d.degraded);
        std::cout << "ok: llm service down -> llm_down fallback; heal restores engine\n";
    }
    // ---- KMS lane: fail-open recovery, fail-closed without cache -----------
    {
        EmergencyMode em;
        std::vector<uint8_t> key = {0x51, 0x4e, 0x45, 0x58, 0x01, 0x02, 0x03, 0x04};
        em.set_offline_key(key);
        std::string err;
        // seal demo payload, then lose the KMS: offline cache must recover it
        std::vector<uint8_t> payload(256);
        fill_pattern(payload.data(), payload.size(), 77);
        const std::vector<uint8_t> original = payload;
        EmergencyMode::seal_xor(payload, key);
        CHECK(payload != original);
        CHECK(em.set_service(ServiceId::Kms, false, err) == 0);
        bool deg = false;
        CHECK(em.unseal(payload, &deg, err) == 0);
        CHECK(deg); // explicit degraded marker on the recovery path
        CHECK(payload == original);
        CHECK(has(em.probe_json(), "\"markers\": {\"kms\": \"offline-key-cache\"}"));
        // without the cache: sealed data stays protected (fail-closed)
        EmergencyMode em2;
        CHECK(em2.set_service(ServiceId::Kms, false, err) == 0);
        CHECK(em2.unseal(payload, &deg, err) == -EKEYREJECTED);
        CHECK(has(em2.probe_json(), "\"markers\": {\"kms\": \"fail-closed\"}"));
        // KMS up: no local unseal needed, not degraded
        EmergencyMode em3;
        CHECK(em3.unseal(payload, &deg, err) == 0);
        CHECK(!deg);
        std::cout << "ok: KMS lane (offline cache degraded-recovery, fail-closed, kms-ok)\n";
    }
    // ---- GPU/LLM subsystem markers -----------------------------------------
    {
        EmergencyMode em;
        std::string err;
        CHECK(em.set_service(ServiceId::Gpu, false, err) == 0);
        CHECK(em.set_service(ServiceId::Llm, false, err) == 0);
        const std::string pj = em.probe_json();
        CHECK(has(pj, "\"decompression\": \"degraded\""));
        CHECK(has(pj, "\"policy\": \"degraded\""));
        CHECK(has(pj, "\"cas\": \"ok\""));
        CHECK(has(pj, "\"degraded\": [\"llm\", \"gpu\"]"));
        std::cout << "ok: gpu/llm down -> decompression+policy degraded markers\n";
    }
    // ---- REST: degraded plane keeps serving data ----------------------------
    {
        const std::string dir = make_temp_dir("llm-rest");
        EmergencyMode em;
        MetricsRegistry reg;
        RestServer srv(dir);
        srv.attach_failopen(&em);
        srv.attach_metrics(&reg);
        std::string err;
        CHECK(srv.start(0, err) == 0);
        auto req = [](const char* m, const std::string& pth, const std::string& b) {
            RestRequest r;
            r.method = m;
            r.path = pth;
            r.body = b;
            return r;
        };
        auto json_u64 = [](const std::string& b, const std::string& key) {
            const std::string pat = "\"" + key + "\":";
            size_t p = b.find(pat);
            CHECK(p != std::string::npos);
            p += pat.size();
            while (p < b.size() && (b[p] == ' ' || b[p] == '\t')) ++p;
            size_t e = p;
            while (e < b.size() && std::isdigit(static_cast<unsigned char>(b[e]))) ++e;
            CHECK(e > p);
            return std::strtoull(b.substr(p, e - p).c_str(), nullptr, 10);
        };
        // publish a file while everything is healthy
        CHECK(srv.handle(req("POST", "/v1/volumes", "{\"name\":\"emv\",\"size\":\"4MiB\"}")).status == 201);
        CHECK(srv.handle(req("POST", "/v1/volumes/emv/namespace", "{\"op\":\"create\",\"path\":\"/f\"}")).status == 200);
        CHECK(srv.handle(req("POST", "/v1/volumes/emv/namespace", "{\"op\":\"truncate\",\"path\":\"/f\",\"size\":8192}")).status == 200);
        RestRequest mq;
        mq.method = "GET";
        mq.path = "/v1/volumes/emv/namespace";
        mq.query["op"] = "map";
        mq.query["path"] = "/f";
        const RestResponse mresp = srv.handle(mq);
        CHECK(mresp.status == 200);
        const uint64_t data_off = json_u64(mresp.body, "data_offset");
        uint32_t e0 = 0;
        {
            const std::string kExt = "\"extients\":[";
            (void)kExt;
            const std::string pat = "\"extents\":[";
            size_t cp = mresp.body.find(pat);
            CHECK(cp != std::string::npos);
            cp += pat.size();
            size_t ce = mresp.body.find_first_of(",]", cp);
            e0 = static_cast<uint32_t>(std::strtoul(mresp.body.substr(cp, ce - cp).c_str(), nullptr, 10));
        }
        const uint64_t qoff =
            data_off + static_cast<uint64_t>(e0) * SQUFS_QUANTA_PER_EXT * SQUFS_QUANTUM_BYTES;
        std::vector<uint8_t> golden(SQUFS_QUANTUM_BYTES);
        fill_pattern(golden.data(), golden.size(), 31337);
        RestRequest wq;
        wq.method = "PUT";
        wq.path = "/v1/volumes/emv/raw";
        wq.query["offset"] = std::to_string(qoff);
        wq.query["len"] = "8192";
        wq.body.assign(reinterpret_cast<const char*>(golden.data()), golden.size());
        CHECK(srv.handle(wq).status == 200);
        // probe while healthy: failopen fragment attached, no emergency
        RestRequest pq;
        pq.method = "GET";
        pq.path = "/v1/probe";
        pq.query["volume"] = "emv";
        RestResponse pr = srv.handle(pq);
        CHECK(pr.status == 200);
        CHECK(has(pr.body, "\"failopen\": {"));
        CHECK(has(pr.body, "\"emergency_mode\": false"));
        // kill every optional service: data path must stay byte-exact
        CHECK(em.set_service(ServiceId::Llm, false, err) == 0);
        CHECK(em.set_service(ServiceId::Kms, false, err) == 0);
        CHECK(em.set_service(ServiceId::Gpu, false, err) == 0);
        RestRequest rq;
        rq.method = "GET";
        rq.path = "/v1/volumes/emv/raw";
        rq.query["offset"] = std::to_string(qoff);
        rq.query["len"] = "8192";
        const RestResponse rr = srv.handle(rq);
        CHECK(rr.status == 200);
        CHECK(rr.body.size() == SQUFS_QUANTUM_BYTES);
        CHECK(std::memcmp(rr.body.data(), golden.data(), SQUFS_QUANTUM_BYTES) == 0);
        // probe carries explicit degraded markers
        pr = srv.handle(pq);
        CHECK(has(pr.body, "\"emergency_mode\": true"));
        CHECK(has(pr.body, "\"degraded\": [\"llm\", \"kms\", \"gpu\"]"));
        CHECK(has(pr.body, "\"policy\": \"degraded\""));
        CHECK(has(pr.body, "\"cas\": \"degraded\""));
        CHECK(has(pr.body, "\"decompression\": \"degraded\""));
        // heal: emergency clears
        CHECK(em.set_service(ServiceId::Llm, true, err) == 0);
        CHECK(em.set_service(ServiceId::Kms, true, err) == 0);
        CHECK(em.set_service(ServiceId::Gpu, true, err) == 0);
        CHECK(has(srv.handle(pq).body, "\"emergency_mode\": false"));
        srv.stop();
        remove_tree(dir);
        std::cout << "ok: degraded plane serves byte-exact data + probe markers\n";
    }
    // ---- Determinism of the policy hooks (release-audit wave) -------------
    // Two fresh, identically configured planes over the same scripted op
    // sequence must produce byte-identical audit trails — including the
    // fail-open degraded path (llm service down -> llm_down reason).
    {
        std::string a1, a2, b1, b2, c1, c2;
        HealthyEngine good;
        run_policy_sequence(nullptr, true, &a1);
        run_policy_sequence(nullptr, true, &a2);
        CHECK(a1 == a2);
        CHECK(a1.find("no_engine") != std::string::npos);
        run_policy_sequence(&good, true, &b1); // llm answers
        run_policy_sequence(&good, true, &b2);
        CHECK(b1 == b2);
        CHECK(b1.find("|llm|") != std::string::npos);
        CHECK(b1.find("secret") == std::string::npos); // llm value wins
        run_policy_sequence(&good, false, &c1);        // llm down -> fail-open
        run_policy_sequence(&good, false, &c2);
        CHECK(c1 == c2);
        CHECK(c1.find("llm_down") != std::string::npos);
        CHECK(c1 != b1);
        // the fail-open path is as deterministic as the healthy one
        CHECK(a1.find("no_engine") != std::string::npos);
        std::cout << "ok: policy hooks deterministic (audit trails byte-identical across runs)\n";
    }
    std::cout << "TEST-LLM-SUMMARY: ALL PASS\n";
    return 0;
}
