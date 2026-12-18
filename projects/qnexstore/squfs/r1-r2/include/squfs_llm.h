// SPDX-License-Identifier: GPL-3.0
// SQUFS LLM policy hooks + fail-open recovery (Stage 5, task f; ADR-121).
//
// Policy plane: PolicyRouter exposes three LLM policy hooks (data
// classification, tiering decisions, anomaly detection) through a pluggable
// LlmEngine. Fail-open is the contract: when the engine is missing, errors,
// times out, or the LLM service is marked down, the router falls back to the
// deterministic StaticPolicy and tags every such decision degraded=true with
// an explicit reason. Data access is never gated on the LLM.
//
// Emergency plane: EmergencyMode tracks the optional services (LLM / KMS /
// GPU). Degradation never blocks the data path:
//   - llm down  -> PolicyRouter serves static policies (degraded markers);
//   - kms down  -> sealed-payload unseal falls back to the offline key cache
//                  (degraded); without the cache sealed data stays protected
//                  (explicit fail-closed, -EKEYREJECTED);
//   - gpu down  -> operator/decompression lane degrades to the CPU fallback
//                  (marker only; reconstruction remains available);
//   - rep       -> caller-driven flag (stage-4 quorum view composes here).
// probe_json() emits an explicit squfs-failopen/1 fragment with per-service
// states, the degraded list, subsystem flags and resolution markers; the
// REST gateway merges it into /v1/probe (attach_failopen).
#pragma once
#include <array>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace squfs {

enum class PolicyKind : uint8_t {
    Classify = 0, // data classification
    Tier = 1,     // tiering decision
    Anomaly = 2,  // anomaly detection
};

struct PolicyDecision {
    PolicyKind kind = PolicyKind::Classify;
    std::string value;     // class label / tier name / verdict
    bool degraded = false; // fail-open static fallback was used
    std::string source;    // "llm" | "static"
    std::string reason;    // "" | "no_engine" | "llm_error" | "llm_timeout" | "llm_down"
    uint64_t seq = 0;      // monotonic decision ordinal (audit trail)
};

// The pluggable LLM side. Implementations return 0 and set `out`; any
// -errno (e.g. -ETIMEDOUT, -EIO, -EPERM refusal) routes to the static
// fallback with a degraded marker. No randomness, no clocks inside the
// engine; now_ms is supplied by the router when needed.
class LlmEngine {
public:
    virtual ~LlmEngine() = default;
    virtual int classify(const std::string& sample, std::string& out) = 0;
    virtual int decide_tier(uint64_t size_bytes, uint64_t accesses, uint64_t last_age_ms,
                            std::string& out) = 0;
    virtual int detect_anomaly(const std::string& subject, std::string& out) = 0;
};

// Deterministic fallback policies (the fail-open target).
class StaticPolicy {
public:
    // classify: explicit secret marker -> "secret"; zero-heavy -> "sparse";
    // large -> "bulk"; default "internal".
    static std::string classify(const std::string& sample);
    // decide_tier: accesses >= 8 -> "hot"; age <= 60s -> "hot";
    // accesses == 0 && age > 86400s -> "cold"; else "warm".
    static std::string decide_tier(uint64_t size_bytes, uint64_t accesses, uint64_t last_age_ms);
    // detect_anomaly: empty subject, or a subject carrying the "tamper"
    // marker -> "anomaly"; else "clean".
    static std::string detect_anomaly(const std::string& subject);
};

enum class ServiceId : uint8_t { Llm = 0, Kms = 1, Gpu = 2, Count_ = 3 };

const char* service_id_str(ServiceId s);

// Service health board (mutex-guarded; safe to probe from REST connection
// threads while an operator flips service states).
class EmergencyMode {
public:
    EmergencyMode();
    // up/down toggle; idempotent. -EINVAL on unknown id.
    int set_service(ServiceId id, bool up, std::string& err);
    bool service_up(ServiceId id) const;
    bool emergency() const;                       // any service down
    std::vector<ServiceId> degraded() const;      // down services, enum order
    void set_rep_degraded(bool v) { rep_degraded_ = v; }
    bool rep_degraded() const { return rep_degraded_; }

    // ---- KMS lane: sealed payloads -------------------------------------
    // Configure the offline unseal key cache (the fail-open recovery path).
    // Absent cache + KMS down -> unseal fails closed (-EKEYREJECTED).
    void set_offline_key(const std::vector<uint8_t>& key);
    bool has_offline_key() const;
    // XOR-stream demo seal: key stream = key[i % len] rotated by i/len.
    static void seal_xor(std::vector<uint8_t>& buf, const std::vector<uint8_t>& key);
    // Unseal with the KMS when up (degraded=false); with the offline cache
    // when KMS is down (degraded=true); fail-closed when neither exists.
    int unseal(std::vector<uint8_t>& buf, bool* degraded_out, std::string& err);

    // ---- probe fragment (explicit degraded markers) ----------------------
    // squfs-failopen/1 JSON document; deterministic key order.
    std::string probe_json() const;

private:
    static void xor_key(std::vector<uint8_t>& buf, const std::vector<uint8_t>& key);
    mutable std::mutex mu_; // service states + offline key (REST conn threads)
    std::array<bool, static_cast<size_t>(ServiceId::Count_)> up_{};
    bool rep_degraded_ = false;
    std::vector<uint8_t> offline_key_;
};

// Policy router: LLM first, static fallback with degraded markers. Needs an
// EmergencyMode to honor the llm service state (llm down -> fail-open even
// when an engine is attached).
class PolicyRouter {
public:
    explicit PolicyRouter(EmergencyMode& em) : em_(em) {}
    void set_engine(LlmEngine* engine) { engine_ = engine; } // null = no engine

    int decide(PolicyKind kind, const std::string& sample, PolicyDecision& out);
    int decide_tier(uint64_t size_bytes, uint64_t accesses, uint64_t last_age_ms,
                    PolicyDecision& out);
    int detect_anomaly(const std::string& subject, PolicyDecision& out);

    const std::vector<PolicyDecision>& audit() const { return audit_; }

private:
    int resolve(PolicyKind kind, const std::string& llm_value,
                const std::string& static_value, const std::string& reason_if_degraded,
                bool use_llm, PolicyDecision& out);
    EmergencyMode& em_;
    LlmEngine* engine_ = nullptr;
    std::vector<PolicyDecision> audit_;
};

} // namespace squfs
