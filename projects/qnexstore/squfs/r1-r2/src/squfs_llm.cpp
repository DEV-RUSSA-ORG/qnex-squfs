// SPDX-License-Identifier: GPL-3.0
#include "squfs_llm.h"

#include <cerrno>
#include <cstdio>
#include <cstring>

namespace squfs {

const char* service_id_str(ServiceId s) {
    switch (s) {
        case ServiceId::Llm: return "llm";
        case ServiceId::Kms: return "kms";
        case ServiceId::Gpu: return "gpu";
        case ServiceId::Count_: break;
    }
    return "?";
}


// --------------------------------------------------------- StaticPolicy ---

std::string StaticPolicy::classify(const std::string& sample) {
    if (sample.find("QNEX-SECRET") != std::string::npos) return "secret";
    size_t zeros = 0;
    for (char c : sample)
        if (c == 0) ++zeros;
    if (!sample.empty() && zeros * 4 >= sample.size() * 3) return "sparse";
    if (sample.size() >= 1024 * 1024) return "bulk";
    return "internal";
}

std::string StaticPolicy::decide_tier(uint64_t, uint64_t accesses, uint64_t last_age_ms) {
    if (accesses >= 8) return "hot";
    if (last_age_ms <= 60 * 1000) return "hot";
    if (accesses == 0 && last_age_ms > 24 * 3600 * 1000ULL) return "cold";
    return "warm";
}

std::string StaticPolicy::detect_anomaly(const std::string& subject) {
    if (subject.empty()) return "anomaly";
    if (subject.find("tamper") != std::string::npos) return "anomaly";
    return "clean";
}

// -------------------------------------------------------- EmergencyMode ---

EmergencyMode::EmergencyMode() { up_.fill(true); }

int EmergencyMode::set_service(ServiceId id, bool up, std::string& err) {
    const size_t i = static_cast<size_t>(id);
    if (id == ServiceId::Count_ || i >= up_.size()) {
        err = "unknown service id";
        return -EINVAL;
    }
    std::lock_guard<std::mutex> lk(mu_);
    up_[i] = up;
    return 0;
}

bool EmergencyMode::service_up(ServiceId id) const {
    std::lock_guard<std::mutex> lk(mu_);
    return up_[static_cast<size_t>(id)];
}

bool EmergencyMode::emergency() const {
    std::lock_guard<std::mutex> lk(mu_);
    for (bool v : up_)
        if (!v) return true;
    return false;
}

std::vector<ServiceId> EmergencyMode::degraded() const {
    std::vector<ServiceId> out;
    std::lock_guard<std::mutex> lk(mu_);
    for (size_t i = 0; i < up_.size(); ++i)
        if (!up_[i]) out.push_back(static_cast<ServiceId>(i));
    return out;
}

void EmergencyMode::set_offline_key(const std::vector<uint8_t>& key) {
    std::lock_guard<std::mutex> lk(mu_);
    offline_key_ = key;
}

bool EmergencyMode::has_offline_key() const {
    std::lock_guard<std::mutex> lk(mu_);
    return !offline_key_.empty();
}

void EmergencyMode::xor_key(std::vector<uint8_t>& buf, const std::vector<uint8_t>& key) {
    for (size_t i = 0; i < buf.size(); ++i)
        buf[i] ^= key[(i / key.size() + i) % key.size()];
}

void EmergencyMode::seal_xor(std::vector<uint8_t>& buf, const std::vector<uint8_t>& key) {
    if (!key.empty()) xor_key(buf, key);
}

int EmergencyMode::unseal(std::vector<uint8_t>& buf, bool* degraded_out, std::string& err) {
    std::vector<uint8_t> key;
    bool kms_up;
    {
        std::lock_guard<std::mutex> lk(mu_);
        kms_up = up_[static_cast<size_t>(ServiceId::Kms)];
        if (!kms_up) key = offline_key_; // fail-open recovery path
    }
    if (kms_up) {
        if (degraded_out) *degraded_out = false;
        return 0; // KMS unseals in place upstream; nothing local to do
    }
    if (key.empty()) {
        err = "kms down and no offline key cache";
        return -EKEYREJECTED; // fail-closed for sealed data
    }
    xor_key(buf, key);
    if (degraded_out) *degraded_out = true;
    return 0;
}

std::string EmergencyMode::probe_json() const {
    std::array<bool, static_cast<size_t>(ServiceId::Count_)> states{};
    bool rep_deg;
    bool has_key;
    {
        std::lock_guard<std::mutex> lk(mu_);
        states = up_;
        rep_deg = rep_degraded_;
        has_key = !offline_key_.empty();
    }
    const bool any_down = [&] {
        for (bool v : states)
            if (!v) return true;
        return false;
    }();
    std::string out = "{\n  \"schema\": \"squfs-failopen/1\",\n  \"emergency_mode\": ";
    out += any_down ? "true" : "false";
    out += ",\n  \"services\": {";
    for (size_t i = 0; i < states.size(); ++i) {
        if (i) out += ", ";
        char b[64];
        std::snprintf(b, sizeof(b), "\"%s\": \"%s\"", service_id_str(static_cast<ServiceId>(i)),
                      states[i] ? "up" : "down");
        out += b;
    }
    out += "},\n  \"degraded\": [";
    bool first = true;
    for (size_t i = 0; i < states.size(); ++i) {
        if (states[i]) continue;
        if (!first) out += ", ";
        first = false;
        out += "\"";
        out += service_id_str(static_cast<ServiceId>(i));
        out += "\"";
    }
    out += "],\n  \"subsystems\": {";
    out += "\"cas\": \"";
    out += states[static_cast<size_t>(ServiceId::Kms)] ? "ok" : "degraded";
    out += "\", \"decompression\": \"";
    out += states[static_cast<size_t>(ServiceId::Gpu)] ? "ok" : "degraded";
    out += "\", \"policy\": \"";
    out += states[static_cast<size_t>(ServiceId::Llm)] ? "ok" : "degraded";
    out += "\", \"rep\": \"";
    out += rep_deg ? "degraded" : "ok";
    out += "\"},\n  \"markers\": {";
    out += "\"kms\": \"";
    if (states[static_cast<size_t>(ServiceId::Kms)]) out += "kms";
    else if (has_key) out += "offline-key-cache";
    else out += "fail-closed";
    out += "\"}\n}";
    return out;
}

// ----------------------------------------------------------- PolicyRouter ---

int PolicyRouter::resolve(PolicyKind kind, const std::string& llm_value,
                          const std::string& static_value, const std::string& reason_if_degraded,
                          bool use_llm, PolicyDecision& out) {
    out = PolicyDecision{};
    out.kind = kind;
    out.seq = audit_.size() + 1;
    if (use_llm) {
        out.value = llm_value;
        out.source = "llm";
        out.degraded = false;
        out.reason.clear();
    } else {
        out.value = static_value;
        out.source = "static";
        out.degraded = true;
        out.reason = reason_if_degraded;
    }
    audit_.push_back(out);
    return 0;
}

int PolicyRouter::decide(PolicyKind kind, const std::string& sample, PolicyDecision& out) {
    const std::string st = StaticPolicy::classify(sample);
    const bool llm_allowed = engine_ != nullptr && em_.service_up(ServiceId::Llm);
    if (engine_ != nullptr && !llm_allowed)
        return resolve(kind, "", st, "llm_down", false, out);
    if (engine_ == nullptr) return resolve(kind, "", st, "no_engine", false, out);
    std::string v;
    const int rc = engine_->classify(sample, v);
    if (rc == 0) return resolve(kind, v, st, "", true, out);
    return resolve(kind, "", st, rc == -ETIMEDOUT ? "llm_timeout" : "llm_error", false, out);
}

int PolicyRouter::decide_tier(uint64_t size_bytes, uint64_t accesses, uint64_t last_age_ms,
                              PolicyDecision& out) {
    const std::string st = StaticPolicy::decide_tier(size_bytes, accesses, last_age_ms);
    const bool llm_allowed = engine_ != nullptr && em_.service_up(ServiceId::Llm);
    if (engine_ != nullptr && !llm_allowed)
        return resolve(PolicyKind::Tier, "", st, "llm_down", false, out);
    if (engine_ == nullptr) return resolve(PolicyKind::Tier, "", st, "no_engine", false, out);
    std::string v;
    const int rc = engine_->decide_tier(size_bytes, accesses, last_age_ms, v);
    if (rc == 0) return resolve(PolicyKind::Tier, v, st, "", true, out);
    return resolve(PolicyKind::Tier, "", st, rc == -ETIMEDOUT ? "llm_timeout" : "llm_error",
                   false, out);
}

int PolicyRouter::detect_anomaly(const std::string& subject, PolicyDecision& out) {
    const std::string st = StaticPolicy::detect_anomaly(subject);
    const bool llm_allowed = engine_ != nullptr && em_.service_up(ServiceId::Llm);
    if (engine_ != nullptr && !llm_allowed)
        return resolve(PolicyKind::Anomaly, "", st, "llm_down", false, out);
    if (engine_ == nullptr) return resolve(PolicyKind::Anomaly, "", st, "no_engine", false, out);
    std::string v;
    const int rc = engine_->detect_anomaly(subject, v);
    if (rc == 0) return resolve(PolicyKind::Anomaly, v, st, "", true, out);
    return resolve(PolicyKind::Anomaly, "", st, rc == -ETIMEDOUT ? "llm_timeout" : "llm_error",
                   false, out);
}

} // namespace squfs
