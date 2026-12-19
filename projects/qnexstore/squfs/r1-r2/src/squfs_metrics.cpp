// SPDX-License-Identifier: GPL-3.0
#include "squfs_metrics.h"

#include "squfs_cas.h"
#include "squfs_llm.h"
#include "squfs_tier.h"

#include <cctype>
#include <cstdio>

namespace squfs {

const std::vector<uint64_t>& MetricsRegistry::default_buckets() {
    static const std::vector<uint64_t> b = {1, 2, 5, 10, 20, 50, 100, 200, 500, 1000};
    return b;
}

MetricsRegistry::MetricsRegistry() = default;
MetricsRegistry::~MetricsRegistry() = default;

bool MetricsRegistry::valid_name(const std::string& name) {
    if (name.empty()) return false;
    auto is_first = [](char c) {
        return std::isalpha(static_cast<unsigned char>(c)) || c == '_' || c == ':';
    };
    auto is_rest = [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == ':';
    };
    if (!is_first(name.front())) return false;
    for (char c : name)
        if (!is_rest(c)) return false;
    return true;
}

int MetricsRegistry::define(const std::string& name, Type t, std::string& err) {
    if (!valid_name(name)) {
        err = "invalid metric name: " + name;
        return -EINVAL;
    }
    auto it = recs_.find(name);
    if (it == recs_.end()) {
        Rec r;
        r.type = t;
        if (t == Type::Histogram) r.hb.assign(default_buckets().size() + 1, 0);
        recs_.emplace(name, std::move(r));
        return 0;
    }
    if (it->second.type != t) {
        err = "metric type clash: " + name;
        return -EINVAL;
    }
    return 0;
}

int MetricsRegistry::counter_add(const std::string& name, uint64_t delta, std::string& err) {
    std::lock_guard<std::mutex> lk(mu_);
    int rc = define(name, Type::Counter, err);
    if (rc != 0) return rc;
    recs_[name].value += static_cast<int64_t>(delta);
    return 0;
}

int MetricsRegistry::gauge_set(const std::string& name, int64_t v, std::string& err) {
    std::lock_guard<std::mutex> lk(mu_);
    int rc = define(name, Type::Gauge, err);
    if (rc != 0) return rc;
    recs_[name].value = v;
    return 0;
}

int MetricsRegistry::gauge_add(const std::string& name, int64_t delta, std::string& err) {
    std::lock_guard<std::mutex> lk(mu_);
    int rc = define(name, Type::Gauge, err);
    if (rc != 0) return rc;
    recs_[name].value += delta;
    return 0;
}

int MetricsRegistry::histogram_observe(const std::string& name, uint64_t value_ms,
                                       std::string& err) {
    std::lock_guard<std::mutex> lk(mu_);
    int rc = define(name, Type::Histogram, err);
    if (rc != 0) return rc;
    Rec& r = recs_[name];
    const auto& buckets = default_buckets();
    size_t i = 0;
    while (i < buckets.size() && value_ms > buckets[i]) ++i;
    ++r.hb[i]; // i == buckets.size() means +Inf
    ++r.value; // count
    r.hsum += value_ms;
    return 0;
}

const MetricsRegistry::Rec* MetricsRegistry::find(const std::string& name) const {
    auto it = recs_.find(name);
    return it == recs_.end() ? nullptr : &it->second;
}

uint64_t MetricsRegistry::counter_get(const std::string& name) const {
    std::lock_guard<std::mutex> lk(mu_);
    const Rec* r = find(name);
    return r && r->type == Type::Counter ? static_cast<uint64_t>(r->value) : 0;
}

int64_t MetricsRegistry::gauge_get(const std::string& name) const {
    std::lock_guard<std::mutex> lk(mu_);
    const Rec* r = find(name);
    return r && r->type == Type::Gauge ? r->value : 0;
}

uint64_t MetricsRegistry::histogram_count(const std::string& name) const {
    std::lock_guard<std::mutex> lk(mu_);
    const Rec* r = find(name);
    return r && r->type == Type::Histogram ? static_cast<uint64_t>(r->value) : 0;
}

namespace {

const char* prom_type(MetricsRegistry::Type t) {
    switch (t) {
        case MetricsRegistry::Type::Counter: return "counter";
        case MetricsRegistry::Type::Gauge: return "gauge";
        case MetricsRegistry::Type::Histogram: return "histogram";
    }
    return "untyped";
}

} // namespace

std::string MetricsRegistry::scrape() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::string out;
    char b[160];
    for (const auto& kv : recs_) {
        const std::string& name = kv.first;
        const Rec& r = kv.second;
        std::snprintf(b, sizeof(b), "# TYPE %s %s\n", name.c_str(), prom_type(r.type));
        out += "# HELP ";
        out += name;
        out += " squfs metric\n";
        out += b;
        switch (r.type) {
            case Type::Counter:
            case Type::Gauge:
                std::snprintf(b, sizeof(b), "%s %lld\n", name.c_str(),
                              static_cast<long long>(r.value));
                out += b;
                break;
            case Type::Histogram: {
                const auto& buckets = default_buckets();
                uint64_t cum = 0;
                for (size_t i = 0; i < buckets.size(); ++i) {
                    cum += r.hb[i];
                    std::snprintf(b, sizeof(b), "%s_bucket{le=\"%llu\"} %llu\n", name.c_str(),
                                  static_cast<unsigned long long>(buckets[i]),
                                  static_cast<unsigned long long>(cum));
                    out += b;
                }
                cum += r.hb[buckets.size()];
                std::snprintf(b, sizeof(b), "%s_bucket{le=\"+Inf\"} %llu\n", name.c_str(),
                              static_cast<unsigned long long>(cum));
                out += b;
                std::snprintf(b, sizeof(b), "%s_sum %llu\n", name.c_str(),
                              static_cast<unsigned long long>(r.hsum));
                out += b;
                std::snprintf(b, sizeof(b), "%s_count %llu\n", name.c_str(),
                              static_cast<unsigned long long>(r.value));
                out += b;
                break;
            }
        }
    }
    return out;
}

void metrics_register_defaults(MetricsRegistry& reg) {
    // HELP defaults are emitted statically by scrape(); this helper fixes the
    // canonical set so a fresh registry already documents the full surface.
    std::string err;
    reg.counter_add("squfs_rest_ops_total", 0, err);
    reg.counter_add("squfs_rest_errors_total", 0, err);
    // squfs_rest_latency_ms is left undefined until the first request:
    // pre-observing a zero would pollute the histogram count.
    reg.gauge_set("squfs_volumes_total", 0, err);
    reg.counter_add("squfs_cas_zero_elided_total", 0, err);
    reg.counter_add("squfs_cas_gc_cycles_total", 0, err);
    reg.gauge_set("squfs_cas_dedup_ratio", 0, err);
    reg.gauge_set("squfs_cas_stored_bytes", 0, err);
    reg.gauge_set("squfs_cas_entries", 0, err);
    reg.gauge_set("squfs_cas_gc_phase", 0, err);
    reg.gauge_set("squfs_rep_members", 0, err);
    reg.gauge_set("squfs_rep_quorum", 0, err);
    reg.gauge_set("squfs_rep_membership_epoch", 0, err);
    reg.gauge_set("squfs_rep_epoch_term", 0, err);
    reg.gauge_set("squfs_rep_epoch_counter", 0, err);
    reg.gauge_set("squfs_tier_hot_extents", 0, err);
    reg.gauge_set("squfs_tier_warm_extents", 0, err);
    reg.gauge_set("squfs_tier_cold_extents", 0, err);
    reg.gauge_set("squfs_tier_stub_extents", 0, err);
}

int metrics_from_cas_store(MetricsRegistry& reg, const CasStore& cas, uint64_t gc_cycles,
                           std::string& err) {
    const CasStats s = cas.stats();
    reg.counter_add("squfs_cas_zero_elided_total", s.zero_elided, err);
    reg.counter_add("squfs_cas_gc_cycles_total", gc_cycles, err);
    reg.gauge_set("squfs_cas_stored_bytes", static_cast<int64_t>(cas.stored_bytes()), err);
    reg.gauge_set("squfs_cas_entries", static_cast<int64_t>(cas.entry_count()), err);
    const uint64_t denom = s.puts;
    const uint64_t ratio = denom == 0 ? 0 : (s.dedup_hits * 100) / denom;
    reg.gauge_set("squfs_cas_dedup_ratio", static_cast<int64_t>(ratio), err);
    reg.gauge_set("squfs_cas_gc_phase", static_cast<int64_t>(cas.gc_phase()), err);
    return err.empty() ? 0 : -EINVAL;
}

int metrics_from_tier_pool(MetricsRegistry& reg, const TierPool& pool, std::string& err) {
    uint64_t hot = 0, warm = 0, cold = 0, stub = 0;
    for (uint64_t e : pool.extents()) {
        const TierExtRec* rec = pool.stat(e);
        if (!rec) continue;
        if (rec->loc == ExtentLoc::STUB) {
            ++stub;
            continue;
        }
        if (rec->tier == Tier::HOT) ++hot;
        else if (rec->tier == Tier::WARM) ++warm;
        else ++cold;
    }
    reg.gauge_set("squfs_tier_hot_extents", static_cast<int64_t>(hot), err);
    reg.gauge_set("squfs_tier_warm_extents", static_cast<int64_t>(warm), err);
    reg.gauge_set("squfs_tier_cold_extents", static_cast<int64_t>(cold), err);
    reg.gauge_set("squfs_tier_stub_extents", static_cast<int64_t>(stub), err);
    return err.empty() ? 0 : -EINVAL;
}

int metrics_from_emergency(MetricsRegistry& reg, const EmergencyMode& em, std::string& err) {
    int rc = 0;
    auto set = [&](const char* name, int64_t v) {
        if (reg.gauge_set(name, v, err) != 0) rc = -EINVAL;
    };
    set("squfs_failopen_llm_up", em.service_up(ServiceId::Llm) ? 1 : 0);
    set("squfs_failopen_kms_up", em.service_up(ServiceId::Kms) ? 1 : 0);
    set("squfs_failopen_gpu_up", em.service_up(ServiceId::Gpu) ? 1 : 0);
    set("squfs_failopen_emergency", em.emergency() ? 1 : 0);
    set("squfs_failopen_degraded_services",
        static_cast<int64_t>(em.degraded().size()));
    set("squfs_failopen_rep_degraded", em.rep_degraded() ? 1 : 0);
    return rc;
}

} // namespace squfs
