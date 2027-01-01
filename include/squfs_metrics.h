// SPDX-License-Identifier: GPL-3.0
// SQUFS metrics registry (Stage 5, task d): Prometheus exposition over the
// squfs management plane. A flat (label-free, canonical names) registry of
// counters, gauges and fixed-bucket histograms with a deterministic scrape()
// (metrics sorted by name, fixed bucket boundaries) so tests can pin the
// exposition byte-exactly. The REST gateway exposes the registry at GET
// /metrics when attached (RestServer::attach_metrics) and records op
// counters + latency + CAS/rep/tier gauges itself; standalone helpers feed
// CAS and TierPool state into the canonical metric names:
//
//   squfs_rest_ops_total / squfs_rest_ops_<route>_total / squfs_rest_errors_total
//   squfs_rest_latency_ms (histogram, fixed ms buckets)
//   squfs_volumes_total, squfs_snapshots_<volume>_total
//   squfs_cas_dedup_ratio (percent), squfs_cas_stored_bytes, squfs_cas_entries,
//   squfs_cas_zero_elided_total, squfs_cas_gc_cycles_total, squfs_cas_gc_phase
//   squfs_rep_members, squfs_rep_quorum, squfs_rep_membership_epoch,
//   squfs_rep_epoch_term, squfs_rep_epoch_counter
//   squfs_tier_hot_extents / _warm_ / _cold_ / _stub_
#pragma once
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace squfs {

class CasStore;
class TierPool;
class EmergencyMode; // squfs_llm.h — fail-open service board

class MetricsRegistry {
public:
    enum class Type { Counter, Gauge, Histogram };

    MetricsRegistry();
    ~MetricsRegistry();
    MetricsRegistry(const MetricsRegistry&) = delete;
    MetricsRegistry& operator=(const MetricsRegistry&) = delete;

    // Metric names: [a-zA-Z_:][a-zA-Z0-9_:]* (Prometheus). First use defines
    // the type; a type clash is -EINVAL. Unknown name on read = 0.
    int counter_add(const std::string& name, uint64_t delta, std::string& err);
    int gauge_set(const std::string& name, int64_t v, std::string& err);
    int gauge_add(const std::string& name, int64_t delta, std::string& err);
    // Latency histogram; value_ms bucketed into the fixed boundaries below.
    int histogram_observe(const std::string& name, uint64_t value_ms, std::string& err);

    uint64_t counter_get(const std::string& name) const;
    int64_t gauge_get(const std::string& name) const;
    uint64_t histogram_count(const std::string& name) const;

    // Prometheus text exposition; byte-deterministic for a fixed operation
    // sequence (sorted names, fixed buckets, integer values only).
    std::string scrape() const;

    static const std::vector<uint64_t>& default_buckets(); // ms boundaries, ascending

private:
    struct Rec {
        Type type = Type::Counter;
        int64_t value = 0;          // counter/gauge
        uint64_t hsum = 0;          // histogram sum (ms)
        std::vector<uint64_t> hb;   // histogram per-bucket counts (buckets + Inf)
    };
    static bool valid_name(const std::string& name);
    int define(const std::string& name, Type t, std::string& err);
    const Rec* find(const std::string& name) const;

    mutable std::mutex mu_;
    std::map<std::string, Rec> recs_;
};

// Canonical squfs metric names (documented above); registration is implicit
// (first use defines), this helper only pre-declares HELP defaults.
void metrics_register_defaults(MetricsRegistry& reg);

// Feed CAS state: dedup ratio (percent integer), stored bytes, entry count,
// zero-elided and operator counters from CasStats; gc_phase from the store.
// gc_cycles is a delta: completed mark-sweep cycles since the previous
// report (the counter accumulates deltas; the driver of the GC knows them).
int metrics_from_cas_store(MetricsRegistry& reg, const CasStore& cas, uint64_t gc_cycles,
                           std::string& err);

// Feed tier distribution: resident extent counts per tier + offline stubs.
int metrics_from_tier_pool(MetricsRegistry& reg, const TierPool& pool, std::string& err);

// Feed the fail-open board (Stage 5 task f2 follow-up, release-audit wave):
// the emergency markers reach the external observer (Prometheus/alerting).
// Canonical gauge names:
//   squfs_failopen_llm_up / squfs_failopen_kms_up / squfs_failopen_gpu_up (0|1)
//   squfs_failopen_emergency         (any service down)
//   squfs_failopen_degraded_services (count of down services)
//   squfs_failopen_rep_degraded      (rep lane marker, caller-driven)
// The REST gateway refreshes these on every /metrics scrape while a board
// is attached (RestServer::attach_failopen).
int metrics_from_emergency(MetricsRegistry& reg, const EmergencyMode& em, std::string& err);

} // namespace squfs
