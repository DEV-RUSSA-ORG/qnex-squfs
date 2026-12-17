// SPDX-License-Identifier: GPL-3.0
// SQUFS CAS layer (canon A.3): content-addressed store on 8 KiB quanta / 64 KiB extents.
// Address = Streebog-256(data) per GOST R 34.11-2012; zero-elision and operator
// representation (const / repeat / xor_blocks) with mandatory byte-exact verification.
// Hardening: digest-collision content gate (CAS_COLLISION), snapshot pinning,
// thread-safe store (single mutex, hashing/verification outside the lock),
// restartable mark-sweep GC with resumable sweep.
#pragma once
#include "squfs01.h"
#include <atomic>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace squfs {

enum class CasKind : uint8_t {
    Content     = 0, // raw bytes stored in the table
    ZeroQuantum = 1, // all-zero 8 KiB quantum stub (stores nothing)
    ZeroExtent  = 2, // all-zero 64 KiB extent stub (stores nothing)
    OpConst     = 3, // operator: constant fill, payload = {value}
    OpRepeat    = 4, // operator: periodic pattern, payload = {period, template[period]}, period <= 64
    OpXorBlocks = 5, // operator: affine-Sylvester xor of base blocks, payload = {k, A, B[j]}
};

enum class CasError {
    None          = 0,
    InvalidLength = 1, // len is neither 8 KiB nor 64 KiB (canon A.1)
    Collision     = 2, // digest match with different content (CAS_COLLISION); entry untouched
};

enum class GcPhase {
    Idle      = 0, // no GC cycle in flight
    Marking   = 1, // gc_reset_marks() done, roots being pinned via gc_mark()
    Sweeping  = 2, // gc_sweep() aborted mid-way by the fault hook; resumable
};

// 33-byte address: representation kind + Streebog-256 digest of the original data.
// The digest is the content identity: identical quanta always map to one address
// regardless of which representation (content/operator) was stored first.
struct CasAddr {
    uint8_t kind = 0;
    uint8_t digest[32] = {};

    bool operator==(const CasAddr& o) const {
        return kind == o.kind && std::memcmp(digest, o.digest, 32) == 0;
    }
    bool operator<(const CasAddr& o) const {
        const int c = std::memcmp(digest, o.digest, 32);
        return c < 0 || (c == 0 && kind < o.kind);
    }
    std::string to_hex() const; // "<kind-as-2-hex>:<64-hex digest>"
};

// Per-store counters (cas-bench / tests). No randomness anywhere: deterministic.
struct CasStats {
    uint64_t puts = 0;           // put() calls (non-zero data)
    uint64_t dedup_hits = 0;     // put() resolved to an existing entry
    uint64_t zero_elided = 0;    // put() calls resolved to a zero stub
    uint64_t operator_hits = 0;  // put() calls stored as operator representation
    uint64_t content_stored = 0; // put() calls stored as raw content
    uint64_t collisions = 0;     // put() refused: digest match, content mismatch
    uint64_t stribog_ns = 0;     // cumulative Streebog-256 time in put() path
};

class CasStore {
public:
    explicit CasStore(size_t initial_capacity = 1024);
    CasStore(const CasStore&) = delete;
    CasStore& operator=(const CasStore&) = delete;

    // Well-known zero stubs (canonical, computed once from 8K/64K zero buffers).
    static const CasAddr& zero_addr_quantum(); // kind = ZeroQuantum
    static const CasAddr& zero_addr_extent();  // kind = ZeroExtent

    // Content digest function (GOST Streebog-256 by default); replaceable so
    // tests can inject digest collisions without weakening production hashing.
    using DigestFn = void (*)(const uint8_t* data, size_t len, uint8_t out[32]);
    void set_digest_fn(DigestFn fn); // nullptr restores Streebog-256

    // Address and optionally store data (len must be SQUFS_QUANTUM_BYTES or
    // SQUFS_EXTENT_BYTES). Zero buffers resolve to stubs without hashing or
    // table insertion. A digest hit is verified byte-exact against the stored
    // content; a mismatch refuses with CasError::Collision and touches nothing.
    // Operator candidates are verified byte-exact before use; mismatch falls
    // back to raw content storage.
    bool put(const uint8_t* data, size_t len, CasAddr& out, CasError* err = nullptr);

    // Render the addressed content: stubs produce zeros, operators reconstruct,
    // content copies. Returns false if the address is unknown.
    bool get(const CasAddr& addr, std::vector<uint8_t>& out) const;

    bool contains(const CasAddr& addr) const;   // zero stubs are always contained
    uint64_t ref_count(const CasAddr& addr) const; // zero stubs: 0
    bool inc_ref(const CasAddr& addr);          // zero stubs: no-op success
    bool dec_ref(const CasAddr& addr);          // zero stubs: no-op; never below pin

    // Snapshot pinning: pinned entries survive GC regardless of mark state,
    // and dec_ref never drops their refcount below pin_count. Pins are
    // runtime-only and are not serialized into the file index.
    bool snapshot_pin(const std::vector<CasAddr>& addrs);
    bool snapshot_unpin(const std::vector<CasAddr>& addrs);

    size_t entry_count() const;    // table entries (zero stubs are not entries)
    uint64_t stored_bytes() const; // physical payload bytes (zero stubs: 0)
    CasStats stats() const;

    // Entries in deterministic bucket order (used by GC tests and index dump).
    std::vector<CasAddr> list_entries() const;

    // Restartable mark-sweep GC over refcount. gc_reset_marks() opens a
    // Marking cycle (whole table unreachable); gc_mark() pins live roots;
    // gc_sweep() deletes entries that are unmarked OR have refcount 0 (and are
    // not snapshot-pinned), in ascending bucket order, and closes the cycle.
    // gc_restart() aborts an in-flight Marking/Sweeping cycle back to a fresh
    // Marking state (crash-recovery seam). The sweep fault hook is a test
    // seam: returning false aborts the sweep mid-way (state Sweeping); the
    // next gc_sweep() resumes safely. The hook must not re-enter the store.
    void gc_reset_marks();
    bool gc_mark(const CasAddr& addr); // zero stubs: no-op success
    size_t gc_sweep();
    GcPhase gc_phase() const;
    void gc_restart();
    using SweepFaultHook = std::function<bool(uint64_t freed_so_far)>;
    void set_sweep_fault_hook(SweepFaultHook h);

    // Optional file index (deterministic bucket order). Not a persistent store:
    // durable tiered placement of CAS payloads is ЭТАП 3 (see ADR-113).
    int save_index(const std::string& path, std::string& err) const;
    int load_index(const std::string& path, std::string& err);

private:
    struct Entry {
        bool occupied = false;
        CasAddr addr{};
        uint64_t refcount = 0;
        uint64_t pin_count = 0;
        bool marked = false;
        size_t data_len = 0;          // original quantum/extent length
        std::vector<uint8_t> payload; // Content: raw bytes; operators: params
    };

    // Internal helpers; the caller already holds mu_.
    static size_t digest_bucket(const uint8_t digest[32], size_t capacity);
    Entry* find(const uint8_t digest[32]);
    const Entry* find(const uint8_t digest[32]) const;
    Entry& insert(const CasAddr& addr, std::vector<uint8_t>&& payload);
    void rehash();
    bool entry_matches(const Entry& e, const uint8_t* data, size_t len) const;

    std::vector<Entry> table_; // open addressing, linear probing, power-of-two
    size_t entries_ = 0;
    CasStats stats_;
    std::atomic<DigestFn> digest_fn_{nullptr}; // nullptr -> squfs::streebog256
    GcPhase gc_phase_ = GcPhase::Idle;
    SweepFaultHook sweep_hook_;
    mutable std::mutex mu_;
};

} // namespace squfs
