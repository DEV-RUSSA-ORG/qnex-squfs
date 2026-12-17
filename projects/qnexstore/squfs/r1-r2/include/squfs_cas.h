// SPDX-License-Identifier: GPL-3.0
// SQUFS CAS layer (canon A.3): content-addressed store on 8 KiB quanta / 64 KiB extents.
// Address = Streebog-256(data) per GOST R 34.11-2012; zero-elision and operator
// representation (const / repeat / xor_blocks) with mandatory byte-exact verification.
#pragma once
#include "squfs01.h"
#include <cstdint>
#include <cstring>
#include <cstddef>
#include <string>
#include <vector>

namespace squfs {

enum class CasKind : uint8_t {
    Content     = 0, // raw bytes stored in the table
    ZeroQuantum = 1, // all-zero 8 KiB quantum stub (stores nothing)
    ZeroExtent  = 2, // all-zero 64 KiB extent stub (stores nothing)
    OpConst     = 3, // operator: constant fill, payload = {value}
    OpRepeat    = 4, // operator: periodic pattern, payload = {period, template[period]}, period <= 64
    OpXorBlocks = 5, // operator: Sylvester xor of base blocks, payload = {k, bases[k*(len>>k)]}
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

    // Address and optionally store data (len must be SQUFS_QUANTUM_BYTES or
    // SQUFS_EXTENT_BYTES). Zero buffers resolve to stubs without hashing or
    // table insertion; duplicates inc-ref the existing entry. Operator
    // candidates are verified byte-exact before use; mismatch falls back to
    // raw content storage. Returns false on invalid length.
    bool put(const uint8_t* data, size_t len, CasAddr& out);

    // Render the addressed content: stubs produce zeros, operators reconstruct,
    // content copies. Returns false if the address is unknown.
    bool get(const CasAddr& addr, std::vector<uint8_t>& out) const;

    bool contains(const CasAddr& addr) const;   // zero stubs are always contained
    uint64_t ref_count(const CasAddr& addr) const; // zero stubs: 0
    bool inc_ref(const CasAddr& addr);          // zero stubs: no-op success
    bool dec_ref(const CasAddr& addr);          // zero stubs: no-op success; 0 is saturated

    size_t entry_count() const;   // table entries (zero stubs are not entries)
    uint64_t stored_bytes() const; // physical payload bytes (zero stubs: 0)
    const CasStats& stats() const { return stats_; }

    // Entries in deterministic bucket order (used by GC tests and index dump).
    std::vector<CasAddr> list_entries() const;

    // GC mark-sweep: gc_reset_marks() marks everything unreachable,
    // gc_mark() pins live roots, gc_sweep() deletes entries that are unmarked
    // OR have refcount 0 (dec-ref to 0 makes a GC candidate), iterating in
    // ascending bucket order. Returns the number of deleted entries.
    void gc_reset_marks();
    bool gc_mark(const CasAddr& addr); // zero stubs: no-op success
    size_t gc_sweep();

    // Optional file index (deterministic bucket order). Not a persistent store:
    // durable tiered placement of CAS payloads is ЭТАП 3 (see ADR-113).
    int save_index(const std::string& path, std::string& err) const;
    int load_index(const std::string& path, std::string& err);

private:
    struct Entry {
        bool occupied = false;
        CasAddr addr{};
        uint64_t refcount = 0;
        bool marked = false;
        size_t data_len = 0;          // original quantum/extent length
        std::vector<uint8_t> payload; // Content: raw bytes; operators: params
    };

    static size_t digest_bucket(const uint8_t digest[32], size_t capacity);
    Entry* find(const uint8_t digest[32]);
    const Entry* find(const uint8_t digest[32]) const;
    Entry& insert(const CasAddr& addr, std::vector<uint8_t>&& payload);
    void rehash();

    std::vector<Entry> table_; // open addressing, linear probing, power-of-two
    size_t entries_ = 0;
    CasStats stats_;
};

} // namespace squfs
