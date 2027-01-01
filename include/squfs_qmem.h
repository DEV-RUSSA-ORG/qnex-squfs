// SPDX-License-Identifier: GPL-3.0
// SQUFS QNEXQMEM user-space core (autonomous stage 2): GF(2) duplets,
// banks of 512 lanes x 9 planes, quorum 5-of-9, verify/heal, teleport
// ownership handoff, QMEMSNP1 snapshots. Ported from qtafs qnexqmem.cpp
// and QubitBackend (qnexstor.cpp:338-557); P permutation seed 20261215 is
// the golden differential vector and must stay bit-exact.
#pragma once
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

namespace squfs {
namespace qmem {

constexpr int LANES         = 512;  // duplet lanes per bank per plane
constexpr int PLANES        = 9;    // 3 copies x 3 emulated nodes
constexpr int DUPLET_BYTES  = 64;   // quantum h1 size, twin is P*h1
constexpr int PAGE_BYTES    = 128;  // qnex_page size
constexpr int QUORUM        = 5;    // 5-of-9 planes
constexpr int PERM_BITS     = DUPLET_BYTES * 8;
constexpr uint64_t PERM_SEED = 20261215ULL;  // golden vector, qtafs QubitBackend::perm_init

// Canonical serialization tags per kernel/qnex-uapi/serialize.c (НХ-030):
// little-endian, magic + schema in an 8-byte header, layouts never mix.
constexpr uint32_t SER_MAGIC_PAGE   = 0x31504751u;  // "QPG1"
constexpr uint32_t SER_MAGIC_DUPLET = 0x31445051u;  // "QDP1"
constexpr int SER_HDR             = 8;
constexpr int PAGE_SER_SIZE       = SER_HDR + 64 + 2 + 2 + 4 + 8 + 8;  // 96
constexpr int DUPLET_SER_SIZE     = SER_HDR + DUPLET_BYTES;            // 72

// qnex_page layout per kernel/qnex-uapi/qnex.h (state page, 128 bytes).
struct Page {
    double   coeffs[8];      // 64 bytes: topological state coefficients
    uint16_t trit_mask;      // 2 bytes: packed ternary mask
    uint16_t flags;          // 2 bytes: flags
    uint32_t entropy_seed;   // 4 bytes: seed for stochastic reconstruction
    uint64_t timestamp_ns;   // 8 bytes: monotonic timestamp
    uint64_t sequence_id;    // 8 bytes: monotonic sequence ID
    uint8_t  padding[40];    // pad up to 128 bytes
};
static_assert(sizeof(Page) == PAGE_BYTES, "Page must be 128 bytes");

// DupletWord per kernel/qnex-uapi/duplet.h (canon v2.0 4.2), 64 bytes.
struct DupletWord {
    uint64_t chain[3];     // 24B: primal chain H1 coefficients
    uint64_t cochain[3];   // 24B: dual cochain H^1 coefficients
    uint64_t reserved[2];  // 16B: must be zero in schema v1
};
static_assert(sizeof(DupletWord) == DUPLET_BYTES, "DupletWord must be 64 bytes");

// In-memory ring record. Snapshot dump is a straight image of this struct
// (bank-major, plane-major within a bank) as in qtafs QubitBackend.
struct Duplet {
    uint8_t  h1[DUPLET_BYTES];
    uint8_t  twin[DUPLET_BYTES];  // P*h1
    uint64_t owner;
    uint8_t  alive;  // 1 = h1 intact, 0 = h1 destroyed (healable from twin)
    uint8_t  pad[7];
};
static_assert(sizeof(Duplet) == 144, "Duplet record must be 144 bytes");

class Qmem {
public:
    explicit Qmem(int banks = 2);

    int banks() const { return banks_; }
    int capacity_lanes() const { return banks_ * LANES; }

    // GF(2) pairing: twin = P*h1, h1 = P^-1*twin.
    void pair(const uint8_t h1[DUPLET_BYTES], uint8_t twin[DUPLET_BYTES]) const;
    void unpair(const uint8_t twin[DUPLET_BYTES], uint8_t h1[DUPLET_BYTES]) const;

    // Golden permutation tables (seed 20261215), exposed for differential tests.
    const uint16_t* perm() const { return perm_; }
    const uint16_t* inv_perm() const { return inv_; }

    // Store data into lanes; every lane is written to all 9 planes of its
    // bank. Returns the number of 64-byte slots stored (capped at capacity).
    int store(const uint8_t* data, size_t len, uint64_t owner);

    // Number of duplets whose pair check fails (h1/twin mismatch or !alive).
    int verify() const;

    // Fault injection, qtafs-compatible: single plane vs whole lane.
    int corrupt(int plane, int lane);
    int corrupt_both(int lane);

    // Restore every damaged lane from the quorum; returns lanes healed.
    int heal();

    // Quorum lane read (no heal): tolerates at most 4 lost planes.
    // Returns 0 on success, -1 when no quorum path reconstructs the lane.
    int read_lane(int lane, uint8_t out[DUPLET_BYTES]) const;

    // Read h1 from one specific plane (h1 if the pair is intact, else the
    // twin unpaired) — the qtafs read_lane_from primitive.
    int read_lane_from(int plane, int lane, uint8_t out[DUPLET_BYTES]) const;

    // Read the first cap bytes through the quorum path; returns bytes
    // written or -1. A lane failing quorum aborts with -1.
    int fetch(uint8_t* out, size_t cap) const;

    // Teleport = ownership handoff of one lane: the lane payload is
    // recovered from src_plane, re-paired and rewritten to all 9 planes
    // under new_owner, and the handoff epoch increments (no network).
    int teleport(int lane, uint64_t new_owner, int src_plane = 0);

    uint64_t owner() const { return owner_; }
    uint64_t epoch() const { return epoch_; }

    // QMEMSNP1 snapshot with SQUFS01-style Streebog-256 integrity footer.
    // Atomic save (tmp + rename). The instance banks count must match the
    // file. Returns 0 on success, -1 on error.
    int snapshot_save(const std::string& path) const;
    int snapshot_load(const std::string& path);

    // НХ-030 canonical serialization (QPG1/QDP1). Returns serialized size;
    // deserializers return 0 or -EPROTOTYPE/-EOPNOTSUPP like serialize.c.
    static int serialize_page(uint8_t* out, const Page& p);
    static int deserialize_page(Page& p, const uint8_t* buf);
    static int serialize_duplet(uint8_t* out, const DupletWord& d);
    static int deserialize_duplet(DupletWord& d, const uint8_t* buf);

private:
    const Duplet& at(int plane, int lane) const;
    Duplet& at(int plane, int lane);
    bool h1_ok(const Duplet& d) const;
    void write_lane(int lane, const uint8_t data[DUPLET_BYTES], uint64_t owner);

    int      banks_;
    std::vector<Duplet> ring_;  // banks_ x PLANES x LANES, bank-major then plane-major
    uint16_t perm_[PERM_BITS];
    uint16_t inv_[PERM_BITS];
    uint64_t owner_ = 1;
    uint64_t epoch_ = 1;
};

} // namespace qmem
} // namespace squfs
