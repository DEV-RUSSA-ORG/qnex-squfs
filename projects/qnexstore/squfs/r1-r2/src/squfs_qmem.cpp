// SPDX-License-Identifier: GPL-3.0
// SQUFS QNEXQMEM user-space core: GF(2) duplets over banks of 512 lanes
// x 9 planes, quorum 5-of-9 read, verify/heal, teleport ownership handoff,
// QMEMSNP1 snapshots with Streebog-256 footer. Ported from qtafs
// qnexqmem.cpp and QubitBackend (qnexstor.cpp:338-557); CPU-only recovery
// path (canon invariant 3), no network, no external state.
#include "squfs_qmem.h"
#include "squfs_crypto.h"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#include <vector>

namespace squfs {
namespace qmem {

// QMEMSNP1 on-disk layout, SQUFS01 style (Streebog-256 integrity footer
// instead of the checksum-less qtafs original):
//   [0..7]   magic "QMEMSNP1"
//   [8..11]  banks (LE32)
//   [12..15] lanes per bank (LE32)   = 512
//   [16..19] planes (LE32)           = 9
//   [20..23] record_size (LE32)      = 144
//   [24..27] schema (LE32)           = 1
//   [28..35] handoff epoch (LE64)
//   [36..43] owner (LE64)
//   [44..63] reserved, zero
//   [64..]   bank-major, plane-major Duplet records:
//            h1[64] || twin[64] || owner LE64 || alive u8 || pad[7] zero
//   [end]    streebog256(header || records), 32 bytes
constexpr uint8_t  SNP_MAGIC[8]    = {'Q','M','E','M','S','N','P','1'};
constexpr uint32_t SNP_SCHEMA      = 1;
constexpr size_t   SNP_HDR_SIZE    = 64;
constexpr size_t   SNP_FOOTER_SIZE = 32;

static void put_le16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put_le32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void put_le64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i));
}
static uint16_t get_le16(const uint8_t* p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
static uint32_t get_le32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t get_le64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (uint64_t)p[i] << (8 * i);
    return v;
}

Qmem::Qmem(int banks) : banks_(banks > 0 ? banks : 1), ring_((size_t)(banks_ > 0 ? banks_ : 1) * PLANES * LANES) {
    // P: bit permutation over GF(2), golden seed 20261215 (qtafs
    // QubitBackend::perm_init, qnexstor.cpp:461-470). Keep bit-exact.
    uint64_t s = PERM_SEED;
    auto rnd = [&]() { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; };
    for (int i = 0; i < PERM_BITS; ++i) perm_[i] = (uint16_t)i;
    for (int i = PERM_BITS - 1; i > 0; --i) {
        size_t j = (size_t)(rnd() % (uint64_t)(i + 1));
        uint16_t t = perm_[i]; perm_[i] = perm_[j]; perm_[j] = t;
    }
    for (int i = 0; i < PERM_BITS; ++i) inv_[perm_[i]] = (uint16_t)i;
    for (auto& d : ring_) d.alive = 1;
}

const Duplet& Qmem::at(int plane, int lane) const {
    return ring_[(size_t)(lane / LANES) * PLANES * LANES + (size_t)plane * LANES + (size_t)(lane % LANES)];
}

Duplet& Qmem::at(int plane, int lane) {
    return ring_[(size_t)(lane / LANES) * PLANES * LANES + (size_t)plane * LANES + (size_t)(lane % LANES)];
}

void Qmem::pair(const uint8_t h1[DUPLET_BYTES], uint8_t twin[DUPLET_BYTES]) const {
    std::memset(twin, 0, DUPLET_BYTES);
    for (int i = 0; i < PERM_BITS; ++i) {
        uint8_t bit = (uint8_t)((h1[i >> 3] >> (i & 7)) & 1);
        if (bit) twin[perm_[i] >> 3] |= (uint8_t)(1u << (perm_[i] & 7));
    }
}

void Qmem::unpair(const uint8_t twin[DUPLET_BYTES], uint8_t h1[DUPLET_BYTES]) const {
    std::memset(h1, 0, DUPLET_BYTES);
    for (int i = 0; i < PERM_BITS; ++i) {
        uint8_t bit = (uint8_t)((twin[perm_[i] >> 3] >> (perm_[i] & 7)) & 1);
        if (bit) h1[i >> 3] |= (uint8_t)(1u << (i & 7));
    }
}

bool Qmem::h1_ok(const Duplet& d) const {
    uint8_t t[DUPLET_BYTES];
    pair(d.h1, t);
    return d.alive == 1 && std::memcmp(t, d.twin, DUPLET_BYTES) == 0;
}

void Qmem::write_lane(int lane, const uint8_t data[DUPLET_BYTES], uint64_t owner) {
    uint8_t twin[DUPLET_BYTES];
    pair(data, twin);
    for (int p = 0; p < PLANES; ++p) {
        Duplet& d = at(p, lane);
        std::memcpy(d.h1, data, DUPLET_BYTES);
        std::memcpy(d.twin, twin, DUPLET_BYTES);
        d.owner = owner ? owner : owner_;
        d.alive = 1;
    }
}

int Qmem::store(const uint8_t* data, size_t len, uint64_t owner) {
    size_t slots = (len + DUPLET_BYTES - 1) / DUPLET_BYTES;
    if (slots > (size_t)capacity_lanes()) slots = (size_t)capacity_lanes();
    for (size_t s = 0; s < slots; ++s) {
        uint8_t h1[DUPLET_BYTES] = {0};
        size_t off = s * DUPLET_BYTES;
        size_t n = len - off < DUPLET_BYTES ? len - off : DUPLET_BYTES;
        std::memcpy(h1, data + off, n);
        write_lane((int)s, h1, owner);
    }
    return (int)slots;
}

int Qmem::verify() const {
    int bad = 0;
    for (int l = 0; l < capacity_lanes(); ++l)
        for (int p = 0; p < PLANES; ++p)
            if (!h1_ok(at(p, l))) ++bad;
    return bad;
}

int Qmem::corrupt(int plane, int lane) {
    if (plane < 0 || plane >= PLANES || lane < 0 || lane >= capacity_lanes()) return -1;
    Duplet& d = at(plane, lane);
    d.h1[0] ^= 0xFF;
    d.alive = 0;
    return 0;
}

int Qmem::corrupt_both(int lane) {
    if (lane < 0 || lane >= capacity_lanes()) return -1;
    for (int p = 0; p < PLANES; ++p) {
        Duplet& d = at(p, lane);
        d.h1[1] ^= 0x55;
        if (p < 4) d.twin[2] ^= 0xAA;
        d.alive = 0;
    }
    return 0;
}

int Qmem::read_lane_from(int plane, int lane, uint8_t out[DUPLET_BYTES]) const {
    const Duplet& d = at(plane, lane);
    if (h1_ok(d)) {
        std::memcpy(out, d.h1, DUPLET_BYTES);
    } else {
        unpair(d.twin, out);
    }
    return 0;
}

int Qmem::read_lane(int lane, uint8_t out[DUPLET_BYTES]) const {
    // 1. Any plane with an intact pair yields h1 directly.
    for (int p = 0; p < PLANES; ++p) {
        if (h1_ok(at(p, lane))) {
            std::memcpy(out, at(p, lane).h1, DUPLET_BYTES);
            return 0;
        }
    }
    // 2. Twin quorum: with at most 4 planes lost, 5 identical twins agree.
    for (int p = 0; p < PLANES; ++p) {
        int votes = 0;
        for (int q = 0; q < PLANES; ++q)
            if (std::memcmp(at(p, lane).twin, at(q, lane).twin, DUPLET_BYTES) == 0) ++votes;
        if (votes >= QUORUM) {
            unpair(at(p, lane).twin, out);
            return 0;
        }
    }
    // 3. h1 quorum backed by at least one matching recomputed twin.
    for (int p = 0; p < PLANES; ++p) {
        int votes = 0;
        for (int q = 0; q < PLANES; ++q)
            if (std::memcmp(at(p, lane).h1, at(q, lane).h1, DUPLET_BYTES) == 0) ++votes;
        if (votes >= QUORUM) {
            uint8_t t[DUPLET_BYTES];
            pair(at(p, lane).h1, t);
            int tvotes = 0;
            for (int q = 0; q < PLANES; ++q)
                if (std::memcmp(t, at(q, lane).twin, DUPLET_BYTES) == 0) ++tvotes;
            if (tvotes >= 1) {
                std::memcpy(out, at(p, lane).h1, DUPLET_BYTES);
                return 0;
            }
        }
    }
    return -1;
}

int Qmem::heal() {
    int healed = 0;
    uint8_t recovered[DUPLET_BYTES];
    for (int lane = 0; lane < capacity_lanes(); ++lane) {
        bool all_ok = true;
        for (int p = 0; p < PLANES; ++p)
            if (!h1_ok(at(p, lane))) { all_ok = false; break; }
        if (all_ok) continue;
        if (read_lane(lane, recovered) == 0) {
            uint64_t own = at(0, lane).owner;
            write_lane(lane, recovered, own);
            ++healed;
        }
    }
    return healed;
}

int Qmem::fetch(uint8_t* out, size_t cap) const {
    size_t total = (size_t)capacity_lanes() * DUPLET_BYTES;
    if (cap < total) total = cap;
    for (size_t off = 0; off < total; off += DUPLET_BYTES) {
        uint8_t h1[DUPLET_BYTES];
        if (read_lane((int)(off / DUPLET_BYTES), h1) != 0) return -1;
        size_t n = total - off < DUPLET_BYTES ? total - off : DUPLET_BYTES;
        std::memcpy(out + off, h1, n);
    }
    return (int)total;
}

int Qmem::teleport(int lane, uint64_t new_owner, int src_plane) {
    if (lane < 0 || lane >= capacity_lanes() || src_plane < 0 || src_plane >= PLANES) return -1;
    uint8_t h1[DUPLET_BYTES];
    read_lane_from(src_plane, lane, h1);
    write_lane(lane, h1, new_owner);
    owner_ = new_owner;
    ++epoch_;  // handoff epoch, CMPXCHG-epoch semantics per ADR-107
    return 0;
}

int Qmem::snapshot_save(const std::string& path) const {
    const size_t body = (size_t)banks_ * PLANES * LANES * sizeof(Duplet);
    std::vector<uint8_t> img(SNP_HDR_SIZE + body);
    uint8_t* hdr = img.data();
    std::memcpy(hdr, SNP_MAGIC, 8);
    put_le32(hdr + 8, (uint32_t)banks_);
    put_le32(hdr + 12, LANES);
    put_le32(hdr + 16, PLANES);
    put_le32(hdr + 20, (uint32_t)sizeof(Duplet));
    put_le32(hdr + 24, SNP_SCHEMA);
    put_le64(hdr + 28, epoch_);
    put_le64(hdr + 36, owner_);
    // hdr[44..63] reserved, already zero
    uint8_t* rec = img.data() + SNP_HDR_SIZE;
    for (int b = 0; b < banks_; ++b) {
        for (int p = 0; p < PLANES; ++p) {
            for (int l = 0; l < LANES; ++l) {
                const Duplet& d = ring_[(size_t)b * PLANES * LANES + (size_t)p * LANES + l];
                std::memcpy(rec, d.h1, DUPLET_BYTES);
                std::memcpy(rec + 64, d.twin, DUPLET_BYTES);
                put_le64(rec + 128, d.owner);
                rec[136] = d.alive;
                std::memset(rec + 137, 0, 7);
                rec += sizeof(Duplet);
            }
        }
    }
    uint8_t digest[32];
    streebog256(img.data(), img.size(), digest);
    img.resize(img.size() + SNP_FOOTER_SIZE);
    std::memcpy(img.data() + img.size() - SNP_FOOTER_SIZE, digest, SNP_FOOTER_SIZE);

    std::string tmp = path + ".tmp";
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    bool ok = (size_t)::write(fd, img.data(), img.size()) == img.size() && ::fdatasync(fd) == 0;
    ::close(fd);
    if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0) {
        ::unlink(tmp.c_str());
        return -1;
    }
    return 0;
}

int Qmem::snapshot_load(const std::string& path) {
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) return -1;
    const size_t want = SNP_HDR_SIZE + (size_t)banks_ * PLANES * LANES * sizeof(Duplet) + SNP_FOOTER_SIZE;
    std::vector<uint8_t> img(want);
    size_t got = 0;
    while (got < want) {
        ssize_t r = ::read(fd, img.data() + got, want - got);
        if (r < 0) { ::close(fd); return -1; }
        if (r == 0) break;
        got += (size_t)r;
    }
    ::close(fd);
    if (got != want) return -1;
    const uint8_t* hdr = img.data();
    if (std::memcmp(hdr, SNP_MAGIC, 8) != 0) return -1;
    if (get_le32(hdr + 8) != (uint32_t)banks_ || get_le32(hdr + 12) != LANES ||
        get_le32(hdr + 16) != PLANES || get_le32(hdr + 20) != (uint32_t)sizeof(Duplet) ||
        get_le32(hdr + 24) != SNP_SCHEMA) return -1;
    uint8_t digest[32];
    streebog256(img.data(), want - SNP_FOOTER_SIZE, digest);
    if (std::memcmp(digest, img.data() + want - SNP_FOOTER_SIZE, SNP_FOOTER_SIZE) != 0) return -1;
    epoch_ = get_le64(hdr + 28);
    owner_ = get_le64(hdr + 36);
    const uint8_t* rec = img.data() + SNP_HDR_SIZE;
    for (int b = 0; b < banks_; ++b) {
        for (int p = 0; p < PLANES; ++p) {
            for (int l = 0; l < LANES; ++l) {
                Duplet& d = ring_[(size_t)b * PLANES * LANES + (size_t)p * LANES + l];
                std::memcpy(d.h1, rec, DUPLET_BYTES);
                std::memcpy(d.twin, rec + 64, DUPLET_BYTES);
                d.owner = get_le64(rec + 128);
                d.alive = rec[136];
                rec += sizeof(Duplet);
            }
        }
    }
    return 0;
}

static void ser_hdr(uint8_t* buf, uint32_t magic, uint8_t schema) {
    put_le32(buf, magic);
    buf[4] = schema;
    buf[5] = 0;
    buf[6] = 0;
    buf[7] = 0;
}

static int ser_check_hdr(const uint8_t* buf, uint32_t magic, uint8_t schema) {
    if (get_le32(buf) != magic) return -EPROTOTYPE;   // wrong type: refuse to mix layouts
    if (buf[4] != schema) return -EOPNOTSUPP;         // unknown schema version
    return 0;
}

int Qmem::serialize_page(uint8_t* out, const Page& p) {
    uint8_t* w = out + SER_HDR;
    ser_hdr(out, SER_MAGIC_PAGE, 1);
    for (int i = 0; i < 8; ++i) {
        uint64_t raw;
        std::memcpy(&raw, &p.coeffs[i], 8);
        put_le64(w + 8 * i, raw);
    }
    w += 64;
    put_le16(w, p.trit_mask);    w += 2;
    put_le16(w, p.flags);        w += 2;
    put_le32(w, p.entropy_seed); w += 4;
    put_le64(w, p.timestamp_ns); w += 8;
    put_le64(w, p.sequence_id);
    return PAGE_SER_SIZE;
}

int Qmem::deserialize_page(Page& p, const uint8_t* buf) {
    int err = ser_check_hdr(buf, SER_MAGIC_PAGE, 1);
    if (err) return err;
    const uint8_t* r = buf + SER_HDR;
    for (int i = 0; i < 8; ++i) {
        uint64_t raw = get_le64(r + 8 * i);
        std::memcpy(&p.coeffs[i], &raw, 8);
    }
    r += 64;
    p.trit_mask    = get_le16(r); r += 2;
    p.flags        = get_le16(r); r += 2;
    p.entropy_seed = get_le32(r); r += 4;
    p.timestamp_ns = get_le64(r); r += 8;
    p.sequence_id  = get_le64(r);
    std::memset(p.padding, 0, sizeof(p.padding));
    return 0;
}

int Qmem::serialize_duplet(uint8_t* out, const DupletWord& d) {
    uint8_t* w = out + SER_HDR;
    ser_hdr(out, SER_MAGIC_DUPLET, 1);
    for (int i = 0; i < 3; ++i) put_le64(w + 8 * i, d.chain[i]);
    w += 24;
    for (int i = 0; i < 3; ++i) put_le64(w + 8 * i, d.cochain[i]);
    w += 24;
    for (int i = 0; i < 2; ++i) put_le64(w + 8 * i, d.reserved[i]);
    return DUPLET_SER_SIZE;
}

int Qmem::deserialize_duplet(DupletWord& d, const uint8_t* buf) {
    int err = ser_check_hdr(buf, SER_MAGIC_DUPLET, 1);
    if (err) return err;
    const uint8_t* r = buf + SER_HDR;
    for (int i = 0; i < 3; ++i) d.chain[i] = get_le64(r + 8 * i);
    r += 24;
    for (int i = 0; i < 3; ++i) d.cochain[i] = get_le64(r + 8 * i);
    r += 24;
    for (int i = 0; i < 2; ++i) d.reserved[i] = get_le64(r + 8 * i);
    return 0;
}

} // namespace qmem
} // namespace squfs
