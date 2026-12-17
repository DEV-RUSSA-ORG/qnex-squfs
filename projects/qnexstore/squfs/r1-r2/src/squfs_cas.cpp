// SPDX-License-Identifier: GPL-3.0
#include "squfs_cas.h"
#include "squfs_crypto.h"
#include <chrono>
#include <cstring>
#include <fstream>
#include <utility>

namespace squfs {

static bool all_zero(const uint8_t* d, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; ++i) acc |= d[i];
    return acc == 0;
}

std::string CasAddr::to_hex() const {
    static const char* digits = "0123456789abcdef";
    std::string s;
    s.reserve(67);
    s.push_back(digits[(kind >> 4) & 0xf]);
    s.push_back(digits[kind & 0xf]);
    s.push_back(':');
    for (size_t i = 0; i < 32; ++i) {
        s.push_back(digits[digest[i] >> 4]);
        s.push_back(digits[digest[i] & 0xf]);
    }
    return s;
}

const CasAddr& CasStore::zero_addr_quantum() {
    static const CasAddr addr = [] {
        uint8_t z[SQUFS_QUANTUM_BYTES] = {};
        CasAddr a{};
        a.kind = static_cast<uint8_t>(CasKind::ZeroQuantum);
        streebog256(z, sizeof(z), a.digest);
        return a;
    }();
    return addr;
}

const CasAddr& CasStore::zero_addr_extent() {
    static const CasAddr addr = [] {
        uint8_t z[SQUFS_EXTENT_BYTES] = {};
        CasAddr a{};
        a.kind = static_cast<uint8_t>(CasKind::ZeroExtent);
        streebog256(z, sizeof(z), a.digest);
        return a;
    }();
    return addr;
}

// --- operator detection -----------------------------------------------------

// Payload layouts (original data length is carried by the entry, not payload):
//   OpConst:     {value}
//   OpRepeat:    {period, template[period]}                       period <= 64
//   OpXorBlocks: {k, A[(len>>k)], B[k*(len>>k)]}, k in 2..8; block i of the
//                len>>k-sized split equals A ^ XOR of B[j] over bits j of i
//                (affine Sylvester form; A is block 0). Accepted only when the
//                payload is strictly smaller than the raw data.
static bool is_const(const uint8_t* d, size_t len, std::vector<uint8_t>& payload) {
    for (size_t i = 1; i < len; ++i)
        if (d[i] != d[0]) return false;
    payload.assign(1, d[0]);
    return true;
}

static bool is_repeat(const uint8_t* d, size_t len, std::vector<uint8_t>& payload) {
    for (size_t p = 1; p <= 64; ++p) {
        bool ok = true;
        for (size_t i = p; i < len; ++i)
            if (d[i] != d[i - p]) { ok = false; break; }
        if (ok) {
            payload.clear();
            payload.push_back(static_cast<uint8_t>(p));
            payload.insert(payload.end(), d, d + p);
            return true;
        }
    }
    return false;
}

static bool is_xor_blocks(const uint8_t* d, size_t len, std::vector<uint8_t>& payload) {
    for (unsigned k = 2; k <= 8; ++k) {
        const size_t n_blocks = size_t{1} << k;
        if (len % n_blocks != 0) continue;
        const size_t bs = len >> k;
        std::vector<uint8_t> bases((k + 1) * bs);
        std::memcpy(bases.data(), d, bs); // A = block 0
        for (unsigned j = 0; j < k; ++j) {
            uint8_t* bj = bases.data() + (j + 1) * bs;
            const uint8_t* src = d + (size_t{1} << j) * bs;
            for (size_t b = 0; b < bs; ++b) bj[b] = d[b] ^ src[b];
        }
        std::vector<uint8_t> blk(bs);
        bool ok = true;
        for (size_t i = 1; i < n_blocks && ok; ++i) {
            std::memcpy(blk.data(), d, bs);
            for (unsigned j = 0; j < k; ++j) {
                if ((i >> j) & 1) {
                    const uint8_t* bj = bases.data() + (j + 1) * bs;
                    for (size_t b = 0; b < bs; ++b) blk[b] ^= bj[b];
                }
            }
            if (std::memcmp(blk.data(), d + i * bs, bs) != 0) ok = false;
        }
        if (ok) {
            payload.clear();
            payload.push_back(static_cast<uint8_t>(k));
            payload.insert(payload.end(), bases.begin(), bases.end());
            return true;
        }
    }
    return false;
}

// Byte-exact reconstruction of an operator payload into a data_len buffer.
// This is the mandatory anti-corruption gate in put(): any divergence between
// detector and reconstructor falls back to raw content storage.
static bool op_render(uint8_t kind, const std::vector<uint8_t>& payload,
                      size_t data_len, std::vector<uint8_t>& out) {
    out.assign(data_len, 0);
    if (kind == static_cast<uint8_t>(CasKind::OpConst)) {
        if (payload.size() != 1) return false;
        std::memset(out.data(), payload[0], data_len);
        return true;
    }
    if (kind == static_cast<uint8_t>(CasKind::OpRepeat)) {
        if (payload.empty() || payload[0] == 0 || payload[0] > 64) return false;
        const size_t p = payload[0];
        if (payload.size() != 1 + p) return false;
        for (size_t i = 0; i < data_len; ++i) out[i] = payload[1 + (i % p)];
        return true;
    }
    if (kind == static_cast<uint8_t>(CasKind::OpXorBlocks)) {
        if (payload.empty() || payload[0] < 2 || payload[0] > 8) return false;
        const unsigned k = payload[0];
        const size_t n_blocks = size_t{1} << k;
        if (data_len % n_blocks != 0) return false;
        const size_t bs = data_len >> k;
        if (payload.size() != 1 + (k + 1) * bs) return false;
        const uint8_t* a = payload.data() + 1;
        std::memcpy(out.data(), a, bs); // block 0 = A
        for (size_t i = 1; i < n_blocks; ++i) {
            uint8_t* dst = out.data() + i * bs;
            std::memcpy(dst, a, bs); // every block starts from A
            for (size_t j = 0; j < k; ++j) {
                if ((i >> j) & 1) {
                    const uint8_t* base = payload.data() + 1 + (j + 1) * bs;
                    for (size_t b = 0; b < bs; ++b) dst[b] ^= base[b];
                }
            }
        }
        return true;
    }
    return false;
}

static bool detect_operator(const uint8_t* d, size_t len, uint8_t& kind, std::vector<uint8_t>& payload) {
    if (is_const(d, len, payload)) { kind = static_cast<uint8_t>(CasKind::OpConst); return true; }
    if (is_repeat(d, len, payload)) { kind = static_cast<uint8_t>(CasKind::OpRepeat); return true; }
    if (is_xor_blocks(d, len, payload)) { kind = static_cast<uint8_t>(CasKind::OpXorBlocks); return true; }
    return false;
}

static bool is_zero_stub(uint8_t kind) {
    return kind == static_cast<uint8_t>(CasKind::ZeroQuantum) ||
           kind == static_cast<uint8_t>(CasKind::ZeroExtent);
}

// --- open-addressing table ---------------------------------------------------
// Internal helpers; every public entry point holds mu_ while calling these.

size_t CasStore::digest_bucket(const uint8_t digest[32], size_t capacity) {
    uint64_t h = 0x9e3779b97f4a7c15ULL;
    for (size_t i = 0; i < 32; ++i) h = (h ^ digest[i]) * 0xbf58476d1ce4e5b9ULL;
    return static_cast<size_t>(h >> 32) & (capacity - 1);
}

CasStore::CasStore(size_t initial_capacity) {
    size_t cap = 1024;
    while (cap < initial_capacity) cap <<= 1;
    table_.resize(cap);
}

CasStore::Entry* CasStore::find(const uint8_t digest[32]) {
    const size_t mask = table_.size() - 1;
    size_t b = digest_bucket(digest, table_.size());
    for (size_t probe = 0; probe < table_.size(); ++probe) {
        Entry& e = table_[(b + probe) & mask];
        if (!e.occupied) return nullptr;
        if (std::memcmp(e.addr.digest, digest, 32) == 0) return &e;
    }
    return nullptr;
}

const CasStore::Entry* CasStore::find(const uint8_t digest[32]) const {
    const size_t mask = table_.size() - 1;
    size_t b = digest_bucket(digest, table_.size());
    for (size_t probe = 0; probe < table_.size(); ++probe) {
        const Entry& e = table_[(b + probe) & mask];
        if (!e.occupied) return nullptr;
        if (std::memcmp(e.addr.digest, digest, 32) == 0) return &e;
    }
    return nullptr;
}

CasStore::Entry& CasStore::insert(const CasAddr& addr, std::vector<uint8_t>&& payload) {
    if ((entries_ + 1) * 10 >= table_.size() * 7) rehash();
    const size_t mask = table_.size() - 1;
    size_t b = digest_bucket(addr.digest, table_.size());
    for (size_t probe = 0; probe < table_.size(); ++probe) {
        Entry& e = table_[(b + probe) & mask];
        if (!e.occupied) {
            e.occupied = true;
            e.addr = addr;
            e.refcount = 0;
            e.pin_count = 0;
            e.marked = false;
            e.payload = std::move(payload);
            ++entries_;
            return e;
        }
    }
    rehash();
    return insert(addr, std::move(payload));
}

void CasStore::rehash() {
    std::vector<Entry> old = std::move(table_);
    table_.clear();
    table_.resize(old.size() * 2);
    entries_ = 0;
    for (auto& e : old) {
        if (!e.occupied) continue;
        Entry& n = insert(e.addr, std::move(e.payload));
        n.refcount = e.refcount;
        n.pin_count = e.pin_count;
        n.marked = e.marked;
        n.data_len = e.data_len;
    }
}

// Full byte-exact comparison of stored content with caller data. This is the
// false-positive gate: a digest hit proves nothing until content matches.
bool CasStore::entry_matches(const Entry& e, const uint8_t* data, size_t len) const {
    if (e.data_len != len) return false;
    if (e.addr.kind == static_cast<uint8_t>(CasKind::Content))
        return e.payload.size() == len && std::memcmp(e.payload.data(), data, len) == 0;
    std::vector<uint8_t> rendered;
    return op_render(e.addr.kind, e.payload, e.data_len, rendered) &&
           rendered.size() == len && std::memcmp(rendered.data(), data, len) == 0;
}

// --- public API ---------------------------------------------------------------

void CasStore::set_digest_fn(DigestFn fn) {
    digest_fn_.store(fn, std::memory_order_release);
}

bool CasStore::put(const uint8_t* data, size_t len, CasAddr& out, CasError* err) {
    if (err) *err = CasError::None;
    if (len != SQUFS_QUANTUM_BYTES && len != SQUFS_EXTENT_BYTES) {
        if (err) *err = CasError::InvalidLength;
        return false;
    }
    if (all_zero(data, len)) {
        out = (len == SQUFS_QUANTUM_BYTES) ? zero_addr_quantum() : zero_addr_extent();
        std::lock_guard<std::mutex> lk(mu_);
        ++stats_.zero_elided;
        return true;
    }

    // Expensive stages run outside the lock: hashing, operator detection and
    // operator verification. Only table lookup/insert and counters take mu_.
    CasAddr addr{};
    const auto t0 = std::chrono::steady_clock::now();
    const DigestFn fn = digest_fn_.load(std::memory_order_acquire);
    if (fn) fn(data, len, addr.digest);
    else streebog256(data, len, addr.digest);
    const uint64_t dt = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0).count());

    std::vector<uint8_t> payload;
    uint8_t kind = static_cast<uint8_t>(CasKind::Content);
    if (detect_operator(data, len, kind, payload) && payload.size() < len) {
        // Mandatory byte-exact verification; mismatch or no space win ->
        // raw content storage.
        std::vector<uint8_t> rendered;
        if (!op_render(kind, payload, len, rendered) || rendered.size() != len ||
            std::memcmp(rendered.data(), data, len) != 0) {
            kind = static_cast<uint8_t>(CasKind::Content);
            payload.clear();
        }
    } else {
        kind = static_cast<uint8_t>(CasKind::Content);
        payload.clear();
    }

    std::lock_guard<std::mutex> lk(mu_);
    stats_.puts += 1;
    stats_.stribog_ns += dt;

    if (Entry* e = find(addr.digest)) {
        if (entry_matches(*e, data, len)) {
            ++e->refcount;
            out = e->addr;
            ++stats_.dedup_hits;
            return true;
        }
        // Digest collision with different content: refuse, keep both intact.
        ++stats_.collisions;
        if (err) *err = CasError::Collision;
        return false;
    }

    addr.kind = kind;
    Entry& e = insert(addr, std::move(payload));
    e.data_len = len;
    if (kind == static_cast<uint8_t>(CasKind::Content)) {
        e.payload.assign(data, data + len);
        ++stats_.content_stored;
    } else {
        ++stats_.operator_hits;
    }
    e.refcount = 1;
    out = e.addr;
    return true;
}

bool CasStore::get(const CasAddr& addr, std::vector<uint8_t>& out) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (addr.kind == static_cast<uint8_t>(CasKind::ZeroQuantum)) {
        out.assign(SQUFS_QUANTUM_BYTES, 0);
        return true;
    }
    if (addr.kind == static_cast<uint8_t>(CasKind::ZeroExtent)) {
        out.assign(SQUFS_EXTENT_BYTES, 0);
        return true;
    }
    const Entry* e = find(addr.digest);
    if (!e || e->addr.kind != addr.kind) return false;
    if (e->addr.kind == static_cast<uint8_t>(CasKind::Content)) {
        out = e->payload;
        return true;
    }
    return op_render(e->addr.kind, e->payload, e->data_len, out);
}

bool CasStore::contains(const CasAddr& addr) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (is_zero_stub(addr.kind)) return true;
    const Entry* e = find(addr.digest);
    return e && e->addr.kind == addr.kind;
}

uint64_t CasStore::ref_count(const CasAddr& addr) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (is_zero_stub(addr.kind)) return 0;
    const Entry* e = find(addr.digest);
    return (e && e->addr.kind == addr.kind) ? e->refcount : 0;
}

bool CasStore::inc_ref(const CasAddr& addr) {
    std::lock_guard<std::mutex> lk(mu_);
    if (is_zero_stub(addr.kind)) return true;
    Entry* e = find(addr.digest);
    if (!e || e->addr.kind != addr.kind) return false;
    ++e->refcount;
    return true;
}

bool CasStore::dec_ref(const CasAddr& addr) {
    std::lock_guard<std::mutex> lk(mu_);
    if (is_zero_stub(addr.kind)) return true;
    Entry* e = find(addr.digest);
    if (!e || e->addr.kind != addr.kind) return false;
    // Snapshot floor: pinned content never drops below its pin count.
    if (e->refcount > e->pin_count) --e->refcount;
    return true;
}

bool CasStore::snapshot_pin(const std::vector<CasAddr>& addrs) {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& addr : addrs) {
        if (is_zero_stub(addr.kind)) continue;
        Entry* e = find(addr.digest);
        if (!e || e->addr.kind != addr.kind) return false;
        ++e->pin_count;
    }
    return true;
}

bool CasStore::snapshot_unpin(const std::vector<CasAddr>& addrs) {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& addr : addrs) {
        if (is_zero_stub(addr.kind)) continue;
        Entry* e = find(addr.digest);
        if (!e || e->addr.kind != addr.kind) return false;
        if (e->pin_count > 0) --e->pin_count;
    }
    return true;
}

size_t CasStore::entry_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return entries_;
}

uint64_t CasStore::stored_bytes() const {
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t total = 0;
    for (const auto& e : table_)
        if (e.occupied) total += e.payload.size();
    return total;
}

CasStats CasStore::stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return stats_;
}

std::vector<CasAddr> CasStore::list_entries() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<CasAddr> out;
    out.reserve(entries_);
    for (const auto& e : table_)
        if (e.occupied) out.push_back(e.addr);
    return out;
}

void CasStore::gc_reset_marks() {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& e : table_)
        if (e.occupied) e.marked = false;
    gc_phase_ = GcPhase::Marking;
}

bool CasStore::gc_mark(const CasAddr& addr) {
    std::lock_guard<std::mutex> lk(mu_);
    if (is_zero_stub(addr.kind)) return true;
    Entry* e = find(addr.digest);
    if (!e || e->addr.kind != addr.kind) return false;
    e->marked = true;
    return true;
}

size_t CasStore::gc_sweep() {
    std::lock_guard<std::mutex> lk(mu_);
    size_t removed = 0;
    for (auto& e : table_) {
        if (!e.occupied) continue;
        if (e.pin_count > 0) continue; // snapshot-pinned: never swept
        if (!e.marked || e.refcount == 0) {
            e = Entry{}; // slot state, not free-list: no double free possible
            ++removed;
            --entries_;
            if (sweep_hook_ && !sweep_hook_(removed)) {
                gc_phase_ = GcPhase::Sweeping; // aborted mid-sweep; resumable
                return removed;
            }
        }
    }
    gc_phase_ = GcPhase::Idle;
    return removed;
}

GcPhase CasStore::gc_phase() const {
    std::lock_guard<std::mutex> lk(mu_);
    return gc_phase_;
}

void CasStore::gc_restart() {
    std::lock_guard<std::mutex> lk(mu_);
    if (gc_phase_ == GcPhase::Idle) return;
    for (auto& e : table_)
        if (e.occupied) e.marked = false;
    gc_phase_ = GcPhase::Marking;
}

void CasStore::set_sweep_fault_hook(SweepFaultHook h) {
    std::lock_guard<std::mutex> lk(mu_);
    sweep_hook_ = std::move(h);
}

// --- optional file index -------------------------------------------------------
// Format (all integers little-endian):
//   magic[8] = "SQCASIDX", u32 version = 1, u64 entry_count,
//   then per entry: digest[32], u8 kind, u8 reserved[3], u32 refcount,
//   u32 data_len, u32 payload_crc32c, u32 payload_len,
//   u8 secded_words[13], u8 secded_fold, payload bytes.
// integ:secded (Hamming(39,32), ADR wave secded): the 52-byte fixed entry header
// is the protected body (13 little-endian u32 words); secded_words holds one code
// byte per word, secded_fold is their XOR (fast reject, mirrors squfs01.h). On
// load a single-bit error anywhere in the protected words is corrected in place;
// a double-bit (or worse) error makes the whole load fail — never mis-fixed.
// Snapshot pins are runtime-only and are not serialized. The payload crc32c
// stays as the wide-error net over payload bytes.
namespace {
constexpr size_t kCasIdxEntryHdrBytes = 52;                    // digest32 + kind/reserved4 + 4 x u32
constexpr size_t kCasIdxEntryWords = kCasIdxEntryHdrBytes / 4; // 13
} // namespace

int CasStore::save_index(const std::string& path, std::string& err) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) { err = "cannot open index for write: " + path; return 1; }
    const char magic[8] = {'S', 'Q', 'C', 'A', 'S', 'I', 'D', 'X'};
    const uint32_t version = 1;
    const uint64_t count = entries_;
    f.write(magic, 8);
    f.write(reinterpret_cast<const char*>(&version), 4);
    f.write(reinterpret_cast<const char*>(&count), 8);
    for (const auto& e : table_) {
        if (!e.occupied) continue;
        const uint32_t rc = static_cast<uint32_t>(e.refcount);
        const uint32_t dlen = static_cast<uint32_t>(e.data_len);
        const uint32_t crc = crc32c(e.payload.data(), e.payload.size());
        const uint32_t plen = static_cast<uint32_t>(e.payload.size());
        const uint8_t reserved[3] = {0, 0, 0};
        uint8_t hdr[kCasIdxEntryHdrBytes];
        std::memcpy(hdr, e.addr.digest, 32);
        hdr[32] = e.addr.kind;
        hdr[33] = reserved[0]; hdr[34] = reserved[1]; hdr[35] = reserved[2];
        std::memcpy(hdr + 36, &rc, 4);
        std::memcpy(hdr + 40, &dlen, 4);
        std::memcpy(hdr + 44, &crc, 4);
        std::memcpy(hdr + 48, &plen, 4);
        uint8_t codes[kCasIdxEntryWords];
        secded_block_encode(hdr, sizeof(hdr), codes, kCasIdxEntryWords);
        const uint8_t fold = secded_block_fold(codes, kCasIdxEntryWords);
        f.write(reinterpret_cast<const char*>(hdr), sizeof(hdr));
        f.write(reinterpret_cast<const char*>(codes), kCasIdxEntryWords);
        f.write(reinterpret_cast<const char*>(&fold), 1);
        if (plen)
            f.write(reinterpret_cast<const char*>(e.payload.data()), static_cast<std::streamsize>(e.payload.size()));
    }
    if (!f) { err = "index write failed: " + path; return 1; }
    return 0;
}

int CasStore::load_index(const std::string& path, std::string& err) {
    std::lock_guard<std::mutex> lk(mu_);
    std::ifstream f(path, std::ios::binary);
    if (!f) { err = "cannot open index for read: " + path; return 1; }
    char magic[8];
    uint32_t version = 0;
    uint64_t count = 0;
    f.read(magic, 8);
    f.read(reinterpret_cast<char*>(&version), 4);
    f.read(reinterpret_cast<char*>(&count), 8);
    if (!f || std::memcmp(magic, "SQCASIDX", 8) != 0) { err = "bad index magic"; return 1; }
    if (version != 1) { err = "unsupported index version"; return 1; }
    table_.clear();
    table_.resize(1024);
    entries_ = 0;
    stats_ = CasStats{};
    gc_phase_ = GcPhase::Idle;
    for (uint64_t i = 0; i < count; ++i) {
        uint8_t hdr[kCasIdxEntryHdrBytes];
        uint8_t codes[kCasIdxEntryWords];
        uint8_t fold = 0;
        f.read(reinterpret_cast<char*>(hdr), sizeof(hdr));
        f.read(reinterpret_cast<char*>(codes), kCasIdxEntryWords);
        f.read(reinterpret_cast<char*>(&fold), 1);
        if (!f) { err = "truncated index"; return 1; }
        // integ:secded: verify the protected entry header; correct a single-bit
        // error in place, refuse the index on double-bit/uncorrectable errors.
        {
            uint8_t calc[kCasIdxEntryWords];
            secded_block_encode(hdr, sizeof(hdr), calc, kCasIdxEntryWords);
            if (std::memcmp(calc, codes, kCasIdxEntryWords) != 0 ||
                secded_block_fold(codes, kCasIdxEntryWords) != fold) {
                const SecdedStatus st = secded_block_decode(hdr, sizeof(hdr), codes, kCasIdxEntryWords);
                if (st == SecdedStatus::DoubleError || st == SecdedStatus::Uncorrectable) {
                    err = "index entry " + std::to_string(i) + ": uncorrectable SECDED error (>=2 bits)";
                    return 1;
                }
                // Single-bit corrected (data and/or a stale code byte): re-derive
                // the codes and fold so downstream checks see a consistent entry.
                secded_block_encode(hdr, sizeof(hdr), codes, kCasIdxEntryWords);
                fold = secded_block_fold(codes, kCasIdxEntryWords);
            }
        }
        CasAddr addr{};
        uint32_t rc = 0, dlen = 0, crc = 0, plen = 0;
        std::memcpy(addr.digest, hdr, 32);
        addr.kind = hdr[32];
        std::memcpy(&rc, hdr + 36, 4);
        std::memcpy(&dlen, hdr + 40, 4);
        std::memcpy(&crc, hdr + 44, 4);
        std::memcpy(&plen, hdr + 48, 4);
        std::vector<uint8_t> payload(plen);
        if (plen) f.read(reinterpret_cast<char*>(payload.data()), plen);
        if (!f) { err = "truncated index"; return 1; }
        if (crc32c(payload.data(), payload.size()) != crc) { err = "index payload crc mismatch"; return 1; }
        Entry& e = insert(addr, std::move(payload));
        e.refcount = rc;
        e.data_len = dlen;
    }
    return 0;
}

} // namespace squfs
