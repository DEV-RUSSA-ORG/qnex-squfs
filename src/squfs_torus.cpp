// SPDX-License-Identifier: GPL-3.0
#include "squfs_torus.h"
#include "squfs_crypto.h"
#include <cerrno>
#include <cmath>
#include <cstring>
#include <vector>

namespace squfs {

uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

uint64_t spn_accumulate(const uint64_t* offs, size_t n, uint64_t salt) {
    /* Commutative fold (qtafs qnex_spn_accumulate): insertion-sorted ascending
     * order, so the sum of SplitMix64 contributions does not depend on the
     * order quanta were pushed in. Critical for CAS deltas and quorum. */
    std::vector<uint64_t> sorted;
    sorted.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const uint64_t v = offs[i];
        size_t j = sorted.size();
        sorted.push_back(v);
        while (j > 0 && sorted[j - 1] > v) {
            sorted[j] = sorted[j - 1];
            --j;
        }
        sorted[j] = v;
    }
    uint64_t acc = 0;
    for (size_t i = 0; i < sorted.size(); ++i)
        acc += splitmix64(sorted[i] ^ salt);
    return acc;
}

int torus_configure(Torus& t, uint32_t ndim, const uint32_t dims[SQUFS_TORUS_MAX_DIM]) {
    uint64_t m = 1;
    uint64_t strides[SQUFS_TORUS_MAX_DIM];
    if (ndim < 1 || ndim > SQUFS_TORUS_MAX_DIM)
        return -EINVAL;
    for (uint32_t i = 0; i < ndim; ++i) {
        if (dims[i] < 2 || dims[i] > 65536)
            return -EINVAL;
        strides[i] = m;
        m *= dims[i];
        if (m > (1ULL << 31))
            return -EOVERFLOW;
    }
    t.ndim = ndim;
    for (uint32_t i = 0; i < SQUFS_TORUS_MAX_DIM; ++i) {
        t.dims[i] = i < ndim ? dims[i] : 1;
        t.strides[i] = i < ndim ? strides[i] : m;
    }
    t.modulus = m;
    return 0;
}

uint64_t torus_offset(const Torus& t, const uint32_t coord[SQUFS_TORUS_MAX_DIM]) {
    uint64_t off = 0;
    for (uint32_t k = 0; k < t.ndim; ++k)
        off += static_cast<uint64_t>(coord[k] % t.dims[k]) * t.strides[k];
    return off % t.modulus;
}

void torus_coord(const Torus& t, uint64_t offset, uint32_t coord[SQUFS_TORUS_MAX_DIM]) {
    offset %= t.modulus;
    for (uint32_t k = 0; k < SQUFS_TORUS_MAX_DIM; ++k)
        coord[k] = k < t.ndim
                       ? static_cast<uint32_t>((offset / t.strides[k]) % t.dims[k])
                       : 0;
}

int matrix_norm_apply(double coeffs[SQUFS_TORUS_MAX_DIM],
                      const int32_t m_q16[SQUFS_TORUS_MAX_DIM],
                      uint64_t* norm_err_ppm) {
    double a[SQUFS_TORUS_MAX_DIM], out[SQUFS_TORUS_MAX_DIM];
    double norm2 = 0.0;
    /* Full copy first: torus.c fills a[r] inside the same loop that reads
     * a[c] for all c, reading uninitialized slots (latent UB in the kernel
     * source). FP operation order per (r,c) pair is unchanged. */
    for (uint32_t r = 0; r < SQUFS_TORUS_MAX_DIM; ++r) {
        a[r] = coeffs[r];
        out[r] = 0.0;
    }
    for (uint32_t r = 0; r < SQUFS_TORUS_MAX_DIM; ++r) {
        for (uint32_t c = 0; c < SQUFS_TORUS_MAX_DIM; ++c) {
            const double m = static_cast<double>(m_q16[(c - r) & 7]) / 65536.0;
            out[r] += m * a[c];
        }
    }
    for (uint32_t r = 0; r < SQUFS_TORUS_MAX_DIM; ++r)
        norm2 += out[r] * out[r];
    if (!(norm2 > 1e-24) || norm2 > 1e24)
        return -ERANGE;
    const double norm = std::sqrt(norm2);
    double err;
    for (uint32_t r = 0; r < SQUFS_TORUS_MAX_DIM; ++r)
        coeffs[r] = out[r] / norm;
    err = norm2 / (norm * norm) - 1.0;
    if (err < 0.0)
        err = -err;
    *norm_err_ppm = static_cast<uint64_t>(err * 1e6 + 0.5);
    return 0;
}

namespace {

void put_le32(uint8_t* w, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) w[i] = static_cast<uint8_t>(v >> (8 * i));
}
void put_le64(uint8_t* w, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) w[i] = static_cast<uint8_t>(v >> (8 * i));
}
uint32_t get_le32(const uint8_t* r) {
    return static_cast<uint32_t>(r[0]) | (static_cast<uint32_t>(r[1]) << 8) |
           (static_cast<uint32_t>(r[2]) << 16) | (static_cast<uint32_t>(r[3]) << 24);
}
uint64_t get_le64(const uint8_t* r) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) v |= static_cast<uint64_t>(r[i]) << (8 * i);
    return v;
}

constexpr size_t kRefBody = SQUFS_TELEREF_SIZE - 32; /* checksum covers [0, body) */

} // namespace

size_t teleref_serialize(uint8_t* out, size_t capacity, const TeleRef& ref) {
    if (out == nullptr || capacity < SQUFS_TELEREF_SIZE)
        return 0;
    uint8_t* w = out;
    put_le32(w, SQUFS_TELEREF_MAGIC);
    w[4] = static_cast<uint8_t>(SQUFS_TELEREF_SCHEMA);
    w[5] = 0; w[6] = 0; w[7] = 0;
    w += 8;
    put_le32(w, ref.ndim); w += 4;
    for (uint32_t i = 0; i < SQUFS_TORUS_MAX_DIM; ++i) { put_le32(w, ref.dims[i]); w += 4; }
    put_le64(w, ref.modulus); w += 8;
    put_le32(w, ref.n); w += 4;
    for (uint32_t i = 0; i < SQUFS_TORUS_MAX_DIM; ++i) { put_le32(w, ref.coord[i]); w += 4; }
    for (uint32_t i = 0; i < SQUFS_TORUS_MAX_DIM; ++i) { put_le32(w, static_cast<uint32_t>(ref.matrix[i])); w += 4; }
    put_le64(w, ref.salt); w += 8;
    put_le64(w, ref.spn_acc); w += 8;
    streebog256(out, kRefBody, w);
    return SQUFS_TELEREF_SIZE;
}

int teleref_deserialize(TeleRef& ref, const uint8_t* buf, size_t len) {
    if (buf == nullptr || len < SQUFS_TELEREF_SIZE)
        return -EINVAL;
    if (get_le32(buf) != SQUFS_TELEREF_MAGIC)
        return -EPROTOTYPE; /* wrong type: refuse to mix layouts */
    if (buf[4] != SQUFS_TELEREF_SCHEMA)
        return -EOPNOTSUPP; /* unknown schema version */
    uint8_t sum[32];
    streebog256(buf, kRefBody, sum);
    if (std::memcmp(sum, buf + kRefBody, 32) != 0)
        return -EBADMSG;
    const uint8_t* r = buf + 8;
    ref.ndim = get_le32(r); r += 4;
    for (uint32_t i = 0; i < SQUFS_TORUS_MAX_DIM; ++i) { ref.dims[i] = get_le32(r); r += 4; }
    ref.modulus = get_le64(r); r += 8;
    ref.n = get_le32(r); r += 4;
    for (uint32_t i = 0; i < SQUFS_TORUS_MAX_DIM; ++i) { ref.coord[i] = get_le32(r); r += 4; }
    for (uint32_t i = 0; i < SQUFS_TORUS_MAX_DIM; ++i) { ref.matrix[i] = static_cast<int32_t>(get_le32(r)); r += 4; }
    ref.salt = get_le64(r); r += 8;
    ref.spn_acc = get_le64(r);
    Torus t;
    if (torus_configure(t, ref.ndim, ref.dims) != 0 || t.modulus != ref.modulus || ref.n == 0)
        return -EBADMSG;
    return 0;
}

void tele_gen_probe_page(uint8_t* out, size_t len) {
    for (size_t i = 0; i < len; ++i)
        out[i] = static_cast<uint8_t>((i * 7 + 0x3c) & 0xff);
}

int tele_ref_build(TeleRef& ref, uint64_t* norm_err_ppm, uint64_t* epoch,
                   const Torus& t,
                   const uint8_t* pages, size_t page_len, uint32_t n,
                   const uint32_t base_coord[SQUFS_TORUS_MAX_DIM],
                   const int32_t matrix_q16[SQUFS_TORUS_MAX_DIM], uint64_t salt,
                   const double state[SQUFS_TORUS_MAX_DIM]) {
    if (n == 0 || page_len == 0 || t.ndim == 0 || t.modulus == 0)
        return -EINVAL;
    if (pages != nullptr) {
        /* v1 deterministic-structures contract: pushed quanta must be
         * byte-identical to the canonical generator output. */
        std::vector<uint8_t> gen(page_len);
        tele_gen_probe_page(gen.data(), page_len);
        for (uint32_t i = 0; i < n; ++i)
            if (std::memcmp(pages + static_cast<size_t>(i) * page_len, gen.data(), page_len) != 0)
                return -EBADMSG;
    }
    const uint64_t base = torus_offset(t, base_coord);
    std::vector<uint64_t> offs(n);
    for (uint32_t i = 0; i < n; ++i)
        offs[i] = (base + i) % t.modulus;
    ref.ndim = t.ndim;
    for (uint32_t i = 0; i < SQUFS_TORUS_MAX_DIM; ++i) {
        ref.dims[i] = t.dims[i];
        ref.coord[i] = base_coord[i];
        ref.matrix[i] = matrix_q16[i];
    }
    ref.modulus = t.modulus;
    ref.n = n;
    ref.salt = salt;
    ref.spn_acc = spn_accumulate(offs.data(), n, salt);
    double a[SQUFS_TORUS_MAX_DIM];
    for (uint32_t i = 0; i < SQUFS_TORUS_MAX_DIM; ++i) a[i] = state[i];
    const int rc = matrix_norm_apply(a, matrix_q16, norm_err_ppm);
    if (rc != 0)
        return rc;
    if (epoch != nullptr)
        ++*epoch; /* handoff into D2_TELE */
    return 0;
}

int tele_ref_reconstruct(uint8_t* pages_out, const uint8_t* pages_expected,
                         size_t page_len, uint32_t n_expected,
                         const double state[SQUFS_TORUS_MAX_DIM],
                         const TeleRef& ref, uint64_t* norm_err_ppm, uint64_t* epoch) {
    if (ref.n == 0 || n_expected != ref.n || page_len == 0)
        return -EINVAL;
    if (pages_expected != nullptr && pages_out == nullptr)
        return -EINVAL;
    Torus t;
    if (torus_configure(t, ref.ndim, ref.dims) != 0 || t.modulus != ref.modulus)
        return -EBADMSG;
    const uint64_t base = torus_offset(t, ref.coord);
    std::vector<uint64_t> offs(ref.n);
    for (uint32_t i = 0; i < ref.n; ++i)
        offs[i] = (base + i) % t.modulus;
    if (spn_accumulate(offs.data(), ref.n, ref.salt) != ref.spn_acc)
        return -EBADMSG; /* salt/coordinate/quantum-count corruption */
    if (pages_out != nullptr) {
        for (uint32_t i = 0; i < ref.n; ++i)
            tele_gen_probe_page(pages_out + static_cast<size_t>(i) * page_len, page_len);
        if (pages_expected != nullptr &&
            std::memcmp(pages_out, pages_expected, static_cast<size_t>(ref.n) * page_len) != 0)
            return -EBADMSG; /* reconstructed data diverges from expectation */
    }
    double a[SQUFS_TORUS_MAX_DIM];
    for (uint32_t i = 0; i < SQUFS_TORUS_MAX_DIM; ++i) a[i] = state[i];
    const int rc = matrix_norm_apply(a, ref.matrix, norm_err_ppm);
    if (rc != 0)
        return rc;
    if (epoch != nullptr)
        ++*epoch; /* handoff back from D2_TELE */
    return 0;
}

} // namespace squfs
