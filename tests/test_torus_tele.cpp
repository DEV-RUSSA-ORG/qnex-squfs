// SPDX-License-Identifier: GPL-3.0
#include "squfs_torus.h"
#include "test_util.h"
#include <algorithm>
#include <cerrno>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace squfs;

/* ---- minimal reader for tests/diff/qtafs-golden.json (string-valued scalars) ---- */
static std::string slurp(const char* path) {
    std::ifstream in(path);
    CHECK(in.good());
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

static size_t find_section(const std::string& j, const char* name) {
    const std::string key = std::string("\"") + name + "\"";
    const size_t pos = j.find(key);
    CHECK(pos != std::string::npos);
    return pos;
}

static uint64_t json_u64(const std::string& j, size_t from, const char* key) {
    const std::string k = std::string("\"") + key + "\"";
    const size_t pos = j.find(k, from);
    CHECK(pos != std::string::npos);
    const size_t colon = j.find(':', pos + k.size());
    CHECK(colon != std::string::npos);
    const size_t q1 = j.find('"', colon + 1);
    CHECK(q1 != std::string::npos);
    const size_t q2 = j.find('"', q1 + 1);
    CHECK(q2 != std::string::npos);
    const std::string tok = j.substr(q1 + 1, q2 - q1 - 1);
    char* end = nullptr;
    errno = 0;
    const unsigned long long v = std::strtoull(tok.c_str(), &end, 0);
    CHECK(errno == 0 && end == tok.c_str() + tok.size());
    return static_cast<uint64_t>(v);
}

static uint64_t rng_next(uint64_t& s) {
    s = splitmix64(s);
    return s;
}

static void mk_dims(uint32_t* dims, uint32_t ndim, uint32_t a, uint32_t b, uint32_t c) {
    for (uint32_t i = 0; i < SQUFS_TORUS_MAX_DIM; ++i)
        dims[i] = i < ndim ? (i % 3 == 0 ? a : (i % 3 == 1 ? b : c)) : 0;
}

int main() {
    /* ---- 1. golden vectors: port vs independent reference values ---- */
    const std::string golden = slurp("tests/diff/qtafs-golden.json");
    const size_t tsec = find_section(golden, "torus");
    const uint64_t g_modulus = json_u64(golden, tsec, "modulus");
    const uint64_t g_salt = json_u64(golden, tsec, "salt");
    const uint64_t g_off_push = json_u64(golden, tsec, "offset_push_coord_17_3_1");
    const uint64_t g_off_tele = json_u64(golden, tsec, "offset_tele_coord_1_2_3");
    const uint64_t g_spn_n1 = json_u64(golden, tsec, "spn_acc_n1_base_coord_1_2_3");
    const uint64_t g_spn_n4 = json_u64(golden, tsec, "spn_acc_n4_base_coord_17_3_1");
    const uint64_t g_spn_n16 = json_u64(golden, tsec, "spn_acc_n16_base_coord_1_2_3");
    const uint64_t g_spn_n1000 = json_u64(golden, tsec, "spn_acc_n1000_base_coord_0_0_0");
    const uint64_t g_norm_err = json_u64(golden, tsec, "norm_err_ppm_probe_coeffs");

    Torus t16;
    uint32_t dims16[SQUFS_TORUS_MAX_DIM] = {16, 16, 16, 0, 0, 0, 0, 0};
    CHECK(torus_configure(t16, 3, dims16) == 0);
    CHECK(t16.modulus == g_modulus && g_modulus == 4096);
    uint32_t c_push[SQUFS_TORUS_MAX_DIM] = {17, 3, 1, 0, 0, 0, 0, 0};
    uint32_t c_tele[SQUFS_TORUS_MAX_DIM] = {1, 2, 3, 0, 0, 0, 0, 0};
    CHECK(torus_offset(t16, c_push) == g_off_push && g_off_push == 305);
    CHECK(torus_offset(t16, c_tele) == g_off_tele && g_off_tele == 801);
    {
        const uint64_t base = torus_offset(t16, c_tele);
        std::vector<uint64_t> offs(1, base);
        CHECK(spn_accumulate(offs.data(), 1, g_salt) == g_spn_n1);
    }
    {
        const uint64_t base = torus_offset(t16, c_push);
        std::vector<uint64_t> offs(4);
        for (size_t i = 0; i < offs.size(); ++i) offs[i] = (base + i) % t16.modulus;
        CHECK(spn_accumulate(offs.data(), offs.size(), g_salt) == g_spn_n4);
    }
    {
        const uint64_t base = torus_offset(t16, c_tele);
        std::vector<uint64_t> offs(16);
        for (size_t i = 0; i < offs.size(); ++i) offs[i] = (base + i) % t16.modulus;
        CHECK(spn_accumulate(offs.data(), offs.size(), g_salt) == g_spn_n16);
    }
    {
        uint32_t c0[SQUFS_TORUS_MAX_DIM] = {0, 0, 0, 0, 0, 0, 0, 0};
        const uint64_t base = torus_offset(t16, c0);
        std::vector<uint64_t> offs(1000);
        for (size_t i = 0; i < offs.size(); ++i) offs[i] = (base + i) % t16.modulus;
        CHECK(spn_accumulate(offs.data(), offs.size(), g_salt) == g_spn_n1000);
    }
    {
        const double coeffs[8] = {0.3, -0.4, 0.5, 0.2, -0.1, 0.6, 0.0, 0.25};
        double a[8];
        const int32_t ident[8] = {65536, 0, 0, 0, 0, 0, 0, 0};
        uint64_t err_ppm = 0;
        for (int i = 0; i < 8; ++i) a[i] = coeffs[i];
        CHECK(matrix_norm_apply(a, ident, &err_ppm) == 0);
        CHECK(err_ppm == g_norm_err && g_norm_err == 0);
    }
    std::cout << "ok: golden vectors match tests/diff/qtafs-golden.json (torus), "
              << "spn_n1=0x" << std::hex << g_spn_n1 << std::dec << "\n";

    /* ---- 2. commutativity of SP^n: 1000 random sets, shuffled order ---- */
    uint64_t rs = 0x51d1a11ce00u;
    for (int iter = 0; iter < 1000; ++iter) {
        const size_t n = 1 + static_cast<size_t>(rng_next(rs) % 64);
        std::vector<uint64_t> offs(n);
        for (size_t i = 0; i < n; ++i)
            offs[i] = rng_next(rs) % 4096; /* heavy duplicates */
        const uint64_t salt = rng_next(rs);
        const uint64_t fwd = spn_accumulate(offs.data(), n, salt);
        for (size_t i = n - 1; i > 0; --i) {
            const size_t j = static_cast<size_t>(rng_next(rs)) % (i + 1);
            std::swap(offs[i], offs[j]);
        }
        CHECK(spn_accumulate(offs.data(), n, salt) == fwd);
    }
    std::cout << "ok: SP^n commutative across 1000 shuffled random sets\n";

    /* ---- 3. wrap-around: strides under coordinate overflow ---- */
    {
        Torus t1;
        uint32_t d1[SQUFS_TORUS_MAX_DIM] = {16, 0, 0, 0, 0, 0, 0, 0};
        CHECK(torus_configure(t1, 1, d1) == 0);
        for (uint32_t k = 0; k < 4; ++k) {
            uint32_t cc[SQUFS_TORUS_MAX_DIM] = {16 * k + 1, 0, 0, 0, 0, 0, 0, 0};
            CHECK(torus_offset(t1, cc) == 1);
        }
        uint32_t cmax[SQUFS_TORUS_MAX_DIM] = {0xffffffffu, 0, 0, 0, 0, 0, 0, 0};
        CHECK(torus_offset(t1, cmax) == 15);
        uint32_t c16[SQUFS_TORUS_MAX_DIM] = {16, 16, 16, 0, 0, 0, 0, 0};
        CHECK(torus_offset(t16, c16) == 0);
        uint32_t c31[SQUFS_TORUS_MAX_DIM] = {33, 19, 16, 0, 0, 0, 0, 0};
        CHECK(torus_offset(t16, c31) == 1 + 3 * 16 + 0 * 256);
        Torus t2;
        uint32_t d2[SQUFS_TORUS_MAX_DIM] = {4, 4, 0, 0, 0, 0, 0, 0};
        CHECK(torus_configure(t2, 2, d2) == 0);
        uint32_t c4[SQUFS_TORUS_MAX_DIM] = {4, 4, 0, 0, 0, 0, 0, 0};
        CHECK(torus_offset(t2, c4) == 0);
    }
    std::cout << "ok: wrap-around strides (modulus 16, coordinates beyond bounds)\n";

    /* ---- 4. M-norm: |err| <= 2 ppm on 10000 random vectors ---- */
    {
        uint64_t worst = 0;
        for (int iter = 0; iter < 10000; ++iter) {
            double a[8];
            int32_t row[8];
            uint64_t err_ppm = 0;
            double norm2 = 0.0;
            for (int i = 0; i < 8; ++i) {
                a[i] = (static_cast<double>(rng_next(rs) % 2000001) - 1000000.0) / 1000000.0;
                norm2 += a[i] * a[i];
            }
            if (!(norm2 > 1e-4)) { --iter; continue; }
            bool nonzero = false;
            for (int i = 0; i < 8; ++i) {
                row[i] = static_cast<int32_t>(rng_next(rs) % 196609) - 98304;
                nonzero = nonzero || row[i] != 0;
            }
            if (!nonzero) row[0] = 65536;
            CHECK(matrix_norm_apply(a, row, &err_ppm) == 0);
            if (err_ppm > worst) worst = err_ppm;
            CHECK(err_ppm <= 2);
        }
        std::cout << "ok: M-norm err <= 2 ppm on 10000 random vectors (worst=" << worst << " ppm)\n";
    }

    /* ---- 5. teleport roundtrip: 1000 pages -> link -> reconstruct -> DATA-INTACT ---- */
    {
        constexpr uint32_t n = 1000;
        constexpr size_t page_len = SQUFS_TELE_PAGE_SIZE;
        std::vector<uint8_t> pages(n * page_len);
        for (uint32_t i = 0; i < n; ++i)
            tele_gen_probe_page(pages.data() + static_cast<size_t>(i) * page_len, page_len);
        uint32_t base[SQUFS_TORUS_MAX_DIM] = {5, 2, 9, 0, 0, 0, 0, 0};
        int32_t row[8] = {65536, 0, 0, 0, 0, 0, 0, 0};
        const double state[8] = {0.3, -0.4, 0.5, 0.2, -0.1, 0.6, 0.0, 0.25};
        TeleRef ref;
        uint64_t err_ppm = 0, epoch = 0;
        CHECK(tele_ref_build(ref, &err_ppm, &epoch, t16, pages.data(), page_len, n,
                             base, row, g_salt, state) == 0);
        CHECK(err_ppm == 0 && epoch == 1);
        uint8_t buf[SQUFS_TELEREF_SIZE];
        CHECK(teleref_serialize(buf, sizeof(buf), ref) == SQUFS_TELEREF_SIZE);
        TeleRef ref2;
        CHECK(teleref_deserialize(ref2, buf, sizeof(buf)) == 0);
        CHECK(ref2.spn_acc == ref.spn_acc && ref2.n == n && ref2.modulus == t16.modulus);
        std::vector<uint8_t> out(n * page_len);
        uint64_t err2 = 0, epoch2 = epoch;
        CHECK(tele_ref_reconstruct(out.data(), pages.data(), page_len, n, state,
                                   ref2, &err2, &epoch2) == 0);
        CHECK(err2 <= 2 && epoch2 == 2);
        CHECK(std::memcmp(out.data(), pages.data(), pages.size()) == 0);
        std::cout << "ok: teleport roundtrip 1000x128B, DATA-INTACT, norm_err_ppm=" << err2 << "\n";

        /* corruption of salt / coordinates / spn_acc / bytes must be rejected */
        TeleRef bad;
        bad = ref2; bad.salt ^= 1;
        CHECK(tele_ref_reconstruct(out.data(), nullptr, page_len, n, state, bad, &err2, nullptr) == -EBADMSG);
        bad = ref2; bad.coord[0] ^= 1;
        CHECK(tele_ref_reconstruct(out.data(), nullptr, page_len, n, state, bad, &err2, nullptr) == -EBADMSG);
        bad = ref2; bad.spn_acc ^= 1;
        CHECK(tele_ref_reconstruct(out.data(), nullptr, page_len, n, state, bad, &err2, nullptr) == -EBADMSG);
        bad = ref2; bad.n = n + 1;
        CHECK(tele_ref_reconstruct(out.data(), nullptr, page_len, n + 1, state, bad, &err2, nullptr) == -EBADMSG);
        CHECK(tele_ref_reconstruct(out.data(), nullptr, page_len, n - 1, state, ref2, &err2, nullptr) == -EINVAL);
        std::vector<uint8_t> tampered(pages);
        tampered[777] ^= 0xff;
        CHECK(tele_ref_reconstruct(out.data(), tampered.data(), page_len, n, state,
                                   ref2, &err2, nullptr) == -EBADMSG);
        /* serialized block integrity */
        uint8_t corrupt[SQUFS_TELEREF_SIZE];
        std::memcpy(corrupt, buf, sizeof(corrupt));
        corrupt[136] ^= 1; /* checksum byte */
        CHECK(teleref_deserialize(bad, corrupt, sizeof(corrupt)) == -EBADMSG);
        std::memcpy(corrupt, buf, sizeof(corrupt));
        corrupt[120] ^= 1; /* salt body byte -> checksum mismatch */
        CHECK(teleref_deserialize(bad, corrupt, sizeof(corrupt)) == -EBADMSG);
        std::memcpy(corrupt, buf, sizeof(corrupt));
        corrupt[0] = 'X';
        CHECK(teleref_deserialize(bad, corrupt, sizeof(corrupt)) == -EPROTOTYPE);
        std::memcpy(corrupt, buf, sizeof(corrupt));
        corrupt[4] = 99;
        CHECK(teleref_deserialize(bad, corrupt, sizeof(corrupt)) == -EOPNOTSUPP);
        CHECK(teleref_deserialize(bad, buf, sizeof(buf) - 1) == -EINVAL);
        std::cout << "ok: salt/coord/spn/byte corruption rejected (-EBADMSG/-EPROTOTYPE/-EOPNOTSUPP)\n";
    }

    /* ---- 6. ndim 1..8 sweep, modulus up to 2^20, inverse mapping ---- */
    {
        const uint32_t small[3] = {2, 3, 5};
        for (uint32_t ndim = 1; ndim <= 8; ++ndim) {
            for (uint32_t pick = 0; pick < 3; ++pick) {
                Torus t;
                uint32_t dims[SQUFS_TORUS_MAX_DIM];
                mk_dims(dims, ndim, small[pick], small[(pick + 1) % 3], 16);
                uint64_t expect = 1;
                for (uint32_t i = 0; i < ndim; ++i) expect *= dims[i];
                if (expect > (1u << 20))
                    continue;
                CHECK(torus_configure(t, ndim, dims) == 0);
                CHECK(t.ndim == ndim && t.modulus == expect);
                for (int probe = 0; probe < 200; ++probe) {
                    const uint64_t off = rng_next(rs) % t.modulus;
                    uint32_t coord[SQUFS_TORUS_MAX_DIM];
                    torus_coord(t, off, coord);
                    CHECK(torus_offset(t, coord) == off);
                }
                /* small teleport roundtrip in this configuration */
                uint8_t pg[3 * 64];
                for (int q = 0; q < 3; ++q) tele_gen_probe_page(pg + q * 64, 64);
                uint32_t basec[SQUFS_TORUS_MAX_DIM] = {0, 0, 0, 0, 0, 0, 0, 0};
                const int32_t row[8] = {65536, 0, 0, 0, 0, 0, 0, 0};
                const double state[8] = {1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0};
                TeleRef ref;
                uint64_t err_ppm = 0, epoch = 0;
                CHECK(tele_ref_build(ref, &err_ppm, &epoch, t, pg, 64, 3,
                                     basec, row, g_salt, state) == 0);
                uint8_t buf[SQUFS_TELEREF_SIZE];
                CHECK(teleref_serialize(buf, sizeof(buf), ref) == SQUFS_TELEREF_SIZE);
                TeleRef ref2;
                CHECK(teleref_deserialize(ref2, buf, sizeof(buf)) == 0);
                uint8_t out[sizeof(pg)];
                CHECK(tele_ref_reconstruct(out, pg, 64, 3, state, ref2,
                                           &err_ppm, nullptr) == 0);
                CHECK(std::memcmp(out, pg, sizeof(pg)) == 0);
            }
        }
        std::cout << "ok: ndim 1..8 sweep with modulus <= 2^20, inverse mapping, small teleports\n";
    }

    /* ---- 7. invalid configurations ---- */
    {
        Torus t;
        uint32_t d0[SQUFS_TORUS_MAX_DIM] = {0, 0, 0, 0, 0, 0, 0, 0};
        CHECK(torus_configure(t, 0, d0) == -EINVAL);
        CHECK(torus_configure(t, 9, d0) == -EINVAL);
        uint32_t d1[SQUFS_TORUS_MAX_DIM] = {1, 0, 0, 0, 0, 0, 0, 0};
        CHECK(torus_configure(t, 1, d1) == -EINVAL);
        uint32_t dbig[SQUFS_TORUS_MAX_DIM] = {65537, 0, 0, 0, 0, 0, 0, 0};
        CHECK(torus_configure(t, 1, dbig) == -EINVAL);
        uint32_t dov[SQUFS_TORUS_MAX_DIM] = {65536, 65536, 65536, 65536, 0, 0, 0, 0};
        CHECK(torus_configure(t, 4, dov) == -EOVERFLOW);
        uint32_t dedge[SQUFS_TORUS_MAX_DIM] = {32768, 65536, 0, 0, 0, 0, 0, 0};
        CHECK(torus_configure(t, 2, dedge) == 0 && t.modulus == (1ULL << 31));
        uint32_t dover2[SQUFS_TORUS_MAX_DIM] = {46341, 46341, 0, 0, 0, 0, 0, 0};
        CHECK(torus_configure(t, 2, dover2) == -EOVERFLOW);
        /* zero state under any matrix is out of FP range */
        double zeros[8] = {0};
        const int32_t row[8] = {65536, 0, 0, 0, 0, 0, 0, 0};
        uint64_t err_ppm = 0;
        CHECK(matrix_norm_apply(zeros, row, &err_ppm) == -ERANGE);
        std::cout << "ok: invalid ndim/dims/modulus rejected (-EINVAL/-EOVERFLOW), zero-state -ERANGE\n";
    }

    std::cout << "ALL TORUS/TELE TESTS PASSED\n";
    return 0;
}
