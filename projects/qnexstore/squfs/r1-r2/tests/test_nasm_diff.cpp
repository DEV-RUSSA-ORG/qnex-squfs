// SPDX-License-Identifier: GPL-3.0
// SQUFS ЭТАП 6 (stage6): CPU <-> NASM differential tests. Every accelerated
// primitive is fed identical vectors through the portable C reference and
// the NASM bodies, outputs compared byte for byte. Edge cases: lengths
// 0..600 exhaustive, alignments 0..7, unequal lengths, and the qtafs golden
// vectors (bench_pattern + chaos fills) from tests/diff/qtafs-golden.json.
// On non-x86_64 hosts the nasm plugin is absent and the test self-skips.
#include "squfs_accel.h"
#include "test_util.h"
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using namespace squfs;

namespace {

uint64_t rng_state = 0x9e3779b97f4a7c15ull;
uint64_t rnd64() {
    uint64_t z = (rng_state += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

size_t g_vectors = 0;

void count_vec() { ++g_vectors; }

void diff_crc(const IAccel* nasm) {
    std::vector<uint8_t> buf(70000);
    for (auto& b : buf) b = (uint8_t)rnd64();

    // Exhaustive small lengths at an aligned base.
    for (size_t len = 0; len <= 600; ++len) {
        CHECK(nasm->crc32c(buf.data(), len) == crc32c_c(buf.data(), len));
        count_vec();
    }
    // Alignment sweep x representative lengths, both bases odd/even.
    for (size_t off = 0; off < 8; ++off) {
        for (size_t len : {1ul, 7ul, 8ul, 9ul, 31ul, 63ul, 64ul, 65ul, 127ul, 1000ul, 8192ul, 65536ul}) {
            CHECK(nasm->crc32c(buf.data() + off, len) == crc32c_c(buf.data() + off, len));
            count_vec();
        }
    }
    // Golden-pattern vectors (qtafs bench_pattern / chaos formulas).
    for (uint64_t s : {1ull, 2ull, 42ull, 65535ull}) {
        std::vector<uint8_t> blk(8192);
        uint64_t* w = reinterpret_cast<uint64_t*>(blk.data());
        for (uint32_t k = 0; k < 1024; ++k) w[k] = ((s + 2) << 40) ^ ((3 + 2) << 16) ^ k;
        CHECK(nasm->crc32c(blk.data(), blk.size()) == crc32c_c(blk.data(), blk.size()));
        count_vec();
    }
    for (size_t len : {4096ul, 65536ul}) {
        std::vector<uint8_t> blk(len);
        for (size_t i = 0; i < len; ++i) blk[i] = (uint8_t)((i * 31 + (i >> 8) * 17 + 7) & 0xff);
        CHECK(nasm->crc32c(blk.data(), len) == crc32c_c(blk.data(), len));
        count_vec();
    }
}

void diff_copy(const IAccel* nasm) {
    std::vector<uint8_t> src(70000), dst1(70000), dst2(70000);
    for (auto& b : src) b = (uint8_t)rnd64();
    auto one = [&](size_t off_src, size_t off_dst, size_t len) {
        std::memset(dst1.data(), 0xA5, dst1.size());
        std::memset(dst2.data(), 0xA5, dst2.size());
        nasm->copy(dst1.data() + off_dst, src.data() + off_src, len);
        copy_c(dst2.data() + off_dst, src.data() + off_src, len);
        CHECK(std::memcmp(dst1.data(), dst2.data(), dst1.size()) == 0);
        count_vec();
    };
    for (size_t len = 0; len <= 600; ++len) one(0, 0, len);
    for (size_t off : {0ul, 1ul, 3ul, 7ul})
        for (size_t len : {1ul, 31ul, 32ul, 33ul, 100ul, 4096ul, 65536ul})
            one(off, (off + 3) % 8, len);
    one(1, 0, 65536);   // unequal-length sides at odd base
    one(7, 5, 8192);
}

void diff_xor(const IAccel* nasm) {
    std::vector<uint8_t> a(70000), b(70000), d1(70000), d2(70000);
    for (size_t i = 0; i < a.size(); ++i) { a[i] = (uint8_t)rnd64(); b[i] = (uint8_t)rnd64(); }
    auto one = [&](size_t off_a, size_t off_b, size_t off_d, size_t len) {
        std::memset(d1.data(), 0x5A, d1.size());
        std::memset(d2.data(), 0x5A, d2.size());
        nasm->xor_blocks(d1.data() + off_d, a.data() + off_a, b.data() + off_b, len);
        xor_blocks_c(d2.data() + off_d, a.data() + off_a, b.data() + off_b, len);
        CHECK(std::memcmp(d1.data(), d2.data(), d1.size()) == 0);
        count_vec();
    };
    for (size_t len = 0; len <= 600; ++len) one(0, 0, 0, len);
    for (size_t off : {0ul, 1ul, 5ul, 7ul})
        for (size_t len : {8ul, 31ul, 32ul, 33ul, 1000ul, 8192ul})
            one(off, (off + 1) % 8, (off + 5) % 8, len);
    one(3, 6, 1, 65536);
}

void diff_gf2_mul(const IAccel* nasm) {
    struct Case { uint64_t a, b; };
    const Case fixed[] = {{0, 0}, {0, 1}, {1, 0}, {1, 1}, {2, 2}, {0x8000000000000000ull, 1},
                          {1, 0x8000000000000000ull}, {0xffffffffffffffffull, 0xffffffffffffffffull},
                          {0xdeadbeefcafebabeull, 0x0123456789abcdefull}};
    for (const auto& c : fixed) {
        uint64_t o1[2], o2[2];
        nasm->gf2_mul64(c.a, c.b, o1);
        gf2_mul64_c(c.a, c.b, o2);
        CHECK(o1[0] == o2[0] && o1[1] == o2[1]);
        count_vec();
    }
    // carry-less identities: x^i * x^j = x^(i+j); a*1 = a
    for (int i = 0; i < 64; ++i) {
        uint64_t o1[2], o2[2];
        const uint64_t a = 1ull << i, b = 1ull << ((i + 7) % 64);
        nasm->gf2_mul64(a, b, o1);
        gf2_mul64_c(a, b, o2);
        CHECK(o1[0] == o2[0] && o1[1] == o2[1]);
        count_vec();
    }
    for (int t = 0; t < 20000; ++t) {
        const uint64_t a = rnd64(), b = rnd64();
        uint64_t o1[2], o2[2];
        nasm->gf2_mul64(a, b, o1);
        gf2_mul64_c(a, b, o2);
        CHECK(o1[0] == o2[0] && o1[1] == o2[1]);
        count_vec();
    }
}

void diff_pair(const IAccel* nasm) {
    // Golden permutation (qtafs QubitBackend::perm_init, seed 20261215) and
    // the golden pair vector from tests/diff/qtafs-golden.json.
    uint16_t perm[512], inv[512];
    for (int i = 0; i < 512; ++i) perm[i] = (uint16_t)i;
    uint64_t s = 20261215;
    for (int i = 511; i > 0; --i) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        const size_t j = (size_t)(s % (uint64_t)(i + 1));
        uint16_t t = perm[i]; perm[i] = perm[j]; perm[j] = t;
    }
    for (int i = 0; i < 512; ++i) inv[perm[i]] = (uint16_t)i;

    uint8_t h1[64], t1[64], t2[64], r1[64], r2[64];
    for (int i = 0; i < 64; ++i) h1[i] = (uint8_t)((i * 13 + 5) & 0xff);
    const char* golden_twin =
        "57032f113e3cc5f46b46300f34d6c3e047afa9dbdbb2193bcd038399374b984b"
        "392c6cf378243a56a9690c8848c2f217d4a7c32159c98cf5d9213f914b7927a8";
    nasm->pair(h1, t1, perm);
    gf2_pair_c(h1, t2, perm);
    CHECK(std::memcmp(t1, t2, 64) == 0);
    CHECK(hex_encode(t1, 64) == golden_twin);   // qtafs-golden anchor, both sides
    count_vec();

    // roundtrip + C-vs-NASM equality on random inputs, both directions
    for (int t = 0; t < 1000; ++t) {
        for (int i = 0; i < 64; ++i) h1[i] = (uint8_t)rnd64();
        nasm->pair(h1, t1, perm);
        gf2_pair_c(h1, t2, perm);
        CHECK(std::memcmp(t1, t2, 64) == 0);
        nasm->unpair(t1, r1, perm);
        gf2_unpair_c(t1, r2, perm);
        CHECK(std::memcmp(r1, r2, 64) == 0);
        CHECK(std::memcmp(r1, h1, 64) == 0);
        // and the reverse construction: unpair first, then pair back
        for (int i = 0; i < 64; ++i) t2[i] = (uint8_t)rnd64();
        nasm->unpair(t2, r2, perm);
        nasm->pair(r2, r1, perm);   // pair(unpair(t)) == t by construction
        CHECK(std::memcmp(r1, t2, 64) == 0);
        count_vec();
    }
}

} // namespace

int main() {
    accel_init();
    const IAccel* nasm = accel_find("nasm");
    if (!nasm) {
        std::cout << "NASM-DIFF-RESULT status=SKIP reason=no-nasm-plugin arch=non-x86_64" << std::endl;
        return 0;
    }
    diff_crc(nasm);
    diff_copy(nasm);
    diff_xor(nasm);
    diff_gf2_mul(nasm);
    diff_pair(nasm);
    std::cout << "NASM-DIFF-RESULT status=PASS vectors=" << g_vectors << std::endl;
    return 0;
}
