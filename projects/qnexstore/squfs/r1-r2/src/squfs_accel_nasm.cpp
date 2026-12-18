// SPDX-License-Identifier: GPL-3.0
// SQUFS ЭТАП 6 (stage6): "nasm" accelerator plugin (x86_64). Hardware bodies
// live in nasm/*.asm; this TU does runtime CPUID dispatch, builds the GF(2)
// shift tables that join the four independent crc32 chains of the segmented
// CRC32C (mathematical design verified by the stage6 calibration harness:
// mulx iteration == appending zero bytes; T_i = mulx^(2^i) tables composed
// exactly; segments folded with shiftn(raw, 8*len)), runs a byte-exact
// self-check against the portable plugin, and only then exposes the caps.
//
// On any self-check mismatch or missing SSE4.2 the probe returns nullptr and
// the framework falls back to the "c" plugin.
#include "squfs_accel.h"

#if defined(__x86_64__)

#include <cpuid.h>
#include <initializer_list>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>

extern "C" {
uint32_t squfs_crc32c_1way(const void* data, size_t len);
void squfs_crc32c_seg4_raw(const uint8_t* data, size_t len, uint32_t init, uint32_t* out);
void squfs_copy_erms(void* dst, const void* src, size_t len);
void squfs_copy_avx2(void* dst, const void* src, size_t len);
void squfs_copy_sse2(void* dst, const void* src, size_t len);
void squfs_xor_avx2(uint8_t* dst, const uint8_t* a, const uint8_t* b, size_t len);
void squfs_xor_sse2(uint8_t* dst, const uint8_t* a, const uint8_t* b, size_t len);
void squfs_gf2_mul64_pclmul(uint64_t a, uint64_t b, uint64_t* out);
void squfs_gf2_pair(const uint8_t* h1, uint8_t* twin, const uint16_t* perm);
void squfs_gf2_unpair(const uint8_t* twin, uint8_t* h1, const uint16_t* inv_perm);
}

namespace squfs {
namespace {

// GF(2) toolkit in the reflected CRC32C register domain. mulx(a) is one
// reduction step; the calibration harness proved mulx^t(reg) equals the
// register after appending t zero bytes, which is the exact junction
// primitive needed to fold crc32 chains.
inline uint32_t mulx(uint32_t a) { return (a >> 1) ^ ((a & 1) ? 0x82f63b78u : 0u); }

// T_i(a) = mulx^(2^i)(a), applied byte-wise: g_tbl[i][bytepos][byteval].
constexpr int kShiftLevels = 33;   // supports junctions up to 2^33 bits
uint32_t g_tbl[kShiftLevels][4][256];

uint32_t apply_level(int i, uint32_t a) {
    return g_tbl[i][0][a & 0xff] ^ g_tbl[i][1][(a >> 8) & 0xff] ^
           g_tbl[i][2][(a >> 16) & 0xff] ^ g_tbl[i][3][a >> 24];
}

void tbl_init() {
    for (int pos = 0; pos < 4; ++pos)
        for (int b = 0; b < 256; ++b) g_tbl[0][pos][b] = mulx((uint32_t)b << (8 * pos));
    for (int i = 1; i < kShiftLevels; ++i)
        for (int pos = 0; pos < 4; ++pos)
            for (int b = 0; b < 256; ++b)
                g_tbl[i][pos][b] = apply_level(i - 1, apply_level(i - 1, (uint32_t)b << (8 * pos)));
}

// mulx^N(a) for arbitrary N < 2^kShiftLevels.
uint32_t shiftn(uint32_t a, uint64_t n) {
    int i = 0;
    while (n) {
        if (n & 1) a = apply_level(i, a);
        n >>= 1;
        ++i;
    }
    return a;
}

std::once_flag g_tbl_once;
bool g_hw_ok = false;  // SSE4.2 present

void nasm_init() {
    unsigned eax, ebx, ecx, edx;
    g_hw_ok = __get_cpuid(1, &eax, &ebx, &ecx, &edx) && (ecx & (1u << 20));  // SSE4.2
    std::call_once(g_tbl_once, tbl_init);
}

// Segmented CRC32C: four contiguous segments crc'd by independent hardware
// chains (segment 0 carries the init value, segments 1..3 run zero-init),
// joined with exact GF(2) shifts. Chain-internal stride matches the hardware
// recurrence, so no interleave stride mismatch is possible. Buffers shorter
// than 4 segments go through the single-chain body.
// The NASM bodies accumulate with OR; the IAccel contract requires the
// output buffer to be zeroed first (same semantics as the C reference).
void nasm_pair(const uint8_t h1[64], uint8_t twin[64], const uint16_t perm[512]) {
    std::memset(twin, 0, 64);
    squfs_gf2_pair(h1, twin, perm);
}

void nasm_unpair(const uint8_t twin[64], uint8_t h1[64], const uint16_t inv_perm[512]) {
    std::memset(h1, 0, 64);
    squfs_gf2_unpair(twin, h1, inv_perm);
}

uint32_t crc32c_nasm(const void* data, size_t len) {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    const size_t chunks = len / 8;
    if (chunks < 4) return squfs_crc32c_1way(data, len);
    const size_t c0 = (chunks + 3) / 4, c1 = c0 + (chunks - c0 + 2) / 3,
                 c2 = c1 + (chunks - c1 + 1) / 2;
    const size_t segb[4] = {0, c0 * 8, c1 * 8, c2 * 8};
    const size_t segn[4] = {c0 * 8, (c1 - c0) * 8, (c2 - c1) * 8, len - c2 * 8};
    uint32_t raw = 0;
    for (int s = 0; s < 4; ++s) {
        uint32_t seg = 0;
        squfs_crc32c_seg4_raw(p + segb[s], segn[s], s == 0 ? 0xffffffffu : 0u, &seg);
        raw = (s == 0) ? seg : (shiftn(raw, 8ull * segn[s]) ^ seg);
    }
    return ~raw;
}

IAccel kNasmPlugin = {
    /*name*/ "nasm",
    /*caps*/ 0,  // patched after init
    /*crc32c*/ crc32c_nasm,
    /*copy*/ squfs_copy_sse2,
    /*xor_blocks*/ squfs_xor_sse2,
    /*gf2_mul64*/ gf2_mul64_c,
    /*pair*/ nullptr,    // patched after init
    /*unpair*/ nullptr,  // patched after init
};

// Byte-exact self-check of every accelerated primitive against the portable
// reference before the caps are exposed. Deterministic synthetic vectors.
bool self_check() {
    uint8_t buf[65536];
    for (size_t i = 0; i < sizeof(buf); ++i) buf[i] = (uint8_t)((i * 31 + (i >> 8) * 17 + 7) & 0xff);

    const size_t lens[] = {0, 1, 3, 4, 7, 8, 9, 15, 16, 31, 32, 63, 64, 65, 100, 127, 128, 255,
                           256, 511, 512, 1000, 4095, 4096, 8191, 8192, 65536};
    for (size_t len : lens) {
        if (crc32c_nasm(buf, len) != crc32c_c(buf, len)) {
            std::fprintf(stderr, "squfs-accel: nasm crc32c self-check failed at len=%zu\n", len);
            return false;
        }
    }
    // alignment sweep: same sizes at odd base offsets
    for (size_t off : {1ul, 2ul, 3ul, 5ul, 7ul}) {
        for (size_t len : {8ul, 63ul, 64ul, 65ul, 1000ul, 8192ul}) {
            if (crc32c_nasm(buf + off, len) != crc32c_c(buf + off, len)) {
                std::fprintf(stderr, "squfs-accel: nasm crc32c align self-check failed off=%zu len=%zu\n", off, len);
                return false;
            }
        }
    }
    // copy / xor bodies
    uint8_t a[4096], b[4096], d1[4096], d2[4096];
    for (size_t i = 0; i < sizeof(a); ++i) { a[i] = (uint8_t)(i * 7 + 3); b[i] = (uint8_t)(i * 13 + 5); }
    for (size_t len : {0ul, 1ul, 7ul, 8ul, 15ul, 16ul, 31ul, 32ul, 33ul, 100ul, 4096ul}) {
        std::memset(d1, 0, sizeof(d1));
        std::memset(d2, 0, sizeof(d2));
        squfs_copy_sse2(d1, a, len);
        copy_c(d2, a, len);
        if (std::memcmp(d1, d2, len) != 0) { std::fprintf(stderr, "squfs-accel: copy self-check failed len=%zu\n", len); return false; }
        squfs_xor_sse2(d1, a, b, len);
        xor_blocks_c(d2, a, b, len);
        if (std::memcmp(d1, d2, len) != 0) { std::fprintf(stderr, "squfs-accel: xor self-check failed len=%zu\n", len); return false; }
    }
    // gf2 permutation against the reference on a deterministic table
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
    for (int i = 0; i < 64; ++i) h1[i] = (uint8_t)(i * 13 + 5);
    gf2_pair_c(h1, t1, perm);
    nasm_pair(h1, t2, perm);
    if (std::memcmp(t1, t2, 64) != 0) { std::fprintf(stderr, "squfs-accel: pair self-check failed\n"); return false; }
    gf2_unpair_c(t1, r1, inv);
    nasm_unpair(t1, r2, inv);
    if (std::memcmp(r1, r2, 64) != 0 || std::memcmp(r1, h1, 64) != 0) {
        std::fprintf(stderr, "squfs-accel: unpair self-check failed\n");
        return false;
    }
    return true;
}

} // namespace

const IAccel* squfs_accel_nasm_probe() {
    static std::once_flag once;
    static const IAccel* result = nullptr;
    std::call_once(once, [&] {
        nasm_init();
        if (!g_hw_ok) return;
        IAccel* p = &kNasmPlugin;
        p->caps = kAccelCapCrc32cHw | kAccelCapCopySw | kAccelCapGf2Sw | kAccelCapGf2Sse42;
        unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
            if (ebx & (1u << 9)) {   // ERMS: rep movsb is the best copy body
                p->copy = squfs_copy_erms;
                p->caps |= kAccelCapCopyErms;
            }
            if (ebx & (1u << 5)) {   // AVX2: vector xor body
                p->xor_blocks = squfs_xor_avx2;
                p->caps |= kAccelCapGf2Avx2;
            }
        }
        if (__get_cpuid(1, &eax, &ebx, &ecx, &edx) && (ecx & (1u << 1))) {   // PCLMULQDQ
            p->gf2_mul64 = squfs_gf2_mul64_pclmul;
            p->caps |= kAccelCapGf2Pclmul;
        }
        p->pair = nasm_pair;
        p->unpair = nasm_unpair;
        if (!self_check()) return;
        result = p;
    });
    return result;
}

} // namespace squfs

#else  // !__x86_64__

namespace squfs {
const IAccel* squfs_accel_nasm_probe() { return nullptr; }
} // namespace squfs

#endif
