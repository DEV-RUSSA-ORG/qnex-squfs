// SPDX-License-Identifier: GPL-3.0
// SQUFS ЭТАП 6 (stage6): portable "c" accelerator plugin + the reference
// primitives. This is the expected side of every CPU<->NASM differential
// test and the only path on non-x86_64 hosts.
#include "squfs_accel.h"

#include <atomic>
#include <cstring>
#include <mutex>

namespace squfs {

namespace {

uint32_t g_crc_tab[256];
std::once_flag g_crc_once;

void crc_tab_init() {
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) c = (c & 1) ? (0x82f63b78u ^ (c >> 1)) : (c >> 1);
        g_crc_tab[i] = c;
    }
}

const IAccel kCPlugin = {
    /*name*/ "c",
    /*caps*/ kAccelCapCrc32cSw | kAccelCapCopySw | kAccelCapGf2Sw,
    /*crc32c*/ crc32c_c,
    /*copy*/ copy_c,
    /*xor_blocks*/ xor_blocks_c,
    /*gf2_mul64*/ gf2_mul64_c,
    /*pair*/ gf2_pair_c,
    /*unpair*/ gf2_unpair_c,
};

} // namespace

void accel_register_builtin_plugins() {
    accel_register(&kCPlugin);
#if defined(__x86_64__)
    // Defined by squfs_accel_nasm.cpp; nullptr when the CPU lacks SSE4.2.
    extern const IAccel* squfs_accel_nasm_probe();
    if (const IAccel* p = squfs_accel_nasm_probe()) accel_register(p);
#endif
}

uint32_t crc32c_c(const void* data, size_t len) {
    std::call_once(g_crc_once, crc_tab_init);
    const uint8_t* p = static_cast<const uint8_t*>(data);
    uint32_t crc = 0xffffffffu;
    while (len--) crc = g_crc_tab[(crc ^ *p++) & 0xff] ^ (crc >> 8);
    return ~crc;
}

void copy_c(void* dst, const void* src, size_t len) { std::memcpy(dst, src, len); }

void xor_blocks_c(uint8_t* dst, const uint8_t* a, const uint8_t* b, size_t len) {
    for (size_t i = 0; i < len; ++i) dst[i] = a[i] ^ b[i];
}

void gf2_mul64_c(uint64_t a, uint64_t b, uint64_t out[2]) {
    // Schoolbook carry-less multiply, low half first.
    uint64_t lo = 0, hi = 0;
    for (int i = 0; i < 64; ++i) {
        if ((b >> i) & 1) {
            const uint64_t m = a << i;
            if (i == 0) lo ^= m;
            else {
                lo ^= m;
                hi ^= a >> (64 - i);
            }
        }
    }
    out[0] = lo;
    out[1] = hi;
}

void gf2_pair_c(const uint8_t h1[64], uint8_t twin[64], const uint16_t perm[512]) {
    std::memset(twin, 0, 64);
    for (int i = 0; i < 512; ++i) {
        const uint8_t bit = (uint8_t)((h1[i >> 3] >> (i & 7)) & 1);
        if (bit) twin[perm[i] >> 3] |= (uint8_t)(1u << (perm[i] & 7));
    }
}

void gf2_unpair_c(const uint8_t twin[64], uint8_t h1[64], const uint16_t perm[512]) {
    // Same P as pair: pair wrote twin[perm[i]] = h1[i], reading those exact
    // positions restores h1 (qtafs QubitBackend::unpair_gf2 semantics).
    std::memset(h1, 0, 64);
    for (int i = 0; i < 512; ++i) {
        const uint8_t bit = (uint8_t)((twin[perm[i] >> 3] >> (perm[i] & 7)) & 1);
        if (bit) h1[i >> 3] |= (uint8_t)(1u << (i & 7));
    }
}

} // namespace squfs
