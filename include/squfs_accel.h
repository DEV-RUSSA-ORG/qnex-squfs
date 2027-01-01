// SPDX-License-Identifier: GPL-3.0
#pragma once
// SQUFS ЭТАП 6 (stage6): accelerator plugin framework (canon C.2.1 — every
// speed-critical primitive has a NASM path with a portable C fallback and
// runtime dispatch). One interface (IAccel), a small registry, selection at
// init: the plugin with the best hardware capabilities wins; SQUFS_ACCEL
// pins a plugin by exact name ("c" = portable fallback) so the differential
// tests can compare implementations byte for byte.
#include <cstddef>
#include <cstdint>

namespace squfs {

enum AccelCaps : uint64_t {
    kAccelCapCrc32cSw = 1ull << 0,     // table-driven portable CRC32C
    kAccelCapCrc32cHw = 1ull << 1,     // SSE4.2 crc32 (NASM)
    kAccelCapCopySw = 1ull << 2,       // portable memcpy
    kAccelCapCopyErms = 1ull << 3,     // rep movsb (NASM)
    kAccelCapCopyAvx2 = 1ull << 4,     // 32B vectors (NASM)
    kAccelCapGf2Sw = 1ull << 5,        // portable GF(2) primitives
    kAccelCapGf2Avx2 = 1ull << 6,      // vector xor (NASM)
    kAccelCapGf2Pclmul = 1ull << 7,    // carry-less 64x64 mul (NASM)
    kAccelCapGf2Sse42 = 1ull << 8,     // 512-bit bit-permutation (NASM)
};

struct IAccel {
    const char* name;
    uint64_t caps;
    uint32_t (*crc32c)(const void* data, size_t len);
    void (*copy)(void* dst, const void* src, size_t len);
    // dst[i] = a[i] ^ b[i]; the GF(2) workhorse of qmem-heal/CAS operators.
    void (*xor_blocks)(uint8_t* dst, const uint8_t* a, const uint8_t* b, size_t len);
    // Carry-less product a(x)*b(x) as 128 bits, low half first.
    void (*gf2_mul64)(uint64_t a, uint64_t b, uint64_t out[2]);
    // qmem duplet pairing over GF(2) in the qtafs QubitBackend sense:
    // pair writes twin[perm[i]] from h1[i] (twin = P*h1); unpair reads the
    // same positions back, h1[i] = twin[perm[i]] — the SAME P table, not
    // its inverse. Both zero their output buffer before accumulation.
    void (*pair)(const uint8_t h1[64], uint8_t twin[64], const uint16_t perm[512]);
    void (*unpair)(const uint8_t twin[64], uint8_t h1[64], const uint16_t perm[512]);
};

// Registry + selection. accel_init() is idempotent and thread-safe; plugins
// registered after init are ignored (selection is frozen).
void accel_register(const IAccel* plugin);
void accel_init();
const IAccel* accel_current();          // never null after init
const IAccel* accel_find(const char* name);  // nullptr when unknown

// Dispatchers — the only callsite style allowed in hot paths.
uint32_t accel_crc32c(const void* data, size_t len);
void accel_copy(void* dst, const void* src, size_t len);
void accel_xor_blocks(uint8_t* dst, const uint8_t* a, const uint8_t* b, size_t len);
void accel_gf2_mul64(uint64_t a, uint64_t b, uint64_t out[2]);
void accel_pair(const uint8_t h1[64], uint8_t twin[64], const uint16_t perm[512]);
void accel_unpair(const uint8_t twin[64], uint8_t h1[64], const uint16_t perm[512]);

// Portable reference primitives (the "c" plugin and the differential tests'
// expected side).
uint32_t crc32c_c(const void* data, size_t len);
void copy_c(void* dst, const void* src, size_t len);
void xor_blocks_c(uint8_t* dst, const uint8_t* a, const uint8_t* b, size_t len);
void gf2_mul64_c(uint64_t a, uint64_t b, uint64_t out[2]);
void gf2_pair_c(const uint8_t h1[64], uint8_t twin[64], const uint16_t perm[512]);
void gf2_unpair_c(const uint8_t twin[64], uint8_t h1[64], const uint16_t perm[512]);

} // namespace squfs
