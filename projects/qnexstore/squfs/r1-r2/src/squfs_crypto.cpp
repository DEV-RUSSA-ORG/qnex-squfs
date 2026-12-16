// SPDX-License-Identifier: GPL-3.0
#include "squfs_crypto.h"
#include <gcrypt.h>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#if defined(__x86_64__) && defined(__SSE4_2__)
#include <nmmintrin.h>
#endif

namespace squfs {

void crypto_init() {
    static std::once_flag once;
    std::call_once(once, [] {
        if (!gcry_check_version(GCRYPT_VERSION)) {
            std::fprintf(stderr, "FATAL: libgcrypt version mismatch\n");
            std::abort();
        }
        gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
        gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
        if (gcry_md_test_algo(GCRY_MD_STRIBOG256) != 0 || gcry_md_test_algo(GCRY_MD_STRIBOG512) != 0) {
            std::fprintf(stderr, "FATAL: Streebog not available in libgcrypt\n");
            std::abort();
        }
    });
}

// libgcrypt emits Streebog digests in reversed (little-endian state) byte order;
// normalize to canonical GOST R 34.11-2012 / RFC 6986 section 10 byte order.
void streebog256(const void* data, size_t len, uint8_t out[32]) {
    crypto_init();
    uint8_t raw[32];
    gcry_md_hash_buffer(GCRY_MD_STRIBOG256, raw, data, len);
    for (size_t i = 0; i < 32; ++i) out[i] = raw[31 - i];
}

void streebog512(const void* data, size_t len, uint8_t out[64]) {
    crypto_init();
    uint8_t raw[64];
    gcry_md_hash_buffer(GCRY_MD_STRIBOG512, raw, data, len);
    for (size_t i = 0; i < 64; ++i) out[i] = raw[63 - i];
}

std::string hex_encode(const uint8_t* data, size_t len) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    s.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        s[2 * i] = digits[data[i] >> 4];
        s[2 * i + 1] = digits[data[i] & 0x0f];
    }
    return s;
}

uint32_t crc32c(const void* data, size_t len) {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    uint32_t crc = 0xffffffffu;
#if defined(__x86_64__) && defined(__SSE4_2__)
    while (len >= 8) {
        uint64_t v;
        __builtin_memcpy(&v, p, 8);
        crc = _mm_crc32_u64(crc, v);
        p += 8; len -= 8;
    }
    while (len >= 4) {
        uint32_t v;
        __builtin_memcpy(&v, p, 4);
        crc = _mm_crc32_u32(crc, v);
        p += 4; len -= 4;
    }
    while (len--) crc = _mm_crc32_u8(crc, *p++);
#else
    static uint32_t table[256];
    static std::once_flag once;
    std::call_once(once, [] {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1) ? (0x82f63b78u ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
    });
    while (len--) crc = table[(crc ^ *p++) & 0xff] ^ (crc >> 8);
#endif
    return ~crc;
}

uint8_t secded32_encode(const uint8_t* data, size_t len) {
    uint8_t col_parity = 0;
    uint8_t overall = 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t v = data[i];
        overall ^= v;
        for (int b = 0; b < 7; ++b) {
            if ((v >> b) & 1) col_parity ^= static_cast<uint8_t>(1u << b);
        }
    }
    uint8_t op = 0;
    for (int b = 0; b < 8; ++b) op ^= (overall >> b) & 1;
    return static_cast<uint8_t>((col_parity & 0x7fu) | (op << 7));
}

bool secded32_check(const uint8_t* data, size_t len, uint8_t code) {
    return secded32_encode(data, len) == code;
}

} // namespace squfs
