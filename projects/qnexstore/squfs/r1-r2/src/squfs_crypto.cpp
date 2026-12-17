// SPDX-License-Identifier: GPL-3.0
#include "squfs_crypto.h"
#include <gcrypt.h>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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

// libgcrypt emits Streebog digests in the canonical RFC 6986 §10 byte order;
// the SQUFS on-disk format stores the byte-reversed representation (ADR-115
// §2.3, FORMAT §9), so the wrapper reverses libgcrypt's output on every call.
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

namespace {

std::atomic<uint64_t> g_secded_corrected{0};
std::atomic<uint64_t> g_secded_double{0};
std::atomic<uint64_t> g_secded_uncorrectable{0};

int parity32(uint32_t v) {
    v ^= v >> 16;
    v ^= v >> 8;
    v ^= v >> 4;
    v ^= v >> 2;
    v ^= v >> 1;
    return static_cast<int>(v & 1);
}

// 1-based codeword position of data bit i, skipping check positions 1,2,4,8,16,32.
int secded_data_position(int i) {
    int pos = i + 1;
    for (int k = 0; k < 6; ++k)
        if ((1 << k) <= pos) ++pos;
    return pos;
}

// map 1-based codeword position -> data bit index, skipping 1,2,4,8,16,32
int secded_data_index(int pos) {
    static const int pw[6] = {1, 2, 4, 8, 16, 32};
    int idx = pos - 1;
    for (int k = 0; k < 6; ++k)
        if (pw[k] < pos) --idx;
    return idx;
}

} // namespace

uint8_t secded_encode(uint32_t data) {
    uint8_t check6 = 0;
    for (int j = 0; j < 6; ++j) {
        int par = 0;
        for (int i = 0; i < 32; ++i) {
            if (secded_data_position(i) & (1 << j)) par ^= (data >> i) & 1;
        }
        check6 |= static_cast<uint8_t>(par << j);
    }
    int ov = parity32(data);
    for (int j = 0; j < 6; ++j) ov ^= (check6 >> j) & 1;
    return static_cast<uint8_t>(check6 | (ov << 6));
}

SecdedStatus secded_decode(uint32_t& data, uint8_t code) {
    const uint8_t check6 = code & 0x3f;
    uint8_t syn = 0;
    for (int j = 0; j < 6; ++j) {
        int par = (check6 >> j) & 1;
        for (int i = 0; i < 32; ++i) {
            if (secded_data_position(i) & (1 << j)) par ^= (data >> i) & 1;
        }
        syn |= static_cast<uint8_t>(par << j);
    }
    syn &= 0x3f;

    int tot = parity32(data) ^ ((code >> 6) & 1);
    for (int j = 0; j < 6; ++j) tot ^= (check6 >> j) & 1;

    if (!syn && !tot) return SecdedStatus::Ok;
    if (!syn) { // the overall parity bit itself flipped: data is intact
        ++g_secded_corrected;
        return SecdedStatus::CorrectedSingle;
    }
    if (tot) { // single error at codeword position syn
        const int pos = syn;
        if (pos > 38) { // outside the 39-bit codeword: >=3 flipped bits in this word
            ++g_secded_uncorrectable;
            return SecdedStatus::Uncorrectable;
        }
        if ((pos & (pos - 1)) == 0) { // a check bit flipped: data untouched
            ++g_secded_corrected;
            return SecdedStatus::CorrectedSingle;
        }
        data ^= 1u << secded_data_index(pos);
        ++g_secded_corrected;
        return SecdedStatus::CorrectedSingle;
    }
    // nonzero syndrome with clean overall parity: double error, never fix
    ++g_secded_double;
    return SecdedStatus::DoubleError;
}

SecdedStats secded_stats() {
    return SecdedStats{g_secded_corrected.load(), g_secded_double.load(), g_secded_uncorrectable.load()};
}

void secded_reset_stats() {
    g_secded_corrected = 0;
    g_secded_double = 0;
    g_secded_uncorrectable = 0;
}

void secded_block_encode(const uint8_t* data, size_t len, uint8_t* codes_out, size_t codes_cap) {
    if (!data || !codes_out || (len % 4) != 0 || codes_cap < len / 4) {
        std::fprintf(stderr, "FATAL: secded_block_encode bad arguments\n");
        std::abort();
    }
    for (size_t w = 0; w < len / 4; ++w) {
        uint32_t v;
        std::memcpy(&v, data + 4 * w, 4);
        codes_out[w] = secded_encode(v);
    }
}

uint8_t secded_block_fold(const uint8_t* codes, size_t n) {
    uint8_t fold = 0;
    for (size_t i = 0; i < n; ++i) fold ^= codes[i];
    return fold;
}

SecdedStatus secded_block_decode(uint8_t* data, size_t len, const uint8_t* codes, size_t codes_len) {
    if (!data || !codes || (len % 4) != 0 || codes_len != len / 4) return SecdedStatus::Uncorrectable;
    SecdedStatus worst = SecdedStatus::Ok;
    for (size_t w = 0; w < len / 4; ++w) {
        uint32_t v;
        std::memcpy(&v, data + 4 * w, 4);
        SecdedStatus st = secded_decode(v, codes[w]);
        if (st == SecdedStatus::CorrectedSingle) {
            std::memcpy(data + 4 * w, &v, 4);
            if (worst == SecdedStatus::Ok) worst = SecdedStatus::CorrectedSingle;
        } else if (st == SecdedStatus::DoubleError) {
            if (worst != SecdedStatus::Uncorrectable) worst = SecdedStatus::DoubleError;
        } else if (st == SecdedStatus::Uncorrectable) {
            worst = SecdedStatus::Uncorrectable;
        }
    }
    return worst;
}

} // namespace squfs
