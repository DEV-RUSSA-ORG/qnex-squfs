// SPDX-License-Identifier: GPL-3.0
#pragma once
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

namespace squfs {

void crypto_init();
void streebog256(const void* data, size_t len, uint8_t out[32]);
void streebog512(const void* data, size_t len, uint8_t out[64]);
std::string hex_encode(const uint8_t* data, size_t len);
uint32_t crc32c(const void* data, size_t len);

// Hamming(39,32) SECDED over one 32-bit metadata word — port of the qtafs
// kernel profile (kernel/qnex-uapi/secded.c, НХ-106, gate I-25). Code byte:
// bits 0..5 = Hamming checks at codeword positions 1,2,4,8,16,32; bit 6 =
// overall parity over data + 6 checks; bit 7 = 0. Guarantees: every single-bit
// error (data, check or overall) is corrected; every double-bit error is
// detected and never silently mis-corrected (-EILSEQ equivalent). Syndromes
// outside the 39-bit codeword mean >=3 flipped bits in one word: reported as
// Uncorrectable, never "fixed".
enum class SecdedStatus : uint8_t {
    Ok = 0,
    CorrectedSingle = 1,
    DoubleError = 2,
    Uncorrectable = 3,
};

uint8_t secded_encode(uint32_t data);
// Decodes (data, code); on CorrectedSingle the corrected word is stored back
// into data. DoubleError/Uncorrectable leave data untouched.
SecdedStatus secded_decode(uint32_t& data, uint8_t code);

struct SecdedStats {
    uint64_t corrected_single = 0;
    uint64_t double_detected = 0;
    uint64_t uncorrectable = 0;
};
SecdedStats secded_stats();
void secded_reset_stats();

// Block profile for metadata bodies: one code byte per 32-bit little-endian
// word. The code is linear, so the XOR fold of per-word codes equals the code
// of the XOR-folded words — a 1-byte fast reject is stored alongside.
// len must be a multiple of 4; codes_cap must be >= len/4.
void secded_block_encode(const uint8_t* data, size_t len, uint8_t* codes_out, size_t codes_cap);
uint8_t secded_block_fold(const uint8_t* codes, size_t n);
// Corrects single-bit errors in place. Aggregate result: Uncorrectable >
// DoubleError > CorrectedSingle > Ok (worst word wins).
SecdedStatus secded_block_decode(uint8_t* data, size_t len, const uint8_t* codes, size_t codes_len);

} // namespace squfs
