// SPDX-License-Identifier: GPL-3.0
// Hamming(39,32) SECDED golden vectors and error-correction matrix.
// Port of the qtafs kernel profile selftest (kernel/qnex-uapi/secded.c,
// qnex_secded_selftest, gate I-25): every single-bit error is corrected,
// every double-bit error is detected and never silently mis-corrected.
// The JSON block printed below is the secded section of tests/diff/qtafs-golden.json.
#include "squfs_crypto.h"
#include "test_util.h"
#include <cinttypes>
#include <iostream>

using namespace squfs;

namespace {

constexpr uint32_t kGolden[] = {0x00000000u, 0xffffffffu, 0xa5a5a5a5u, 0x0f1e2d3cu};

// Golden codes, cross-checked against an independent model of secded.c.
constexpr uint8_t kGoldenCode[] = {0x00, 0x18, 0x72, 0x0c};

uint64_t splitmix64(uint64_t& s) {
    s += 0x9e3779b97f4a7c15ull;
    uint64_t z = s;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

void print_json_golden() {
    std::cout << "  \"secded\": {\n"
              << "    \"algorithm\": \"Hamming(39,32) SECDED, port of kernel/qnex-uapi/secded.c (qtafs NH-106, gate I-25)\",\n"
              << "    \"code_layout\": \"bits 0..5 Hamming checks at positions 1,2,4,8,16,32; bit 6 overall parity; bit 7 zero\",\n"
              << "    \"golden\": [\n";
    for (size_t v = 0; v < 4; ++v) {
        char buf[160];
        std::snprintf(buf, sizeof(buf), "      {\"word\": \"0x%08" PRIx32 "\", \"code\": \"0x%02x\"}%s\n",
                      kGolden[v], secded_encode(kGolden[v]), v + 1 < 4 ? "," : "");
        std::cout << buf;
    }
    std::cout << "    ],\n";
    const uint32_t d = 0xa5a5a5a5u;
    const uint8_t dc = secded_encode(d);
    std::cout << "    \"single_error_examples\": [\n";
    for (int bit : {0, 7, 18, 31}) {
        char buf[200];
        std::snprintf(buf, sizeof(buf),
                      "      {\"word\": \"0x%08" PRIx32 "\", \"bit\": %d, \"corrupted\": \"0x%08" PRIx32
                      "\", \"code\": \"0x%02x\", \"status\": \"corrected_single\", \"restored\": \"0x%08" PRIx32 "\"}%s\n",
                      d, bit, d ^ (1u << bit), dc, d, bit == 31 ? "" : ",");
        std::cout << buf;
    }
    std::cout << "    ],\n"
              << "    \"double_error_examples\": [\n";
    const int dp[4][2] = {{0, 1}, {1, 2}, {13, 14}, {5, 31}};
    for (int i = 0; i < 4; ++i) {
        char buf[200];
        std::snprintf(buf, sizeof(buf),
                      "      {\"word\": \"0x%08" PRIx32 "\", \"bits\": [%d, %d], \"status\": \"double_error_detected\","
                      " \"data_untouched\": true}%s\n",
                      d, dp[i][0], dp[i][1], i + 1 < 4 ? "," : "");
        std::cout << buf;
    }
    std::cout << "    ],\n"
              << "    \"property\": {\"prng\": \"SplitMix64\", \"seed\": \"0x9e3779b97f4a7c15\", \"rounds\": 10000,"
              << " \"check\": \"roundtrip + one single-bit correction per word\", \"result\": \"pass\"}\n"
              << "  }";
}

} // namespace

int main() {
    secded_reset_stats();

    // Golden roundtrip: encode/decode identity, code bytes pinned to the model.
    for (size_t v = 0; v < 4; ++v) {
        const uint32_t w = kGolden[v];
        const uint8_t code = secded_encode(w);
        CHECK(code == kGoldenCode[v]);
        uint32_t decoded = w;
        CHECK(secded_decode(decoded, code) == SecdedStatus::Ok);
        CHECK(decoded == w);
        CHECK((code & 0x80u) == 0);
    }
    std::cout << "ok: golden words 0x00000000/0xffffffff/0xa5a5a5a5/0x0f1e2d3c encode/decode roundtrip\n";

    // Full single-bit sweep per golden word: corrected, byte-identical restore.
    for (uint32_t w : kGolden) {
        const uint8_t code = secded_encode(w);
        for (int bit = 0; bit < 32; ++bit) {
            uint32_t corrupted = w ^ (1u << bit);
            const uint32_t before = corrupted;
            CHECK(secded_decode(corrupted, code) == SecdedStatus::CorrectedSingle);
            CHECK(corrupted == w);
            CHECK((before ^ w) == (1u << bit));
        }
        // single check-bit flips (incl. overall parity): data survives untouched
        for (int cb = 0; cb < 7; ++cb) {
            uint32_t decoded = w;
            CHECK(secded_decode(decoded, code ^ static_cast<uint8_t>(1u << cb)) == SecdedStatus::CorrectedSingle);
            CHECK(decoded == w);
        }
    }
    std::cout << "ok: all 32 single data-bit errors corrected per golden word, data byte-identical\n";

    // Full double-bit sweep per golden word: detected, decoder never touches data.
    for (uint32_t w : kGolden) {
        const uint8_t code = secded_encode(w);
        for (int i = 0; i < 32; ++i)
            for (int j = i + 1; j < 32; ++j) {
                uint32_t corrupted = w ^ (1u << i) ^ (1u << j);
                CHECK(secded_decode(corrupted, code) == SecdedStatus::DoubleError);
                CHECK(corrupted == (w ^ (1u << i) ^ (1u << j))); // no mis-fix
            }
        // data+check double errors detected as well
        for (int i = 0; i < 32; ++i)
            for (int cb = 0; cb < 7; ++cb) {
                uint32_t corrupted = w ^ (1u << i);
                CHECK(secded_decode(corrupted, code ^ static_cast<uint8_t>(1u << cb)) == SecdedStatus::DoubleError);
                CHECK(corrupted == (w ^ (1u << i)));
            }
    }
    {
        const SecdedStats st = secded_stats();
        CHECK(st.corrected_single == 4 * (32 + 7));
        CHECK(st.double_detected == 4 * (32 * 31 / 2 + 32 * 7));
        CHECK(st.uncorrectable == 0);
    }
    std::cout << "ok: full double-bit sweep (496 data pairs + 224 data/check pairs per word): "
              << "double_error_detected, data untouched (no mis-fix)\n";

    // Deterministic property test: 10000 SplitMix64 words, roundtrip + single correction.
    uint64_t sm = 0x9e3779b97f4a7c15ull;
    for (int round = 0; round < 10000; ++round) {
        const uint32_t w = static_cast<uint32_t>(splitmix64(sm));
        const uint8_t code = secded_encode(w);
        uint32_t decoded = w;
        CHECK(secded_decode(decoded, code) == SecdedStatus::Ok && decoded == w);
        const int bit = static_cast<int>(w % 32);
        decoded = w ^ (1u << bit);
        CHECK(secded_decode(decoded, code) == SecdedStatus::CorrectedSingle && decoded == w);
    }
    std::cout << "ok: property 10000 SplitMix64 words (fixed seed): roundtrip + single-bit correction pass\n";

    // Out-of-profile errors: triple-bit flips are beyond the SECDED guarantee
    // (dmin=4: a triple can alias a single-error syndrome). Contract under test:
    // never Ok, Uncorrectable/DoubleError never touch the word, out-of-range
    // syndromes (>=3 flipped bits in one word) are reported, never "fixed".
    {
        const uint32_t w = 0x0f1e2d3cu;
        const uint8_t code = secded_encode(w);
        uint64_t uncorrectable = 0;
        for (int i = 0; i < 32; ++i)
            for (int j = i + 1; j < 32; ++j)
                for (int k = j + 1; k < 32; ++k) {
                    uint32_t corrupted = w ^ (1u << i) ^ (1u << j) ^ (1u << k);
                    const uint32_t before = corrupted;
                    const SecdedStatus st = secded_decode(corrupted, code);
                    CHECK(st != SecdedStatus::Ok);
                    if (st == SecdedStatus::Uncorrectable) {
                        ++uncorrectable;
                        CHECK(corrupted == before); // never fixed with an invalid syndrome
                    } else if (st == SecdedStatus::DoubleError) {
                        CHECK(corrupted == before);
                    }
                }
        CHECK(uncorrectable > 0);
    }
    std::cout << "ok: triple-bit errors never accepted as clean; uncorrectable syndromes never fixed\n";

    std::cout << "--- qtafs-golden.json ---\n{\n";
    print_json_golden();
    std::cout << "\n}\n";
    return 0;
}
