// SPDX-License-Identifier: GPL-3.0
#include "squfs_crypto.h"
#include "test_util.h"
#include <iostream>

using namespace squfs;

static std::vector<uint8_t> from_hex(const std::string& h) {
    std::vector<uint8_t> out;
    for (size_t i = 0; i < h.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::strtoul(h.substr(i, 2).c_str(), nullptr, 16)));
    return out;
}

int main() {
    crypto_init();

    const char* m1 = "012345678901234567890123456789012345678901234567890123456789012";
    uint8_t d256[32], d512[64];
    streebog256(m1, std::strlen(m1), d256);
    streebog512(m1, std::strlen(m1), d512);
    CHECK(hex_encode(d256, 32) == "00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d");
    CHECK(hex_encode(d512, 64) == "486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b");
    std::cout << "ok: RFC 6986 M1 (63 bytes) Streebog-256/512 match\n";

    // Binary M2 per RFC 6986 author reference (adegtyarev/streebog examples/M2)
    // and libgcrypt tests/basic.c (RFC prints binary vectors MSB-first).
    auto m2 = from_hex("d1e520e2e5f2f0e82c20d1f2f0e8e1eee6e820e2edf3f6e82c20e2e5fef2fa20"
                       "f120eceef0ff20f1f2f0e5ebe0ece820ede020f5f0e0e1f0fbff20efebfaeafb"
                       "20c8e3eef0e5e2fb");
    CHECK(m2.size() == 72);
    streebog256(m2.data(), m2.size(), d256);
    streebog512(m2.data(), m2.size(), d512);
    CHECK(hex_encode(d256, 32) == "508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d");
    CHECK(hex_encode(d512, 64) == "28fbc9bada033b1460642bdcddb90c3fb3e56c497ccd0f62b8a2ad4935e85f037613966de4ee00531ae60f3b5a47f8dae06915d5f2f194996fcabf2622e6881e");
    std::cout << "ok: RFC 6986 M2 (72 bytes, GOST R 34.11-2012) Streebog-256/512 match\n";

    CHECK(crc32c("123456789", 9) == 0xe3069283u);
    std::cout << "ok: CRC32C Castagnoli check vector 0xE3069283\n";

    uint32_t word = 0x0f1e2d3cu;
    uint8_t code = secded_encode(word);
    uint32_t decoded = word;
    CHECK(secded_decode(decoded, code) == SecdedStatus::Ok && decoded == word);
    decoded = word ^ (1u << 13);
    CHECK(secded_decode(decoded, code) == SecdedStatus::CorrectedSingle && decoded == word);
    decoded = word ^ (1u << 13) ^ (1u << 27);
    CHECK(secded_decode(decoded, code) == SecdedStatus::DoubleError && decoded == (word ^ (1u << 13) ^ (1u << 27)));
    std::cout << "ok: Hamming(39,32) SECDED corrects single-bit, detects double-bit (never mis-fixes)\n";
    return 0;
}
