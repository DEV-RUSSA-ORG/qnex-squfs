// SPDX-License-Identifier: GPL-3.0
// SQUFS ЭТАП 6 (stage6): accelerator plugin framework tests — selection,
// caps consistency, dispatchers, registry. x86_64 with SSE4.2 must select
// the "nasm" plugin (SQUFS_ACCEL unset), otherwise the "c" fallback; the
// dispatchers must agree with the portable reference on every primitive.
#include "squfs_accel.h"
#include "squfs_crypto.h"
#include "test_util.h"
#include <cinttypes>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <vector>

using namespace squfs;

namespace {

void test_selection() {
    const IAccel* cur = accel_current();
    CHECK(cur != nullptr);
    CHECK(cur->name != nullptr);
    CHECK(cur->crc32c && cur->copy && cur->xor_blocks && cur->gf2_mul64 && cur->pair && cur->unpair);
#if defined(__x86_64__)
    // default selection must be the hardware plugin on x86_64 (the builder
    // contour has SSE4.2; SQUFS_ACCEL is not set by the test runner)
    if (std::getenv("SQUFS_ACCEL") == nullptr) {
        CHECK(std::strcmp(cur->name, "nasm") == 0);
        CHECK((cur->caps & kAccelCapCrc32cHw) != 0);
        CHECK((cur->caps & kAccelCapGf2Sse42) != 0);
    }
#endif
}

void test_registry() {
    CHECK(accel_find("c") != nullptr);
    CHECK(accel_find("nasm") != nullptr || std::strcmp(accel_current()->name, "nasm") != 0);
    CHECK(accel_find("no-such-plugin") == nullptr);
}

void test_dispatch_matches_reference() {
    std::vector<uint8_t> buf(16384);
    fill_pattern(buf.data(), buf.size(), 12345);
    CHECK(accel_crc32c(buf.data(), buf.size()) == crc32c_c(buf.data(), buf.size()));
    CHECK(accel_crc32c(buf.data(), 37) == crc32c_c(buf.data(), 37));

    std::vector<uint8_t> a(4096), b(4096), d1(4096), d2(4096);
    fill_pattern(a.data(), a.size(), 777);
    fill_pattern(b.data(), b.size(), 888);
    accel_copy(d1.data(), a.data(), a.size());
    copy_c(d2.data(), a.data(), a.size());
    CHECK(std::memcmp(d1.data(), d2.data(), a.size()) == 0);
    accel_xor_blocks(d1.data(), a.data(), b.data(), a.size());
    xor_blocks_c(d2.data(), a.data(), b.data(), a.size());
    CHECK(std::memcmp(d1.data(), d2.data(), a.size()) == 0);

    uint64_t o1[2], o2[2];
    accel_gf2_mul64(0x0123456789abcdefull, 0xfedcba9876543210ull, o1);
    gf2_mul64_c(0x0123456789abcdefull, 0xfedcba9876543210ull, o2);
    CHECK(o1[0] == o2[0] && o1[1] == o2[1]);

    // gf2_mul64 algebraic smoke: multiplication by x (2) shifts the poly;
    // a*1 == a. Exercises dispatch + PCLMUL path against pure C.
    for (int t = 0; t < 2000; ++t) {
        const uint64_t a64 = (uint64_t(t) * 0x9e3779b97f4a7c15ull) ^ 0xabcdef;
        accel_gf2_mul64(a64, 2, o1);
        gf2_mul64_c(a64, 2, o2);
        CHECK(o1[0] == o2[0] && o1[1] == o2[1]);
        accel_gf2_mul64(a64, 1, o1);
        CHECK(o1[0] == a64 && o1[1] == 0);
    }
}

} // namespace

int main() {
    test_selection();
    test_registry();
    test_dispatch_matches_reference();
    std::cout << "ACCEL-RESULT status=PASS name=" << accel_current()->name
              << " caps=0x" << std::hex << accel_current()->caps << std::dec << std::endl;
    return 0;
}
