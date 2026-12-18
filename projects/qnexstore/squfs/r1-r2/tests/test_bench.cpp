// SPDX-License-Identifier: GPL-3.0
// SQUFS ЭТАП 6 (stage6): performance gates.
//  1. Accelerator regression: the selected plugin (NASM hot paths) must not
//     be slower than the portable C reference beyond a tolerance, measured
//     as median-of-reps over the same buffers in one process.
//  2. Canon gate E2: sequential throughput through the plain path and the
//     SPSC/dring pipeline on a loop-file (buffered regular file emulating a
//     block device — see ADR-122) must be >= 46 MB/s, with read-back
//     verification (mismatches == 0).
#include "squfs_accel.h"
#include "squfs_bench.h"
#include "test_util.h"
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

using namespace squfs;

namespace {

uint64_t now_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

double crc_median(uint32_t (*fn)(const void*, size_t), const uint8_t* buf, size_t len, int reps) {
    std::vector<double> ts;
    for (int r = 0; r < reps; ++r) {
        const uint64_t t0 = now_ns();
        const uint32_t c = fn(buf, len);
        ts.push_back(static_cast<double>(now_ns() - t0));
        CHECK(c == crc32c_c(buf, len));   // timing must not break semantics
    }
    std::sort(ts.begin(), ts.end());
    return ts[ts.size() / 2];
}

double copy_median(void (*fn)(void*, const void*, size_t), uint8_t* dst, const uint8_t* src, size_t len, int reps) {
    std::vector<double> ts;
    for (int r = 0; r < reps; ++r) {
        const uint64_t t0 = now_ns();
        fn(dst, src, len);
        ts.push_back(static_cast<double>(now_ns() - t0));
    }
    std::sort(ts.begin(), ts.end());
    return ts[ts.size() / 2];
}

void test_perf_regression() {
    constexpr size_t kBuf = 4 * 1024 * 1024;
    std::vector<uint8_t> buf(kBuf);
    fill_pattern(buf.data(), buf.size(), 4242);
    const int reps = 7;
    const double hw_ns = crc_median(accel_current()->crc32c, buf.data(), buf.size(), reps);
    const double c_ns = crc_median(crc32c_c, buf.data(), buf.size(), reps);
    CHECK(hw_ns > 0 && c_ns > 0);
    // tolerance: NASM path >= 85% of the C reference speed (it should be
    // several times faster; the floor only guards against dispatch pathologies)
    CHECK(hw_ns <= c_ns * 1.15);

    std::vector<uint8_t> dst(kBuf), src(kBuf);
    fill_pattern(src.data(), src.size(), 999);
    const double hwc_ns = copy_median(accel_current()->copy, dst.data(), src.data(), kBuf, reps);
    const double cc_ns = copy_median(copy_c, dst.data(), src.data(), kBuf, reps);
    CHECK(hwc_ns <= cc_ns * 1.30);   // rep movsb vs memcpy: wide tolerance
    std::printf("PERF-REGRESSION hw_crc_ns=%.0f c_crc_ns=%.0f hw_copy_ns=%.0f c_copy_ns=%.0f\n",
                hw_ns, c_ns, hwc_ns, cc_ns);
}

void test_canon_gate() {
    // 64 MiB loop-file, 8K blocks: plain and dring, write then read+verify.
    const std::string dir = make_temp_dir("bench");
    const std::string path = dir + "/loop.img";
    constexpr uint64_t kSize = 64ull * 1024 * 1024;
    constexpr uint32_t kBlock = 8192;

    BenchResult plain_w, dring_w, plain_r, dring_r;
    std::string err;
    CHECK(run_bench(path, kSize, kBlock, BenchMode::Plain, BenchPhase::Write, &plain_w, &err) == 0);
    CHECK(run_bench(path, kSize, kBlock, BenchMode::Plain, BenchPhase::Read, &plain_r, &err) == 0);
    CHECK(run_bench(path, kSize, kBlock, BenchMode::Dring, BenchPhase::Write, &dring_w, &err) == 0);
    CHECK(run_bench(path, kSize, kBlock, BenchMode::Dring, BenchPhase::Read, &dring_r, &err) == 0);
    CHECK(plain_r.mismatches == 0 && dring_r.mismatches == 0);

    // canon E2: >= 46 MB/s on the loop-file emulation
    CHECK(plain_w.mbps >= 46.0);
    CHECK(plain_r.mbps >= 46.0);
    CHECK(dring_w.mbps >= 46.0);
    CHECK(dring_r.mbps >= 46.0);
    // the dring pipeline must not collapse against the plain path
    CHECK(dring_w.mbps >= plain_w.mbps * 0.5);
    CHECK(dring_r.mbps >= plain_r.mbps * 0.5);

    std::printf("CANON-GATE plain_write=%.1f plain_read=%.1f dring_write=%.1f dring_read=%.1f MB/s (target>=46)\n",
                plain_w.mbps, plain_r.mbps, dring_w.mbps, dring_r.mbps);
    remove_tree(dir);
}

} // namespace

int main() {
    test_perf_regression();
    test_canon_gate();
    std::cout << "BENCH-RESULT status=PASS" << std::endl;
    return 0;
}
