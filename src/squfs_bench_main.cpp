// SPDX-License-Identifier: GPL-3.0
// SQUFS ЭТАП 6 (stage6): squfs-bench CLI — sequential throughput of the
// plain path vs the SPSC/dring pipeline on a loop-file (buffered regular
// file standing in for a block device; the canon >=46 MB/s gate and its
// emulation context are documented in ADR-122).
#include "squfs_accel.h"
#include "squfs_bench.h"
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace {

void usage(const char* argv0) {
    std::fprintf(stderr,
        "usage: %s --path FILE [--size BYTES] [--block 8192|65536]\n"
        "          [--mode plain|dring|both] [--phase write|read|both]\n"
        "  size suffixes: K/M/G or KiB/MiB/GiB (powers of two); default 256MiB.\n"
        "  write phase must run before read on the same file.\n",
        argv0);
}

uint64_t parse_size(const char* s) {
    char* end = nullptr;
    const uint64_t v = std::strtoull(s, &end, 0);
    if (!end || end == s) return 0;
    if (*end == '\0') return v;
    uint64_t mul = 1;
    if (!std::strcmp(end, "K") || !std::strcmp(end, "KiB")) mul = 1ull << 10;
    else if (!std::strcmp(end, "M") || !std::strcmp(end, "MiB")) mul = 1ull << 20;
    else if (!std::strcmp(end, "G") || !std::strcmp(end, "GiB")) mul = 1ull << 30;
    else return 0;
    return v * mul;
}

} // namespace

int main(int argc, char** argv) {
    std::string path;
    uint64_t size = 256ull * 1024 * 1024;
    uint32_t block = 8192;
    std::string mode_s = "both", phase_s = "both";

    for (int i = 1; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--path") && i + 1 < argc) path = argv[++i];
        else if (!std::strcmp(argv[i], "--size") && i + 1 < argc) size = parse_size(argv[++i]);
        else if (!std::strcmp(argv[i], "--block") && i + 1 < argc) block = (uint32_t)std::strtoul(argv[++i], nullptr, 0);
        else if (!std::strcmp(argv[i], "--mode") && i + 1 < argc) mode_s = argv[++i];
        else if (!std::strcmp(argv[i], "--phase") && i + 1 < argc) phase_s = argv[++i];
        else { usage(argv[0]); return 2; }
    }
    if (path.empty()) { usage(argv[0]); return 2; }

    squfs::accel_init();
    std::printf("BENCH-HEADER accel=%s caps=0x%llx size=%" PRIu64 " block=%u\n",
                squfs::accel_current()->name,
                (unsigned long long)squfs::accel_current()->caps, size, block);

    int rc = 0;
    const bool do_plain = mode_s == "plain" || mode_s == "both";
    const bool do_dring = mode_s == "dring" || mode_s == "both";
    const bool do_write = phase_s == "write" || phase_s == "both";
    const bool do_read = phase_s == "read" || phase_s == "both";

    for (int m = 0; m < 2; ++m) {
        if ((m == 0 && !do_plain) || (m == 1 && !do_dring)) continue;
        const squfs::BenchMode mode = m == 0 ? squfs::BenchMode::Plain : squfs::BenchMode::Dring;
        if (do_write) {
            squfs::BenchResult r;
            std::string err;
            if (squfs::run_bench(path, size, block, mode, squfs::BenchPhase::Write, &r, &err) != 0) {
                std::fprintf(stderr, "BENCH-ERROR mode=%s phase=write: %s\n", squfs::bench_mode_name(mode), err.c_str());
                rc = 1;
                continue;
            }
            std::printf("BENCH-RESULT mode=%s phase=write block=%u mbps=%.2f blocks=%" PRIu64 " mismatches=%" PRIu64 "\n",
                        squfs::bench_mode_name(mode), block, r.mbps, r.blocks, r.mismatches);
        }
        if (do_read) {
            squfs::BenchResult r;
            std::string err;
            if (squfs::run_bench(path, size, block, mode, squfs::BenchPhase::Read, &r, &err) != 0) {
                std::fprintf(stderr, "BENCH-ERROR mode=%s phase=read: %s\n", squfs::bench_mode_name(mode), err.c_str());
                rc = 1;
                continue;
            }
            std::printf("BENCH-RESULT mode=%s phase=read block=%u mbps=%.2f blocks=%" PRIu64 " mismatches=%" PRIu64 "\n",
                        squfs::bench_mode_name(mode), block, r.mbps, r.blocks, r.mismatches);
            if (r.mismatches != 0) rc = 1;
        }
    }
    std::printf("BENCH-DONE rc=%d\n", rc);
    return rc;
}
