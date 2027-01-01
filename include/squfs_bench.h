// SPDX-License-Identifier: GPL-3.0
#pragma once
// SQUFS ЭТАП 6 (stage6): sequential I/O benchmark over a file image.
// Two data paths for the same block stream (8K/64K blocks):
//   Plain — single thread, direct pread/pwrite loop;
//   Dring — the qtafs dring model on userspace: a producer thread fills the
//           arena with the qtafs bench pattern and submits BioDesc through
//           the SPSC descriptor ring; a consumer thread issues the syscalls.
// Used by the squfs-bench CLI and by tests/test_bench (canon gate >=46 MB/s
// on a loop-file — buffered regular file standing in for a block device;
// ADR-122 documents the emulation).
#include <cstdint>
#include <string>

namespace squfs {

enum class BenchMode { Plain, Dring };
enum class BenchPhase { Write, Read };

struct BenchResult {
    double mbps = 0;
    uint64_t bytes = 0;
    uint64_t blocks = 0;
    uint64_t mismatches = 0;
    uint64_t elapsed_ns = 0;
};

// qtafs run_io_bench fill (src/qnexstor.cpp:2653-2658), golden-anchored in
// tests/diff/qtafs-golden.json: w[k] = ((seq+b)<<40) ^ ((lba+b)<<16) ^ k.
void bench_fill_pattern(uint8_t* block, uint32_t block_bytes, uint64_t block_index);
bool bench_verify_pattern(const uint8_t* block, uint32_t block_bytes, uint64_t block_index);

int run_bench(const std::string& path, uint64_t size_bytes, uint32_t block_bytes,
              BenchMode mode, BenchPhase phase, BenchResult* out, std::string* err);

const char* bench_mode_name(BenchMode m);
const char* bench_phase_name(BenchPhase p);

} // namespace squfs
