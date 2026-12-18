// SPDX-License-Identifier: GPL-3.0
// SQUFS ЭТАП 6 (stage6): benchmark core (see include/squfs_bench.h). The
// dring pipeline keeps the whole arena in flight through the bounded SPSC
// ring: the ring filling up IS the backpressure, exactly the property the
// kernel-side dring counterpart relies on.
#include "squfs_bench.h"
#include "squfs_spsc.h"

#include <atomic>
#include <chrono>
#include <cerrno>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

namespace squfs {

void bench_fill_pattern(uint8_t* block, uint32_t block_bytes, uint64_t block_index) {
    const uint64_t b = block_index;
    uint64_t* w = reinterpret_cast<uint64_t*>(block);
    const uint32_t words = block_bytes / 8;
    for (uint32_t k = 0; k < words; ++k)
        w[k] = ((b) << 40) ^ ((b + 1) << 16) ^ k;
}

bool bench_verify_pattern(const uint8_t* block, uint32_t block_bytes, uint64_t block_index) {
    const uint64_t b = block_index;
    const uint64_t* w = reinterpret_cast<const uint64_t*>(block);
    const uint32_t words = block_bytes / 8;
    for (uint32_t k = 0; k < words; ++k) {
        const uint64_t want = ((b) << 40) ^ ((b + 1) << 16) ^ k;
        if (w[k] != want) return false;
    }
    return true;
}

namespace {

uint64_t now_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

int bench_plain(int fd, uint64_t blocks, uint32_t block_bytes, BenchPhase phase,
                BenchResult* out) {
    std::vector<uint8_t> buf(block_bytes);
    uint64_t mism = 0;
    const uint64_t t0 = now_ns();
    for (uint64_t blk = 0; blk < blocks; ++blk) {
        if (phase == BenchPhase::Write) {
            bench_fill_pattern(buf.data(), block_bytes, blk);
            if (::pwrite(fd, buf.data(), block_bytes, static_cast<off_t>(blk * block_bytes)) !=
                static_cast<ssize_t>(block_bytes))
                return -EIO;
        } else {
            if (::pread(fd, buf.data(), block_bytes, static_cast<off_t>(blk * block_bytes)) !=
                static_cast<ssize_t>(block_bytes))
                return -EIO;
            if (!bench_verify_pattern(buf.data(), block_bytes, blk)) ++mism;
        }
    }
    out->elapsed_ns = now_ns() - t0;
    out->mismatches = mism;
    return 0;
}

// Dring pipeline. The arena has exactly BioDring::kCapacity slots, so a full
// ring is the only throttle the producer needs; both threads terminate on a
// stop descriptor. Verification (read phase) runs on the consumer side after
// the pread, keeping the pipeline single-producer/single-consumer end to end.
int bench_dring(int fd, uint64_t blocks, uint32_t block_bytes, BenchPhase phase,
                BenchResult* out) {
    constexpr size_t kSlots = BioDring::kCapacity;
    std::vector<uint8_t> arena(kSlots * block_bytes);
    BioDring dring;
    std::atomic<uint64_t> consumed{0};
    std::atomic<uint64_t> mism{0};
    std::atomic<bool> io_error{false};

    std::thread consumer([&] {
        BioDesc desc;
        while (dring.fetch(desc)) {
            if (desc.flags & kBioFlagStop) break;
            uint8_t* slot = arena.data() + (desc.seq & (kSlots - 1)) * block_bytes;
            const off_t off = static_cast<off_t>(desc.offset);
            if (desc.flags & kBioFlagWrite) {
                if (::pwrite(fd, slot, desc.length, off) != static_cast<ssize_t>(desc.length))
                    io_error.store(true, std::memory_order_relaxed);
            } else {
                if (::pread(fd, slot, desc.length, off) != static_cast<ssize_t>(desc.length)) {
                    io_error.store(true, std::memory_order_relaxed);
                } else if (!bench_verify_pattern(slot, desc.length, desc.seq)) {
                    mism.fetch_add(1, std::memory_order_relaxed);
                }
            }
            consumed.fetch_add(1, std::memory_order_release);
        }
    });

    const uint64_t t0 = now_ns();
    for (uint64_t blk = 0; blk < blocks; ++blk) {
        // Arena credit: never overwrite a slot whose descriptor the consumer
        // has not finished with (ring capacity == arena slots, so this is
        // the exact analogue of the kernel-side dring backpressure).
        while (blk - consumed.load(std::memory_order_acquire) >= kSlots) {
        }
        if (phase == BenchPhase::Write)
            bench_fill_pattern(arena.data() + (blk & (kSlots - 1)) * block_bytes, block_bytes, blk);
        BioDesc d;
        d.offset = blk * block_bytes;
        d.length = block_bytes;
        d.flags = phase == BenchPhase::Write ? kBioFlagWrite : 0;
        d.seq = blk;
        while (!dring.submit(d)) {
            // ring full: consumer is the bottleneck, retry (bounded by design)
        }
    }
    BioDesc stop;
    stop.flags = kBioFlagStop;
    while (!dring.submit(stop)) {
    }
    consumer.join();
    out->elapsed_ns = now_ns() - t0;
    out->mismatches = mism.load(std::memory_order_relaxed);
    return io_error.load(std::memory_order_relaxed) ? -EIO : 0;
}

} // namespace

const char* bench_mode_name(BenchMode m) { return m == BenchMode::Plain ? "plain" : "dring"; }
const char* bench_phase_name(BenchPhase p) { return p == BenchPhase::Write ? "write" : "read"; }

int run_bench(const std::string& path, uint64_t size_bytes, uint32_t block_bytes,
              BenchMode mode, BenchPhase phase, BenchResult* out, std::string* err) {
    if (!out || block_bytes == 0 || (block_bytes % 8) != 0 || size_bytes % block_bytes != 0) {
        if (err) *err = "bad geometry";
        return -EINVAL;
    }
    const uint64_t blocks = size_bytes / block_bytes;

    int fd = -1;
    if (phase == BenchPhase::Write) {
        fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    } else {
        // read phase on an existing image; caller writes first
        fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    }
    if (fd < 0) {
        if (err) *err = std::string("open: ") + std::strerror(errno);
        return -EIO;
    }

    BenchResult r;
    r.blocks = blocks;
    r.bytes = size_bytes;
    int rc = (mode == BenchMode::Plain) ? bench_plain(fd, blocks, block_bytes, phase, &r)
                                        : bench_dring(fd, blocks, block_bytes, phase, &r);
    ::close(fd);
    if (rc != 0) {
        if (err) *err = "I/O error during bench";
        return rc;
    }
    r.mbps = static_cast<double>(r.bytes) / (static_cast<double>(r.elapsed_ns) * 1e-9) / 1048576.0;
    *out = r;
    return 0;
}

} // namespace squfs
