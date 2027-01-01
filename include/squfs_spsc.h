// SPDX-License-Identifier: GPL-3.0
#pragma once
// SQUFS ЭТАП 6 (stage6): bounded single-producer/single-consumer rings.
// Port of the qtafs lock-free rings (kernel spsc.c / dring.c, inheritance
// matrix 974e147, canon C.2.1 "zero-copy SPSC/MPMC кольца"): producer and
// consumer indices live on separate cache lines, all index hand-offs use
// acquire/release atomics, so the ring needs no locks and no retries.
// Batch entry/exit amortizes index publishing (dring.c's {slot,generation}
// descriptor model adapted for the SQUFS bio path of 8K/64K requests).
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>

namespace squfs {

constexpr size_t kSqufsCacheLine = 64;

template <typename T, size_t N>
class SpscRing {
    static_assert(N >= 2 && (N & (N - 1)) == 0, "N must be a power of two >= 2");

public:
    SpscRing() : slots_(new T[N]) {}

    SpscRing(const SpscRing&) = delete;
    SpscRing& operator=(const SpscRing&) = delete;

    static constexpr size_t capacity() { return N; }

    // --- Producer side (exactly one thread) ---
    bool try_push(const T& v) {
        const size_t t = tail_.load(std::memory_order_relaxed);
        if (t - head_.load(std::memory_order_acquire) == N) return false;
        slots_[t & kMask] = v;
        tail_.store(t + 1, std::memory_order_release);
        return true;
    }
    // Pushes up to n items; returns the number pushed (all of them iff the
    // ring had enough free slots — never blocks, never overwrites).
    size_t push_some(const T* items, size_t n) {
        const size_t t = tail_.load(std::memory_order_relaxed);
        const size_t avail = N - (t - head_.load(std::memory_order_acquire));
        const size_t k = n < avail ? n : avail;
        for (size_t i = 0; i < k; ++i) slots_[(t + i) & kMask] = items[i];
        tail_.store(t + k, std::memory_order_release);
        return k;
    }
    size_t free_slots() const {
        return N - (tail_.load(std::memory_order_relaxed) -
                    head_.load(std::memory_order_acquire));
    }

    // --- Consumer side (exactly one thread) ---
    bool try_pop(T& out) {
        const size_t h = head_.load(std::memory_order_relaxed);
        if (h == tail_.load(std::memory_order_acquire)) return false;
        out = slots_[h & kMask];
        head_.store(h + 1, std::memory_order_release);
        return true;
    }
    // Pops up to n items; returns the number popped.
    size_t pop_some(T* out, size_t n) {
        const size_t h = head_.load(std::memory_order_relaxed);
        const size_t avail = tail_.load(std::memory_order_acquire) - h;
        const size_t k = n < avail ? n : avail;
        for (size_t i = 0; i < k; ++i) out[i] = slots_[(h + i) & kMask];
        head_.store(h + k, std::memory_order_release);
        return k;
    }
    size_t available() const {
        return tail_.load(std::memory_order_acquire) -
               head_.load(std::memory_order_relaxed);
    }
    bool empty() const { return available() == 0; }
    bool full() const { return free_slots() == 0; }

private:
    static constexpr size_t kMask = N - 1;

    // Written by the producer only, read by both; padded so the consumer's
    // reads of `tail_` never share a cache line with producer slot writes.
    alignas(kSqufsCacheLine) std::atomic<size_t> head_{0};
    alignas(kSqufsCacheLine) std::atomic<size_t> tail_{0};
    alignas(kSqufsCacheLine) std::unique_ptr<T[]> slots_;
};

// Descriptor for one block-I/O request on the SQUFS data path (canon
// geometry: 8 KiB quanta / 64 KiB extents). The payload itself travels
// through a separately registered arena; the ring carries only the
// scheduling metadata — the dring.c idea of a small descriptor instead of
// a fat object. 24 bytes, POD.
struct BioDesc {
    uint64_t offset = 0;    // byte offset in the image
    uint32_t length = 0;    // SQUFS_QUANTUM_BYTES or SQUFS_EXTENT_BYTES
    uint32_t flags = 0;     // bit0: is_write; bit1: stop marker
    uint64_t seq = 0;       // caller token (ABA-free ordering evidence)
};

constexpr uint32_t kBioFlagWrite = 1u << 0;
constexpr uint32_t kBioFlagStop = 1u << 1;

// Bounded descriptor ring for the bio path. Producer = submission thread,
// consumer = I/O executor thread. Convenience wrapper over SpscRing; the
// heavy data stays in the arena, so batch moves are cheap.
class BioDring {
public:
    static constexpr size_t kCapacity = 256;

    bool submit(const BioDesc& d);
    size_t submit_batch(const BioDesc* d, size_t n);
    bool fetch(BioDesc& d);
    size_t fetch_batch(BioDesc* d, size_t n);
    size_t available() const;
    size_t free_slots() const;
    bool empty() const;
    bool full() const;
    static constexpr size_t capacity() { return kCapacity; }

private:
    SpscRing<BioDesc, kCapacity> ring_;
};

} // namespace squfs
