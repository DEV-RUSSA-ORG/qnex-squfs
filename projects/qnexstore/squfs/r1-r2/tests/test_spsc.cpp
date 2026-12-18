// SPDX-License-Identifier: GPL-3.0
// SQUFS ЭТАП 6 (stage6): SPSC ring and bio descriptor ring tests.
// Covers: empty/full boundaries, order preservation, batch entry/exit,
// index wrap-around, a saturation run on a tiny ring under real two-thread
// contention (factually multithreaded -> TSan contour target, ADR-117),
// and the BioDring descriptor contract used by the squfs-bench pipeline.
#include "squfs_spsc.h"
#include "test_util.h"
#include <atomic>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <thread>
#include <vector>

using namespace squfs;

namespace {

void test_basic_edges() {
    SpscRing<uint64_t, 4> ring;
    CHECK(ring.empty());
    CHECK(!ring.full());
    CHECK(ring.available() == 0);
    CHECK(ring.free_slots() == 4);

    uint64_t v = 0;
    CHECK(!ring.try_pop(v));

    // Fill to capacity: 5th push must fail, state stays consistent.
    for (uint64_t i = 0; i < 4; ++i) CHECK(ring.try_push(100 + i));
    CHECK(ring.full());
    CHECK(!ring.try_push(999));
    CHECK(ring.available() == 4);
    CHECK(ring.free_slots() == 0);

    // Drain: order preserved, empty again.
    for (uint64_t i = 0; i < 4; ++i) {
        CHECK(ring.try_pop(v));
        CHECK(v == 100 + i);
    }
    CHECK(ring.empty());
    CHECK(!ring.try_pop(v));

    // Interleaved push/pop across the wrap-around (capacity 4, mask 3):
    // keep the ring near-full but never overflow; batches are capped by
    // free_slots exactly like the producer on a saturated bio path.
    uint64_t expect = 0;
    uint64_t next = 0;
    for (int step = 0; step < 2000; ++step) {
        uint64_t v;
        if ((step % 3) == 2 || ring.full()) {
            CHECK(ring.try_pop(v));
            CHECK(v == expect++);
        } else {
            const size_t want = (ring.free_slots() >= 2 && (step & 1)) ? 2 : 1;
            uint64_t batch[2] = {next, next + 1};
            const size_t got = ring.push_some(batch, want);
            CHECK(got == want);
            next += got;
        }
        CHECK(ring.available() == next - expect);
    }
    while (ring.try_pop(v)) CHECK(v == expect++);
    CHECK(expect == next);
}

void test_batch_boundaries() {
    SpscRing<uint32_t, 8> ring;

    // Batch into an empty ring: partial and exact fills.
    uint32_t in[5] = {1, 2, 3, 4, 5};
    CHECK(ring.push_some(in, 5) == 5);
    CHECK(ring.available() == 5);

    // Ask for more than available: pop only what is there.
    uint32_t out[8] = {0};
    CHECK(ring.pop_some(out, 8) == 5);
    for (int i = 0; i < 5; ++i) CHECK(out[i] == static_cast<uint32_t>(i + 1));
    CHECK(ring.empty());

    // Overfill attempt: push_some caps at free slots and reports the count.
    uint32_t big[16];
    for (int i = 0; i < 16; ++i) big[i] = 0x100 + i;
    CHECK(ring.push_some(big, 16) == 8);
    CHECK(ring.full());
    CHECK(ring.push_some(big, 16) == 0);

    // The first 8 must come back in order; nothing was lost or duplicated.
    CHECK(ring.pop_some(out, 8) == 8);
    for (int i = 0; i < 8; ++i) CHECK(out[i] == static_cast<uint32_t>(0x100 + i));
}

void test_saturation_multithread() {
    // Tiny ring (capacity 2) with a fast producer and a slow consumer:
    // forces full/empty transitions on both sides under real contention.
    SpscRing<uint64_t, 2> ring;
    constexpr uint64_t kTotal = 200000;
    std::atomic<bool> consumer_done{false};
    std::atomic<uint64_t> checksum{0};

    std::thread consumer([&] {
        uint64_t expect = 0;
        uint64_t sum = 0;
        uint64_t buf[2];
        while (expect < kTotal) {
            const size_t n = ring.pop_some(buf, 2);
            for (size_t i = 0; i < n; ++i) {
                CHECK(buf[i] == expect);
                sum += buf[i];
                ++expect;
            }
        }
        CHECK(ring.empty());
        checksum.store(sum, std::memory_order_relaxed);
        consumer_done.store(true, std::memory_order_release);
    });

    std::thread producer([&] {
        uint64_t next = 0;
        uint64_t buf[2];
        while (next < kTotal) {
            const unsigned n = (static_cast<unsigned>(next) % 2) + 1;
            uint64_t k = 0;
            for (; k < n && next < kTotal; ++k) buf[k] = next++;
            const size_t pushed = ring.push_some(buf, static_cast<size_t>(k));
            // push_some may cap at free slots; re-submit the remainder.
            for (size_t done = pushed; done < k;) {
                const size_t more = ring.push_some(buf + done, k - done);
                done += more;
            }
        }
    });

    producer.join();
    consumer.join();
    CHECK(consumer_done.load(std::memory_order_acquire));
    const uint64_t want = (kTotal - 1) * kTotal / 2;
    CHECK(checksum.load(std::memory_order_relaxed) == want);
}

void test_biodring() {
    BioDring dring;
    CHECK(dring.empty());
    CHECK(dring.capacity() == 256);

    BioDesc d;
    d.offset = 851968;
    d.length = 8192;
    d.flags = kBioFlagWrite;
    d.seq = 1;
    CHECK(dring.submit(d));
    d.offset += 8192;
    d.seq = 2;
    CHECK(dring.submit(d));

    BioDesc out;
    CHECK(dring.fetch(out));
    CHECK(out.offset == 851968 && out.length == 8192 && out.flags == kBioFlagWrite && out.seq == 1);
    CHECK(dring.fetch(out));
    CHECK(out.seq == 2 && out.offset == 851968 + 8192);
    CHECK(!dring.fetch(out));

    // Fill the ring with batch submit; descriptors must come back in order.
    BioDesc batch[256];
    for (size_t i = 0; i < 256; ++i) {
        batch[i].offset = static_cast<uint64_t>(i) * 65536;
        batch[i].length = 65536;
        batch[i].flags = (i % 2) ? kBioFlagWrite : 0;
        batch[i].seq = 1000 + i;
    }
    CHECK(dring.submit_batch(batch, 256) == 256);
    CHECK(dring.full());
    CHECK(dring.submit(batch[0]) == false);
    BioDesc zero_probe;
    CHECK(dring.fetch_batch(&zero_probe, 0) == 0);

    BioDesc got[256];
    CHECK(dring.fetch_batch(got, 256) == 256);
    for (size_t i = 0; i < 256; ++i) {
        CHECK(got[i].offset == static_cast<uint64_t>(i) * 65536);
        CHECK(got[i].length == 65536);
        CHECK(got[i].flags == ((i % 2) ? kBioFlagWrite : 0));
        CHECK(got[i].seq == 1000 + i);
    }
    CHECK(dring.empty());
}

} // namespace

int main() {
    test_basic_edges();
    test_batch_boundaries();
    test_saturation_multithread();
    test_biodring();
    std::cout << "SPSC-RESULT status=PASS tests=4" << std::endl;
    return 0;
}
