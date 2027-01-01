// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-04: unit tests for the QNXBM01 free-extent bitmap.
#include "squfs_bitmap.h"
#include "squfs_meta.h"
#include "test_util.h"
#include <cstring>
#include <iostream>

using namespace squfs;

static void test_basic_alloc_free() {
    Bitmap bm;
    CHECK(bm.reset(1000) == 0);
    CHECK(bm.used() == 0);
    CHECK(bm.has_free());

    for (uint64_t i = 0; i < 1000; ++i) {
        uint64_t idx = 999999;
        CHECK(bm.alloc(idx) == 0);
        CHECK(idx == i); // first-fit order
    }
    uint64_t idx = 0;
    CHECK(bm.alloc(idx) == -ENOSPC);
    CHECK(!bm.has_free());

    // Fragmented free pattern: free every 7th extent, realloc must reuse lowest first.
    for (uint64_t i = 0; i < 1000; i += 7) bm.free(i);
    CHECK(bm.used() == 1000 - (1000 + 6) / 7);
    uint64_t expect = 0;
    for (uint64_t i = 0; i < 1000; i += 7) {
        uint64_t got = 999999;
        CHECK(bm.alloc(got) == 0);
        CHECK(got == i);
        (void)expect;
    }
    CHECK(bm.alloc(idx) == -ENOSPC);
    std::cout << "ok: alloc/free first-fit order, capacity boundary returns -ENOSPC\n";
}

static void test_quantum_roundtrip() {
    Bitmap a;
    CHECK(a.reset(70000) == 0); // spans two bitmap quanta (64512 + 5488)
    for (int i = 0; i < 1000; ++i) {
        uint64_t idx = 0;
        CHECK(a.alloc(idx) == 0);
    }
    a.free(3);
    a.free(64511);
    a.free(64512); // first extent of the second quantum
    a.free(69999); // last valid extent of a 70000-extent volume

    // Export all quanta, validate their sealed images, reload into a fresh bitmap.
    Bitmap b;
    CHECK(b.reset(70000) == 0);
    uint32_t qc = a.quantum_count();
    CHECK(qc == 2);
    for (uint32_t q = 0; q < qc; ++q) {
        uint8_t image[SQUFS_QUANTUM_BYTES];
        CHECK(a.export_quantum(q, image) == 0);
        BitmapQuantumV1 v{};
        std::memcpy(&v, image, sizeof(v));
        CHECK(validate_bitmap_quantum(v));
        CHECK(v.quantum_index == q);
        CHECK(b.import_quantum(q, image) == 0);
    }
    CHECK(b.used() == a.used());
    for (uint64_t e = 0; e < 70000; ++e) CHECK(b.get(e) == a.get(e));
    std::cout << "ok: quantum export/import roundtrip across a two-quantum bitmap ("
              << a.used() << " extents tracked)\n";

    // Corrupted image must be rejected with -EIO on import.
    uint8_t bad[SQUFS_QUANTUM_BYTES];
    CHECK(a.export_quantum(0, bad) == 0);
    bad[SQUFS_BM_HEADER_BYTES + 10] ^= 0xff; // payload bit flip
    Bitmap c;
    CHECK(c.reset(70000) == 0);
    CHECK(c.import_quantum(0, bad) == -EIO);

    uint8_t badhdr[SQUFS_QUANTUM_BYTES];
    CHECK(a.export_quantum(1, badhdr) == 0);
    BitmapQuantumV1 v{};
    std::memcpy(&v, badhdr, sizeof(v));
    v.used_bits ^= 1; // header tamper breaks the quantum checksum
    std::memcpy(badhdr, &v, sizeof(v));
    CHECK(c.import_quantum(1, badhdr) == -EIO);
    std::cout << "ok: payload and header corruption detected on import (-EIO)\n";
}

static void test_used_bits_accounting() {
    Bitmap bm;
    CHECK(bm.reset(64512) == 0); // exactly one quantum of capacity
    for (int i = 0; i < 64512; ++i) {
        uint64_t idx = 0;
        CHECK(bm.alloc(idx) == 0);
    }
    uint8_t image[SQUFS_QUANTUM_BYTES];
    CHECK(bm.export_quantum(0, image) == 0);
    BitmapQuantumV1 v{};
    std::memcpy(&v, image, sizeof(v));
    CHECK(validate_bitmap_quantum(v));
    CHECK(v.used_bits == 64512);
    std::cout << "ok: used_bits accounting exact at full single-quantum capacity\n";
}

int main() {
    test_basic_alloc_free();
    test_quantum_roundtrip();
    test_used_bits_accounting();
    std::cout << "test_bitmap: ALL PASS\n";
    return 0;
}
