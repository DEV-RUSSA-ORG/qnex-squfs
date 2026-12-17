// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-04: unit tests for the fixed-size inode table.
#include "squfs_inode.h"
#include "squfs_meta.h"
#include "test_util.h"
#include <cstring>
#include <iostream>
#include <sys/stat.h>

using namespace squfs;

static InodeV1 make_inode(uint32_t mode, uint64_t size) {
    InodeV1 ino{};
    ino.state = 1;
    ino.mode = mode;
    ino.uid = 1000;
    ino.gid = 100;
    ino.size = size;
    ino.atime = ino.mtime = ino.ctime = 1700000000;
    ino.nlink = 1;
    ino.extent_count = 2;
    ino.extents[0] = 7;
    ino.extents[1] = 42;
    seal_inode(ino);
    return ino;
}

static void test_alloc_release() {
    InodeTable t;
    CHECK(t.reset(70) == 0); // 70 slots -> 3 quanta (96 padded slots)
    CHECK(t.quantum_count() == 3);
    CHECK(t.used() == 0);
    CHECK(t.has_free());

    std::vector<uint32_t> slots;
    for (int i = 0; i < 69; ++i) { // slot 0 is never handed out
        uint32_t ino = 0;
        CHECK(t.alloc(ino) == 0);
        CHECK(ino == static_cast<uint32_t>(i + 1));
        slots.push_back(ino);
    }
    uint32_t extra = 0;
    CHECK(t.alloc(extra) == -ENOSPC);
    CHECK(!t.has_free());

    // Release every third inode and reallocate: first-fit reuses the lowest.
    for (size_t i = 0; i < slots.size(); i += 3) t.release(slots[i]);
    CHECK(t.used() == 69 - 23);
    uint32_t ino = 0;
    CHECK(t.alloc(ino) == 0);
    CHECK(ino == slots[0]);
    std::cout << "ok: alloc/release first-fit, table exhaustion returns -ENOSPC\n";
}

static void test_quantum_roundtrip() {
    InodeTable a;
    CHECK(a.reset(64) == 0);
    for (uint32_t i = 1; i <= 10; ++i) {
        uint32_t ino = 0;
        CHECK(a.alloc(ino) == 0);
        CHECK(ino == i);
        InodeV1* slot = a.get(i);
        *slot = make_inode(S_IFREG | 0644, i * 111);
        a.mark_dirty(i);
    }
    // Slot 1 doubles as the root directory in real volumes: reuse it here.
    InodeV1* root = a.get(SQUFS_INO_ROOT);
    *root = make_inode(S_IFDIR | 0755, 0);
    root->nlink = 3;
    a.mark_dirty(SQUFS_INO_ROOT);
    CHECK(a.used() == 10);

    InodeTable b;
    CHECK(b.reset(64) == 0);
    for (uint32_t q = 0; q < a.quantum_count(); ++q) {
        uint8_t image[SQUFS_QUANTUM_BYTES];
        CHECK(a.export_quantum(q, image) == 0);
        const InodeV1* recs = reinterpret_cast<const InodeV1*>(image);
        for (uint32_t s = 0; s < SQUFS_INODES_PER_QUANT; ++s)
            CHECK(validate_inode(recs[s]));
        CHECK(b.import_quantum(q, image) == 0);
    }
    CHECK(b.used() == a.used());
    for (uint32_t i = 2; i <= 10; ++i) {
        const InodeV1* got = b.get(i);
        CHECK(got && got->state == 1 && got->size == i * 111 && got->extents[1] == 42);
    }
    const InodeV1* r = b.get(SQUFS_INO_ROOT);
    CHECK(r && (r->mode & S_IFMT) == S_IFDIR && r->nlink == 3);
    std::cout << "ok: quantum export/import roundtrip preserves records and seals checksums\n";

    // Corruption: flip one byte inside a used record and re-import.
    uint8_t image[SQUFS_QUANTUM_BYTES];
    CHECK(a.export_quantum(0, image) == 0);
    image[SQUFS_INODE_BYTES * 5 + 64] ^= 0x01; // inside slot 5 (a used record)
    InodeTable c;
    CHECK(c.reset(64) == 0);
    CHECK(c.import_quantum(0, image) == -EIO);

    // Free slots must be all-zero: a non-zero free slot is corruption too.
    uint8_t image2[SQUFS_QUANTUM_BYTES]{};
    image2[SQUFS_INODE_BYTES * 20] = 1; // state=1 in a never-allocated slot, bad checksum
    CHECK(c.import_quantum(0, image2) == -EIO);
    std::cout << "ok: record corruption and forged free-slot state detected on import (-EIO)\n";
}

static void test_dirty_tracking() {
    InodeTable t;
    CHECK(t.reset(96) == 0); // exactly 3 quanta
    for (uint32_t i = 1; i <= 3; ++i) {
        uint32_t ino = 0;
        CHECK(t.alloc(ino) == 0);
    }
    CHECK(t.dirty().size() == 1); // slots 1..3 live in quantum 0
    uint32_t ino = 0;
    CHECK(t.alloc(ino) == 0);
    CHECK(ino == 4);
    t.get(40)->size = 9; // not marked yet
    t.mark_dirty(40);
    CHECK(t.dirty().count(1) == 1); // slot 40 lives in quantum 1
    t.clear_dirty();
    CHECK(t.dirty().empty());
    std::cout << "ok: dirty quantum tracking groups slots by their quantum\n";
}

int main() {
    test_alloc_release();
    test_quantum_roundtrip();
    test_dirty_tracking();
    std::cout << "test_inode: ALL PASS\n";
    return 0;
}
