// SPDX-License-Identifier: GPL-3.0
// test_backends — SQUFS target-layer storage backends (Stage 3, task d):
// the IBackend matrix over emulated media, no root and no real devices.
//   * file      — posix file: byte-exact I/O, flush, hole-punch trim;
//   * block     — blkdev contract over a regular-file loop emulation
//                 (aligned 512-byte transfers, O_DIRECT optional with a
//                 visible buffered fallback when the fs refuses);
//   * tape-stub — sequential LTO-style medium: append-only record versions,
//                 reads position through the on-medium index (LOCATE),
//                 trim invalidates, index rebuilds across reopens.
#include "squfs_backend.h"
#include "test_util.h"

#include <cerrno>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using namespace squfs;

namespace {

std::vector<uint8_t> pattern(size_t len, uint32_t seed) {
    std::vector<uint8_t> buf(len);
    fill_pattern(buf.data(), buf.size(), seed);
    return buf;
}

void test_file_backend(const std::string& dir) {
    std::string err;
    const std::string path = dir + "/file.img";
    // direct=true must either get O_DIRECT or fall back visibly
    auto b = make_file_backend(path, true, &err);
    CHECK(b != nullptr);
    std::cout << "ok: file backend (" << b->name() << ")\n";

    auto gold = pattern(200000, 0xF11E);
    CHECK(b->pwrite(0, gold.data(), gold.size()) == (ssize_t)gold.size());
    CHECK(b->pwrite(300000, gold.data(), 65536) == 65536);   // sparse tail
    CHECK(b->flush() == 0);
    // under O_DIRECT the size rounds up to the block (read-modify-write edges)
    CHECK(b->size() >= 300000 + 65536);

    std::vector<uint8_t> got(200000);
    CHECK(b->pread(0, got.data(), got.size()) == (ssize_t)got.size());
    CHECK(got == gold);
    CHECK(b->pread(200000, got.data(), 100000) == 100000);   // sparse middle: zeros
    bool all_zero = true;
    for (int i = 0; i < 100000; ++i) all_zero &= (got[i] == 0);
    CHECK(all_zero);

    // trim: punch a hole inside the written range
    int trc = b->trim(65536, 65536);
    if (trc == 0) {
        CHECK(b->pread(65536, got.data(), 65536) == 65536);
        bool zeroed = true;
        for (int i = 0; i < 65536; ++i) zeroed &= (got[i] == 0);
        CHECK(zeroed);
        // untouched head survives
        CHECK(b->pread(0, got.data(), 65536) == 65536);
        CHECK(std::memcmp(got.data(), gold.data(), 65536) == 0);
        std::cout << "ok: file trim punches a hole, surrounding data intact\n";
    } else {
        CHECK(trc == -EOPNOTSUPP);   // fs without punch-hole support: explicit refusal
        std::cout << "ok: file trim refused with -EOPNOTSUPP (fs lacks punch-hole)\n";
    }

    // unknown path component -> factory error, no backend
    auto bad = make_file_backend("/nonexistent-dir-qnex/x.img", false, &err);
    CHECK(bad == nullptr && !err.empty());
    std::cout << "ok: file backend factory error path\n";
}

void test_block_backend(const std::string& dir) {
    std::string err;
    const std::string path = dir + "/block-loop.img";
    // loop emulation: plain file pre-sized by the factory to 8 MiB
    auto b = make_block_backend(path, true, &err);
    CHECK(b != nullptr);
    std::cout << "ok: block backend (" << b->name() << ") over file emulation, size=" << b->size() << "\n";

    // blkdev contract: 512-aligned transfers
    auto gold = pattern(128 * 1024, 0xB10C);
    CHECK(b->pwrite(512, gold.data(), gold.size()) == (ssize_t)gold.size());
    CHECK(b->pwrite(1024 * 1024, gold.data(), 4096) == 4096);
    CHECK(b->flush() == 0);
    std::vector<uint8_t> got(128 * 1024);
    CHECK(b->pread(512, got.data(), got.size()) == (ssize_t)got.size());
    CHECK(got == gold);
    CHECK(b->pread(1024 * 1024, got.data(), 4096) == 4096);
    CHECK(std::memcmp(got.data(), gold.data(), 4096) == 0);

    // trim: BLKDISCARD on a file emulation falls through to punch-hole (or refuses loudly)
    int trc = b->trim(512, 65536);
    CHECK(trc == 0 || trc == -EOPNOTSUPP);
    if (trc == 0) {
        CHECK(b->pread(512, got.data(), 65536) == 65536);
        bool zeroed = true;
        for (int i = 0; i < 65536; ++i) zeroed &= (got[i] == 0);
        CHECK(zeroed);
        std::cout << "ok: block trim (discard/punch) zeroes the range\n";
    } else {
        std::cout << "ok: block trim refused with -EOPNOTSUPP (emulation fs)\n";
    }

    // size reported via device geometry (regular file -> fstat path)
    CHECK(b->size() >= 8 * 1024 * 1024 || b->size() >= 1024 * 1024 + 4096);
    b.reset();

    // negatives: path that cannot be created (missing parent), non-device path
    CHECK(make_block_backend("/nonexistent-dir-qnex/dev", false, &err) == nullptr);
    CHECK(make_block_backend(dir, false, &err) == nullptr);   // directory
    std::cout << "ok: block backend negatives (missing device, non-device path)\n";
}

void test_tape_stub_backend(const std::string& dir) {
    std::string err;
    const std::string path = dir + "/lto-medium.bin";
    auto b = make_tape_stub_backend(path, &err);
    CHECK(b != nullptr);
    CHECK(std::string(b->name()) == "tape-stub");

    // sequential appends: three records in write order
    auto r0 = pattern(4096, 0x7A00);
    auto r1 = pattern(8192, 0x7A01);
    auto r2 = pattern(4096, 0x7A02);
    const uint64_t sz0 = b->size();
    CHECK(b->pwrite(0, r0.data(), r0.size()) == (ssize_t)r0.size());   // record idx 0
    CHECK(b->pwrite(1, r1.data(), r1.size()) == (ssize_t)r1.size());   // record idx 1
    CHECK(b->pwrite(2, r2.data(), r2.size()) == (ssize_t)r2.size());   // record idx 2
    CHECK(b->size() > sz0);
    CHECK(b->flush() == 0);

    // reads position through the index (LOCATE), byte-exact
    std::vector<uint8_t> got(12288);
    CHECK(b->pread(0, got.data(), r0.size()) == (ssize_t)r0.size());
    CHECK(std::memcmp(got.data(), r0.data(), r0.size()) == 0);
    CHECK(b->pread(1, got.data(), r1.size()) == (ssize_t)r1.size());
    CHECK(std::memcmp(got.data(), r1.data(), r1.size()) == 0);
    CHECK(b->pread(2, got.data(), r2.size()) == (ssize_t)r2.size());
    CHECK(std::memcmp(got.data(), r2.data(), r2.size()) == 0);
    CHECK(b->pread(99, got.data(), 4096) == -ENODATA);   // never written

    // overwrite = new append at the current position, index re-points
    const uint64_t before = b->size();
    auto r1b = pattern(12288, 0x7A10);
    CHECK(b->pwrite(1, r1b.data(), r1b.size()) == (ssize_t)r1b.size());
    CHECK(b->size() > before);                            // medium grew, old bytes orphaned
    CHECK(b->pread(1, got.data(), r1b.size()) == (ssize_t)r1b.size());
    CHECK(std::memcmp(got.data(), r1b.data(), r1b.size()) == 0);
    // other records unaffected by the re-append
    CHECK(b->pread(0, got.data(), r0.size()) == (ssize_t)r0.size());
    CHECK(std::memcmp(got.data(), r0.data(), r0.size()) == 0);

    // trim invalidates the record (erase-without-rewind)
    CHECK(b->trim(2, r2.size()) == 0);
    CHECK(b->pread(2, got.data(), r2.size()) == -ENODATA);
    CHECK(b->pread(1, got.data(), r1b.size()) == (ssize_t)r1b.size());   // neighbours fine

    // reopen: the positioning index rebuilds by scanning the medium
    b.reset();
    auto b2 = make_tape_stub_backend(path, &err);
    CHECK(b2 != nullptr);
    CHECK(b2->pread(0, got.data(), r0.size()) == (ssize_t)r0.size());
    CHECK(std::memcmp(got.data(), r0.data(), r0.size()) == 0);
    CHECK(b2->pread(1, got.data(), r1b.size()) == (ssize_t)r1b.size());
    CHECK(std::memcmp(got.data(), r1b.data(), r1b.size()) == 0);
    CHECK(b2->pread(2, got.data(), r2.size()) == -ENODATA);   // trim survived reopen
    // writing after reopen continues at the medium end
    auto r3 = pattern(2048, 0x7A03);
    CHECK(b2->pwrite(3, r3.data(), r3.size()) == (ssize_t)r3.size());
    CHECK(b2->pread(3, got.data(), r3.size()) == (ssize_t)r3.size());
    CHECK(std::memcmp(got.data(), r3.data(), r3.size()) == 0);
    std::cout << "ok: tape-stub sequential medium: append, locate-read, re-append, trim, reopen scan\n";
}

} // namespace

int main() {
    const std::string dir = make_temp_dir("backends");
    test_file_backend(dir);
    test_block_backend(dir);
    test_tape_stub_backend(dir);
    remove_tree(dir);
    std::cout << "TEST-BACKENDS-SUMMARY: ALL PASS\n";
    return 0;
}
