// SPDX-License-Identifier: GPL-3.0
// Regression 1.0.2 (EVO-TASK-D2-ROOTCAUSE): raw WAL data extents must be
// visible to the Fs allocator. `squfs write` journals data extents through
// WalEngine directly and never marks them in the Fs bitmap, so after a remount
// Fs::snapshot_create used to place the snapshot payload run onto live user
// data; the next raw write epoch then overwrote the s1 manifest (QNXSNP01) and
// every snapshot operation failed with -EIO (5/5 deterministic on 1.0.1).
// This test replays the CLI chain through real remounts — raw write span ->
// remount -> s1 -> rewrite span -> remount -> s2 -> remount -> chain walk —
// and pins the fixed behaviour: the payload run never overlaps the raw span,
// the s1 manifest magic survives the second epoch, and the chain serves both
// snapshots. On unfixed code it fails at the first payload-overlap CHECK.
#include "squfs_fs.h"
#include "squfs_snap.h"
#include "squfs_wal.h"
#include "test_util.h"
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using namespace squfs;

namespace {

constexpr uint64_t kRawExtents = 6; // 384 KiB user span, mirrors the CLI repro

// Absolute offset of the first QNXSNP01 manifest magic at or after `from`,
// or 0 when absent.
uint64_t find_manifest_magic(Image& img, uint64_t from) {
    uint8_t head[8];
    for (uint64_t off = from; off + sizeof(head) <= img.info().sb.total_bytes;
         off += SQUFS_QUANTUM_BYTES) {
        if (img.read_at(off, head, sizeof(head)) != 0) return 0;
        if (std::memcmp(head, SQUFS_SNAP_MANIFEST_MAGIC, sizeof(head)) == 0) return off;
    }
    return 0;
}

struct Session {
    Image img;
    WalEngine wal;
    Fs fs;
    explicit Session(const std::string& path) : wal(img), fs(img, wal) {
        std::string err;
        CHECK(img.open_rw(path, err) == 0);
        CHECK(fs.mount() == 0);
    }
};

void raw_write_span(WalEngine& wal, uint64_t data_off, uint32_t seed) {
    uint8_t ext[SQUFS_EXTENT_BYTES];
    for (uint64_t i = 0; i < kRawExtents; ++i) {
        fill_pattern(ext, sizeof(ext), seed + static_cast<uint32_t>(i));
        CHECK(wal.write_extent(data_off + i * SQUFS_EXTENT_BYTES, ext, 0xff) == 0);
    }
    CHECK(wal.sync() == 0);
}

} // namespace

int main() {
    std::string dir = make_temp_dir("snapd2");
    std::string path = dir + "/d2.img";
    std::string err;
    CHECK(Image::create(path, 8 * 1024 * 1024, "snap-d2", err) == 0);

    uint64_t data_off = 0;
    uint64_t raw_off = 0;
    uint64_t man1 = 0;

    // Session A: epoch 1 — raw user span at data extents 1..kRawExtents
    // (exactly what repeated `squfs write` does; extent 0 is the root dir).
    {
        Session s(path);
        data_off = s.img.info().sb.data_offset;
        raw_off = data_off + SQUFS_EXTENT_BYTES;
        raw_write_span(s.wal, raw_off, 0xD201);
    }

    // Session B: remount (replay applies epoch 1) -> s1 must not land on the
    // raw span; epoch 2 rewrites the same span with fresh data.
    {
        Session s(path);
        CHECK(s.fs.snapshot_create("s1") == 0);
        man1 = find_manifest_magic(s.img, data_off);
        CHECK(man1 != 0);
        if (man1 < raw_off + kRawExtents * SQUFS_EXTENT_BYTES) {
            std::fprintf(stderr,
                         "FAIL: s1 manifest at byte %llu inside the raw user span [%llu, %llu)\n"
                         " -> snapshot payload recycled live data extents (D2 root cause)\n",
                         static_cast<unsigned long long>(man1),
                         static_cast<unsigned long long>(raw_off),
                         static_cast<unsigned long long>(raw_off + kRawExtents * SQUFS_EXTENT_BYTES));
            return 1;
        }
        raw_write_span(s.wal, raw_off, 0xD241);
    }

    // Session C: remount (replay applies epoch 2) -> the s1 manifest magic
    // must have survived the second epoch; s2 creation must walk the chain.
    {
        Session s(path);
        uint8_t magic[8];
        CHECK(s.img.read_at(man1, magic, sizeof(magic)) == 0);
        if (std::memcmp(magic, SQUFS_SNAP_MANIFEST_MAGIC, sizeof(magic)) != 0) {
            std::fprintf(stderr,
                         "FAIL: s1 manifest magic clobbered by the second write epoch at byte %llu\n",
                         static_cast<unsigned long long>(man1));
            return 1;
        }
        CHECK(s.fs.snapshot_create("s2") == 0);
    }

    // Session D: remount -> chain serves both snapshots, views open, and the
    // user still reads back the latest epoch's bytes.
    {
        Session s(path);
        uint8_t magic[8];
        CHECK(s.img.read_at(man1, magic, sizeof(magic)) == 0);
        CHECK(std::memcmp(magic, SQUFS_SNAP_MANIFEST_MAGIC, sizeof(magic)) == 0);

        SnapAnchorV1 anchor{};
        CHECK(snap_anchor_load(s.img, anchor) == 0);
        std::vector<SnapRef> chain;
        CHECK(snap_chain_list(s.img, anchor, chain) == 0);
        CHECK(chain.size() == 2);
        CHECK(chain[0].name == "s2");
        CHECK(chain[1].name == "s1");

        SnapshotView v1;
        CHECK(v1.open(s.img, "s1") == 0);
        SnapshotView v2;
        CHECK(v2.open(s.img, "s2") == 0);

        uint8_t q[SQUFS_QUANTUM_BYTES];
        uint8_t want[SQUFS_QUANTUM_BYTES];
        CHECK(s.wal.read_quantum(raw_off, q) == 0);
        fill_pattern(want, sizeof(want), 0xD241); // epoch 2, extent 1, quantum 0
        CHECK(std::memcmp(q, want, sizeof(q)) == 0);
    }

    std::cout << "ok: snapshot payload never overlaps raw WAL data extents\n"
                 "ok: s1 manifest magic (QNXSNP01) survives the second write epoch after remount\n"
                 "ok: chain walk serves s1+s2 after remount, snapshot views open, latest data intact\n"
                 "TEST-SNAP-DATA-EXTENT: ALL PASS"
              << std::endl;
    remove_tree(dir);
    return 0;
}
