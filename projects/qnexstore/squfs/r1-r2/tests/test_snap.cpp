// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-06: snapshot/rollback functional coverage (ADR-116).
// Proves: consistency-point capture of the metadata (bitmap + inode table +
// written directory quanta), read-only SnapshotView over older state (list +
// file bytes), chain listing newest-first, rollback restore + chain cut +
// WAL erase, rollback idempotence (byte-identical image), explicit-only
// removal with extent release, error mapping, and CAS snapshot_pin reuse
// (put + pin survives GC; rm + unpin lets GC reclaim).
#include "squfs_fs.h"
#include "squfs_snap.h"
#include "squfs_cas.h"
#include "squfs_verify.h"
#include "test_util.h"
#include <iostream>
#include <set>
#include <string>
#include <sys/stat.h>
#include <vector>

using namespace squfs;

namespace {

std::string canon_path(const std::string& dir, const std::string& name) {
    return dir == "/" ? "/" + name : dir + "/" + name;
}

void dump_fs(Fs& fs, const std::string& path, std::set<std::string>& out, uint32_t depth = 0) {
    std::vector<DirEntryView> entries;
    if (fs.ls(path, entries) != 0) return;
    for (const DirEntryView& e : entries) {
        const std::string p = canon_path(path, e.name);
        InodeV1 st{};
        if (fs.stat(p, st) != 0) continue;
        out.insert(p + "|flags=" + std::to_string(e.flags) +
                   "|size=" + std::to_string(st.size) +
                   "|nlink=" + std::to_string(st.nlink));
        if ((e.flags & SQUFS_ENT_F_DIR) != 0 && depth < 8)
            dump_fs(fs, p, out, depth + 1);
    }
}

void dump_view(SnapshotView& view, const std::string& path, std::set<std::string>& out,
               uint32_t depth = 0) {
    std::vector<DirEntryView> entries;
    if (view.ls(path, entries) != 0) return;
    for (const DirEntryView& e : entries) {
        const std::string p = canon_path(path, e.name);
        InodeV1 st{};
        if (view.stat(p, st) != 0) continue;
        out.insert(p + "|flags=" + std::to_string(e.flags) +
                   "|size=" + std::to_string(st.size) +
                   "|nlink=" + std::to_string(st.nlink));
        if ((e.flags & SQUFS_ENT_F_DIR) != 0 && depth < 8)
            dump_view(view, p, out, depth + 1);
    }
}

void expect_tree(Fs& fs, const std::set<std::string>& want, const char* what) {
    std::set<std::string> got;
    dump_fs(fs, "/", got);
    if (got != want) {
        std::fprintf(stderr, "tree mismatch (%s):\n-- want --\n", what);
        for (const auto& s : want) std::fprintf(stderr, "  %s\n", s.c_str());
        std::fprintf(stderr, "-- got --\n");
        for (const auto& s : got) std::fprintf(stderr, "  %s\n", s.c_str());
        std::exit(1);
    }
}

void expect_view_tree(Image& img, const std::string& snap, const std::set<std::string>& want,
                      const char* what) {
    SnapshotView view;
    const int vrc = view.open(img, snap);
    if (vrc != 0) {
        std::fprintf(stderr, "view open failed (%s): %s rc=%d\n", what, snap.c_str(), vrc);
        std::exit(1);
    }
    std::set<std::string> got;
    dump_view(view, "/", got);
    if (got != want) {
        std::fprintf(stderr, "view tree mismatch (%s):\n-- want --\n", what);
        for (const auto& s : want) std::fprintf(stderr, "  %s\n", s.c_str());
        std::fprintf(stderr, "-- got --\n");
        for (const auto& s : got) std::fprintf(stderr, "  %s\n", s.c_str());
        std::exit(1);
    }
}

int test_core() {
    std::string dir = make_temp_dir("snapfn");
    std::string path = dir + "/s.img";
    std::string err;
    CHECK(Image::create(path, 16 * 1024 * 1024, "snap-fn", err, 512) == 0);

    Image img;
    CHECK(img.open_rw(path, err) == 0);
    WalEngine wal(img);
    Fs fs(img, wal);
    CHECK(fs.mount() == 0);

    // Tree A: directories, files, a hard link, allocated extents.
    CHECK(fs.mkdir("/a", 0755) == 0);
    CHECK(fs.mkdir("/a/b", 0755) == 0);
    CHECK(fs.mkdir("/c", 0755) == 0);
    CHECK(fs.create("/a/f1", 0644) == 0);
    CHECK(fs.create("/a/f2", 0644) == 0);
    CHECK(fs.create("/c/f3", 0644) == 0);
    CHECK(fs.link("/a/f1", "/a/hard") == 0);
    CHECK(fs.truncate("/a/f2", 65536) == 0);
    CHECK(fs.truncate("/c/f3", 131072) == 0);
    // File bytes live in shared data extents: rev1 has no file write path, the
    // snapshot pins the namespace metadata (bitmap/inode/directories), and
    // file data protection on the CAS tier is the pin contract exercised in
    // test_cas_pin. The view reads shared extents, so the original pattern is
    // served as long as the extent is untouched.
    InodeV1 f2{};
    CHECK(fs.stat("/a/f2", f2) == 0);
    std::vector<uint8_t> pattern(SQUFS_EXTENT_BYTES);
    fill_pattern(pattern.data(), pattern.size(), 0xC0FFEE);
    const uint64_t data_off = fs.data_offset();
    pwrite_raw(path, data_off + static_cast<uint64_t>(f2.extents[0]) * SQUFS_EXTENT_BYTES,
               pattern.data(), pattern.size());
    std::set<std::string> treeA;
    dump_fs(fs, "/", treeA);
    CHECK(fs.snapshot_create("s1") == 0);

    // Tree B: namespace churn after the snapshot.
    CHECK(fs.create("/a/new", 0644) == 0);
    CHECK(fs.unlink("/a/f2") == 0);
    CHECK(fs.rename("/a/f1", "/a/f1r") == 0);
    CHECK(fs.mkdir("/d", 0755) == 0);
    CHECK(fs.truncate("/c/f3", 65536) == 0);
    CHECK(fs.link("/c/f3", "/c/f3h") == 0);
    std::set<std::string> treeB;
    dump_fs(fs, "/", treeB);
    CHECK(!treeB.empty());
    CHECK(fs.snapshot_create("s2") == 0);
    CHECK(fs.create("/e", 0644) == 0);
    std::set<std::string> treeC;
    dump_fs(fs, "/", treeC);

    // Listing: newest first, epochs increasing with creation order.
    std::vector<SnapInfo> list;
    CHECK(fs.snapshot_list(list) == 0);
    CHECK(list.size() == 2);
    CHECK(list[0].name == "s2" && list[1].name == "s1");
    CHECK(list[0].wal_epoch > list[1].wal_epoch);

    // Views: s1 == treeA, s2 == treeB; live == treeC.
    expect_view_tree(img, "s1", treeA, "s1 view");
    expect_view_tree(img, "s2", treeB, "s2 view");
    expect_tree(fs, treeC, "live before rollback");

    // The snapshot view reads the original file bytes from the shared extent.
    {
        SnapshotView view;
        CHECK(view.open(img, "s1") == 0);
        std::vector<uint8_t> buf(SQUFS_EXTENT_BYTES);
        CHECK(view.read("/a/f2", 0, buf) == 0);
        CHECK(buf == pattern);
    }

    // Duplicate name is refused.
    CHECK(fs.snapshot_create("s1") == -EEXIST);

    // Rollback to s1: live tree restored, chain truncated at s1, WAL erased.
    CHECK(fs.snapshot_rollback("s1") == 0);
    expect_tree(fs, treeA, "live after rollback");
    list.clear();
    CHECK(fs.snapshot_list(list) == 0);
    CHECK(list.size() == 1 && list[0].name == "s1");
    CHECK(fs.check() == 0);
    VerifyReport rep{};
    CHECK(verify_image_ro(path, rep) == 0);
    CHECK(rep.ok && rep.meta_errors == 0);
    // The WAL was erased (rollback resets the journal epoch).
    CHECK(rep.wal_committed_pending == 0 && rep.wal_prepared == 0);

    // Rollback of a missing name.
    CHECK(fs.snapshot_rollback("nope") == -ENOENT);

    // Idempotence: a repeated rollback yields a byte-identical image.
    const std::string h1 = file_streebog512(path);
    CHECK(fs.snapshot_rollback("s1") == 0);
    const std::string h2 = file_streebog512(path);
    CHECK(h1 == h2);
    expect_tree(fs, treeA, "live after repeated rollback");

    // The fs stays fully usable after a rollback.
    CHECK(fs.create("/post", 0644) == 0);
    std::set<std::string> treePost = treeA;
    treePost.insert("/post|flags=1|size=0|nlink=1");
    expect_tree(fs, treePost, "live after post-rollback create");
    CHECK(fs.snapshot_create("s3") == 0);
    expect_view_tree(img, "s3", treePost, "s3 view");
    expect_view_tree(img, "s1", treeA, "s1 view still valid");

    // Explicit removal releases the payload extents (bitmap usage drops).
    const uint64_t used_before = fs.bitmap().used();
    CHECK(fs.snapshot_rm("s3") == 0);
    const uint64_t used_after = fs.bitmap().used();
    CHECK(used_after < used_before);
    list.clear();
    CHECK(fs.snapshot_list(list) == 0);
    CHECK(list.size() == 1 && list[0].name == "s1");
    CHECK(fs.snapshot_rm("nope") == -ENOENT);
    CHECK(fs.check() == 0);

    // Deletion protection: namespace ops never remove snapshots (s1 survived
    // all creates/unlinks/renames/rollbacks above).
    CHECK(fs.unlink("/post") == 0);
    list.clear();
    CHECK(fs.snapshot_list(list) == 0);
    CHECK(list.size() == 1 && list[0].name == "s1");

    img.close();
    remove_tree(dir);
    std::cout << "ok: core snapshot/rollback semantics (views, epochs, idempotence, rm)\n";
    return 0;
}

int test_cas_pin() {
    std::string dir = make_temp_dir("snapcas");
    std::string path = dir + "/c.img";
    std::string err;
    CHECK(Image::create(path, 8 * 1024 * 1024, "snap-cas", err, 256) == 0);

    Image img;
    CHECK(img.open_rw(path, err) == 0);
    WalEngine wal(img);
    Fs fs(img, wal);
    CHECK(fs.mount() == 0);
    CHECK(fs.mkdir("/x", 0755) == 0);
    CHECK(fs.create("/x/f", 0644) == 0);
    CHECK(fs.truncate("/x/f", 8192) == 0);

    // Create with a CAS store: payload images are put()+snapshot_pin()'d
    // (ADR-113 reuse): a GC sweep must not reclaim them even though nothing
    // references them by refcount marks.
    CasStore cas;
    CHECK(fs.snapshot_create("cas1", &cas) == 0);
    CHECK(cas.entry_count() > 0);
    const size_t pinned = cas.entry_count();
    cas.gc_reset_marks();
    CHECK(cas.gc_sweep() == 0); // all entries pinned: nothing may be freed
    CHECK(cas.entry_count() == pinned);

    // View still serves the snapshot while entries are pinned.
    expect_view_tree(img, "cas1", [&]() {
        std::set<std::string> t;
        dump_fs(fs, "/", t);
        return t;
    }(), "cas snapshot view");

    // Removal unpins; an unmarked sweep then reclaims every payload entry.
    CHECK(fs.snapshot_rm("cas1", &cas) == 0);
    cas.gc_reset_marks();
    CHECK(cas.gc_sweep() == pinned);
    CHECK(cas.entry_count() == 0);

    img.close();
    remove_tree(dir);
    std::cout << "ok: CAS snapshot_pin/unpin reuse across GC sweeps\n";
    return 0;
}

} // namespace

int main() {
    test_core();
    test_cas_pin();
    std::cout << "test_snap: ALL PASS\n";
    return 0;
}
