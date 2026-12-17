// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-06 (вердикт Повелителя): snapshot/rollback ПО ВРЕМЯ CAS GC.
//   Phase 1 — pin vs sweep-гонка: a GC driver thread hammers the store
//     (gc_reset_marks / gc_restart / gc_sweep cycles, sweep fault aborts)
//     while a reader thread continuously opens SnapshotViews and verifies
//     their trees: pinned payload entries must survive every sweep and every
//     read must match the captured consistency point.
//   Phase 2 — rollback under an active GC: snapshot_rollback (which unpins the
//     truncated snapshots' payload addresses via CasStore::snapshot_unpin)
//     runs concurrently with sweeps; the rollback stays idempotent
//     (byte-identical image on repeat) and afterwards a full mark-less sweep
//     reclaims exactly the unpinned entries — the surviving set equals the
//     distinct payload digests of the remaining snapshots (dedup-exact).
// Assertions hold for every thread interleaving: the GC thread never touches
// the image or the chain, the writer thread (main) is joined before readers.
#include "squfs_fs.h"
#include "squfs_snap.h"
#include "squfs_cas.h"
#include "squfs_verify.h"
#include "test_util.h"
#include <atomic>
#include <chrono>
#include <functional>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <vector>

using namespace squfs;

namespace {

std::set<std::string> dump_view(SnapshotView& view) {
    std::set<std::string> out;
    std::function<void(const std::string&, uint32_t)> walk =
        [&](const std::string& path, uint32_t depth) {
            std::vector<DirEntryView> entries;
            if (view.ls(path, entries) != 0) return;
            for (const DirEntryView& e : entries) {
                const std::string p = path == "/" ? "/" + e.name : path + "/" + e.name;
                InodeV1 st{};
                if (view.stat(p, st) != 0) continue;
                out.insert(p + "|" + std::to_string(e.flags) + "|" +
                           std::to_string(st.size));
                if ((e.flags & SQUFS_ENT_F_DIR) != 0 && depth < 8)
                    walk(p, depth + 1);
            }
        };
    walk("/", 0);
    return out;
}

std::set<std::string> dump_fs_tree(Fs& fs) {
    std::set<std::string> out;
    std::function<void(const std::string&, uint32_t)> walk =
        [&](const std::string& path, uint32_t depth) {
            std::vector<DirEntryView> entries;
            if (fs.ls(path, entries) != 0) return;
            for (const DirEntryView& e : entries) {
                const std::string p = path == "/" ? "/" + e.name : path + "/" + e.name;
                InodeV1 st{};
                if (fs.stat(p, st) != 0) continue;
                out.insert(p + "|" + std::to_string(e.flags) + "|" +
                           std::to_string(st.size));
                if ((e.flags & SQUFS_ENT_F_DIR) != 0 && depth < 8)
                    walk(p, depth + 1);
            }
        };
    walk("/", 0);
    return out;
}

// Distinct payload digests of the surviving snapshots, counted in a fresh
// store (dedup-exact): what a full sweep must leave behind.
size_t survivors_digest_count(Image& img, const std::vector<std::string>& names) {
    CasStore fresh;
    std::vector<uint8_t> q(SQUFS_QUANTUM_BYTES);
    for (const auto& s : names) {
        SnapAnchorV1 anchor{};
        CHECK(snap_anchor_load(img, anchor) == 0);
        SnapRef ref;
        CHECK(snap_chain_find(img, anchor, s, ref) == 0);
        std::vector<uint8_t> mimage;
        CHECK(snap_manifest_load(img, ref.qidx, mimage) == 0);
        const SnapManifestV1* man = snap_manifest_ptr(mimage);
        for (uint32_t i = 0; i < man->payload_quanta; ++i) {
            CHECK(img.read_at(snap_payload_abs(img.info().sb.data_offset,
                                               man->payload_extent0, i),
                              q.data(), SQUFS_QUANTUM_BYTES) == 0);
            CasAddr a{};
            CHECK(fresh.put(q.data(), SQUFS_QUANTUM_BYTES, a));
        }
    }
    return fresh.entry_count();
}

int test_pin_vs_sweep_race() {
    std::string dir = make_temp_dir("snapgc");
    std::string path = dir + "/g.img";
    std::string err;
    CHECK(Image::create(path, 16 * 1024 * 1024, "snap-gc", err, 512) == 0);

    CasStore cas;
    std::map<std::string, std::set<std::string>> want_trees;
    {
        Image img;
        CHECK(img.open_rw(path, err) == 0);
        WalEngine wal(img);
        Fs fs(img, wal);
        CHECK(fs.mount() == 0);
        CHECK(fs.mkdir("/data", 0755) == 0);
        for (int i = 0; i < 4; ++i) {
            const std::string f = "/data/f" + std::to_string(i);
            CHECK(fs.create(f, 0644) == 0);
            CHECK(fs.truncate(f, 8192u * static_cast<uint32_t>(i + 1)) == 0);
            const std::string snap = "s" + std::to_string(i + 1);
            CHECK(fs.snapshot_create(snap, &cas) == 0);
            want_trees[snap] = dump_fs_tree(fs);
        }
        img.close();
    }
    const size_t pinned_entries = cas.entry_count();
    CHECK(pinned_entries > 0);

    // Phase 1: GC driver vs snapshot reader.
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> sweeps{0};
    std::atomic<int> sweep_faults{0};
    cas.set_sweep_fault_hook([&](uint64_t) {
        ++sweep_faults;
        return sweep_faults.load() % 7 == 3; // abort some sweeps mid-way
    });
    std::thread gc_thread([&]() {
        while (!stop.load()) {
            cas.gc_reset_marks();
            if (sweeps.load() % 5 == 4) cas.gc_restart();
            cas.gc_sweep();
            ++sweeps;
        }
    });

    std::atomic<uint64_t> reads{0};
    std::thread reader_thread([&]() {
        Image rimg;
        std::string rerr;
        CHECK(rimg.open_ro(path, rerr) == 0);
        while (!stop.load()) {
            for (const auto& kv : want_trees) {
                SnapshotView view;
                if (view.open(rimg, kv.first) != 0) continue; // retry next round
                const std::set<std::string> got = dump_view(view);
                if (got != kv.second) {
                    std::fprintf(stderr, "pin-vs-sweep: view %s diverged under GC\n",
                                 kv.first.c_str());
                    std::exit(1);
                }
                ++reads;
            }
        }
        rimg.close();
    });

    // Let the race run, then stop both threads.
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    stop.store(true);
    gc_thread.join();
    reader_thread.join();
    CHECK(reads.load() > 0);
    CHECK(sweeps.load() > 0);
    cas.set_sweep_fault_hook(nullptr);

    // Every payload entry was pinned: sweeps must not have reclaimed anything.
    CHECK(cas.entry_count() == pinned_entries);
    // And the store is still usable (pins intact).
    cas.gc_reset_marks();
    CHECK(cas.gc_sweep() == 0);
    CHECK(cas.entry_count() == pinned_entries);

    // Phase 2: rollback to s2 while the GC is actively sweeping.
    std::atomic<bool> gc2_stop{false};
    std::atomic<uint64_t> sweeps2{0};
    std::thread gc2_thread([&]() {
        while (!gc2_stop.load()) {
            cas.gc_reset_marks();
            cas.gc_sweep();
            ++sweeps2;
        }
    });

    Image img;
    CHECK(img.open_rw(path, err) == 0);
    WalEngine wal(img);
    Fs fs(img, wal);
    CHECK(fs.mount() == 0);

    CHECK(fs.snapshot_rollback("s2", &cas) == 0);
    const std::string h1 = file_streebog512(path);
    // Repeated rollback under the same active GC: byte-identical image.
    CHECK(fs.snapshot_rollback("s2", &cas) == 0);
    const std::string h2 = file_streebog512(path);
    CHECK(h1 == h2);
    CHECK(fs.check() == 0);
    CHECK(dump_fs_tree(fs) == want_trees["s2"]);

    gc2_stop.store(true);
    gc2_thread.join();
    CHECK(sweeps2.load() > 0);

    // Truncated snapshots are gone from the chain; the survivors read fine.
    std::vector<SnapInfo> list;
    CHECK(fs.snapshot_list(list) == 0);
    CHECK(list.size() == 2);
    CHECK(list[0].name == "s2" && list[1].name == "s1");
    for (const auto& s : list) {
        SnapshotView view;
        CHECK(view.open(img, s.name) == 0);
        CHECK(dump_view(view) == want_trees[s.name]);
    }

    // Final sweep reclaims exactly the unpinned entries: the survivors are the
    // distinct payload digests of s1 + s2 (dedup-exact against a fresh store).
    const size_t expect_remaining = survivors_digest_count(img, {"s1", "s2"});
    cas.gc_reset_marks();
    cas.gc_sweep();
    CHECK(cas.entry_count() == expect_remaining);

    VerifyReport rep{};
    CHECK(verify_image_ro(path, rep) == 0);
    CHECK(rep.ok && rep.meta_errors == 0);

    img.close();
    remove_tree(dir);
    std::cout << "ok: pin-vs-sweep race (reads=" << reads.load()
              << " sweeps=" << sweeps.load() + sweeps2.load()
              << ", pinned survive; survivors dedup-exact)\n";
    return 0;
}

} // namespace

int main() {
    test_pin_vs_sweep_race();
    std::cout << "test_snap_gc: ALL PASS\n";
    return 0;
}
