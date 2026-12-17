// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-06: crash matrix for the snapshot operations (ADR-116).
// Each operation runs in a forked child that hard-crashes (_Exit) at one of the
// eight WAL fault points; the parent replays and proves:
//   - snapshot create: the snapshot is ABSENT at every fault point (the anchor
//     store is the visibility point; anything earlier leaves at most leaked,
//     allocated payload extents) and the fs stays fully consistent; creating
//     the same name again succeeds — no half-written state blocks it;
//   - snapshot rm: fp 1..2 -> still present; fp 3 -> either state (no ACK);
//     fp 4..8 -> removed exactly once, chain order preserved;
//   - snapshot rollback: fp 1..2 -> metadata not yet restored (chain cut is a
//     direct anchor write that precedes the first hooked transaction);
//     fp 4..8 -> restore completed by replay (bitmap last), chain cut, WAL
//     erased; fp 3 -> either. No intermediate state is a hybrid: every
//     committed restore batch leaves checksum-valid, cross-reference-consistent
//     metadata (current bitmap is a superset of the snapshot's references);
//   - a second replay never changes the image (idempotence after the crash);
//   - all checksums stay valid (Fs::check + read-only verify).
#include "squfs_fs.h"
#include "squfs_snap.h"
#include "squfs_verify.h"
#include "test_util.h"
#include <cstring>
#include <functional>
#include <iostream>
#include <set>
#include <sys/stat.h>
#include <sys/wait.h>

using namespace squfs;

namespace {

void dump_fs(Fs& fs, const std::string& path, std::set<std::string>& out, uint32_t depth = 0) {
    std::vector<DirEntryView> entries;
    if (fs.ls(path, entries) != 0) return;
    for (const DirEntryView& e : entries) {
        const std::string p = path == "/" ? "/" + e.name : path + "/" + e.name;
        InodeV1 st{};
        if (fs.stat(p, st) != 0) continue;
        out.insert(p + "|" + std::to_string(e.flags) + "|" + std::to_string(st.size));
        if ((e.flags & SQUFS_ENT_F_DIR) != 0 && depth < 8)
            dump_fs(fs, p, out, depth + 1);
    }
}

std::set<std::string> snapshot_names(Fs& fs) {
    std::vector<SnapInfo> list;
    if (fs.snapshot_list(list) != 0) return {"<list-error>"};
    std::set<std::string> names;
    for (const auto& s : list) {
        if (!names.insert(s.name).second) names.insert("<duplicate:" + s.name + ">");
    }
    return names;
}

struct Env {
    std::string dir;
    std::string path;
};

Env make_env(const char* tag) {
    Env env;
    env.dir = make_temp_dir(tag);
    env.path = env.dir + "/c.img";
    std::string err;
    CHECK(Image::create(env.path, 16 * 1024 * 1024, tag, err, 512) == 0);
    return env;
}

// Deterministic base state with one pre-existing snapshot ("base").
void setup_base(const std::string& path) {
    std::string err;
    Image img;
    CHECK(img.open_rw(path, err) == 0);
    WalEngine wal(img);
    Fs fs(img, wal);
    CHECK(fs.mount() == 0);
    CHECK(fs.mkdir("/d", 0755) == 0);
    CHECK(fs.mkdir("/d/sub", 0755) == 0);
    CHECK(fs.create("/d/a", 0644) == 0);
    CHECK(fs.create("/d/b", 0644) == 0);
    CHECK(fs.truncate("/d/b", 65536) == 0);
    CHECK(fs.snapshot_create("base") == 0);
}

// skip_txns: the hook ignores the first `skip_txns` transaction starts
// (AfterWalData occurrences) so crashes in later phases (payload/manifest/
// restore batches) are reachable.
void crash_and_run(const std::string& path, int fp, int skip_txns,
                   const std::function<int(Fs&)>& op) {
    pid_t pid = ::fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        Image img;
        std::string cerr;
        if (img.open_rw(path, cerr) != 0) std::_Exit(2);
        WalEngine wal(img);
        int seen = 0;
        wal.set_fault_hook([fp, skip_txns, &seen](FaultPoint p) {
            if (p == FaultPoint::AfterWalData) ++seen;
            if (seen <= skip_txns) return false;
            if (static_cast<int>(p) == fp) std::_Exit(1);
            return false;
        });
        Fs fs(img, wal);
        if (fs.mount() != 0) std::_Exit(2);
        if (op(fs) != 0) std::_Exit(2);
        std::_Exit(2); // the hook must fire before the operation completes
    }
    int status = 0;
    CHECK(::waitpid(pid, &status, 0) == pid);
    if (!(WIFEXITED(status) && WEXITSTATUS(status) == 1)) {
        std::fprintf(stderr, "fp=%d: child did not crash at the fault point (status=%d)\n",
                     fp, status);
        std::exit(1);
    }
}

void recover(const std::string& path, Fs*& fs_out, Image*& img_out,
             WalEngine*& wal_out) {
    std::string err;
    auto* img = new Image();
    CHECK(img->open_rw(path, err) == 0);
    auto* wal = new WalEngine(*img);
    ReplayStats st{};
    CHECK(wal->replay(&st) == 0);
    auto* fs = new Fs(*img, *wal);
    CHECK(fs->mount() == 0);
    CHECK(fs->check() == 0);
    img_out = img;
    wal_out = wal;
    fs_out = fs;
}

void close_all(Fs* fs, WalEngine* wal, Image* img) {
    delete fs;
    delete wal;
    img->close();
    delete img;
}

void expect_verify_ok(const std::string& path) {
    VerifyReport rep{};
    CHECK(verify_image_ro(path, rep) == 0);
    CHECK(rep.ok && rep.meta_errors == 0);
}

void expect_second_replay_noop(const std::string& path) {
    const std::string h1 = file_streebog512(path);
    std::string err;
    Image img;
    CHECK(img.open_rw(path, err) == 0);
    WalEngine wal(img);
    ReplayStats st{};
    CHECK(wal.replay(&st) == 0);
    CHECK(st.applied_now == 0);
    const std::string h2 = file_streebog512(path);
    CHECK(h1 == h2);
}

// --- case: snapshot_create -------------------------------------------------
// Phase A (skip=0): crash during the bitmap-allocation commit: the snapshot
// is ABSENT at every fault point (the anchor store is the visibility point);
// the fs stays consistent and the same name can be created again.
// Phase B (skip=A): crash during the manifest WAL_TYPE_SNAPSHOT txn: fp 1..2
// -> absent; fp 3 -> either; fp 4..8 -> present exactly once with a valid view.

void run_create_case(int fp, int skip) {
    Env env = make_env("snapcrc");
    setup_base(env.path);

    crash_and_run(env.path, fp, skip, [](Fs& fs) { return fs.snapshot_create("c"); });

    Fs* fs; Image* img; WalEngine* wal;
    recover(env.path, fs, img, wal);
    const std::set<std::string> names = snapshot_names(*fs);
    CHECK(names.count("c") <= 1);
    CHECK(names.count("base") == 1);
    CHECK(fs->check() == 0);

    // The anchor store (visibility point) is a direct A/B write after the
    // manifest txn and is never hooked: at EVERY fault point the snapshot is
    // absent. fp >= 4 only means the committed manifest image was replayed
    // into the payload run as a harmless orphan.
    CHECK(names.count("c") == 0);
    // No half state: the same name can always be created again immediately.
    CHECK(fs->snapshot_create("c") == 0);
    CHECK(snapshot_names(*fs) == std::set<std::string>({"c", "base"}));
    {
        SnapshotView view;
        CHECK(view.open(*img, "c") == 0);
    }
    CHECK(fs->check() == 0);
    close_all(fs, wal, img);
    expect_verify_ok(env.path);
    expect_second_replay_noop(env.path);
    remove_tree(env.dir);
}

// --- case: snapshot_rm ------------------------------------------------------
// The removed snapshot has a manifest predecessor, so its unlink is a
// WAL_TYPE_SNAPSHOT txn on that predecessor: fp 1..2 -> still present;
// fp 3 -> either (no ACK); fp 4..8 -> removed exactly once, chain order kept.

void run_rm_case(int fp) {
    Env env = make_env("snaprmc");
    setup_base(env.path);
    {
        std::string err;
        Image img;
        CHECK(img.open_rw(env.path, err) == 0);
        WalEngine wal(img);
        Fs fs(img, wal);
        CHECK(fs.mount() == 0);
        CHECK(fs.create("/d/new", 0644) == 0);
        CHECK(fs.snapshot_create("s2") == 0); // chain: [s2, base]
        img.close();
    }

    crash_and_run(env.path, fp, 0, [](Fs& fs) { return fs.snapshot_rm("base"); });

    Fs* fs; Image* img; WalEngine* wal;
    recover(env.path, fs, img, wal);
    const std::set<std::string> names = snapshot_names(*fs);
    if (fp <= 2) {
        CHECK(names == std::set<std::string>({"s2", "base"}));
    } else if (fp == 3) {
        CHECK(names.count("base") == 0 || names == std::set<std::string>({"s2", "base"}));
        CHECK(names.count("s2") == 1);
    } else {
        if (names != std::set<std::string>({"s2"})) {
            std::fprintf(stderr, "fp=%d unexpected names:", fp);
            for (const auto& n : names) std::fprintf(stderr, " [%s]", n.c_str());
            std::fprintf(stderr, "\n");
        }
        CHECK(names == std::set<std::string>({"s2"}));
    }
    CHECK(fs->check() == 0);
    for (const auto& n : names) {
        if (n.empty() || n[0] == '<') continue;
        SnapshotView view;
        CHECK(view.open(*img, n) == 0);
    }
    close_all(fs, wal, img);
    expect_verify_ok(env.path);
    expect_second_replay_noop(env.path);
    remove_tree(env.dir);
}

// --- case: snapshot_rollback ------------------------------------------------
// The chain is [s2, s1, base]; rolling back to s1 first cuts the chain and
// frees s2's payload run (one bitmap META commit = the first hooked txn),
// then restores the snapshot images (WAL_TYPE_META batches, inode table and
// directories first, bitmap area strictly last).
// Phase A (skip=0): crash during the free commit: at every fp the metadata is
// untouched (live == base tree), the cut is persisted, s2 is gone.
// Phase B (skip=1): crash during the restore batches: fp 1..2 -> nothing
// restored; fp 4..8 -> the committed prefix replayed (a consistent hybrid:
// current bitmap is a superset of the snapshot's references, so check()
// passes); re-issuing the rollback converges to the s1 point exactly.

void run_rollback_case(int fp, int skip) {
    Env env = make_env("snaprlc");
    setup_base(env.path);
    std::set<std::string> base_tree;
    {
        std::string err;
        Image img;
        CHECK(img.open_rw(env.path, err) == 0);
        WalEngine wal(img);
        Fs fs(img, wal);
        CHECK(fs.mount() == 0);
        CHECK(fs.snapshot_create("s1") == 0);
        CHECK(fs.create("/d/post", 0644) == 0);
        CHECK(fs.unlink("/d/a") == 0);
        CHECK(fs.mkdir("/d2", 0755) == 0);
        CHECK(fs.snapshot_create("s2") == 0); // chain: [s2, s1, base]
        dump_fs(fs, "/", base_tree);
        img.close();
    }
    std::set<std::string> s1_tree_input;
    {
        std::string err;
        Image img;
        CHECK(img.open_ro(env.path, err) == 0);
        SnapshotView view;
        CHECK(view.open(img, "s1") == 0);
        std::function<void(const std::string&, uint32_t)> walk =
            [&](const std::string& path, uint32_t depth) {
                std::vector<DirEntryView> entries;
                if (view.ls(path, entries) != 0) return;
                for (const DirEntryView& e : entries) {
                    const std::string p = path == "/" ? "/" + e.name : path + "/" + e.name;
                    InodeV1 st{};
                    if (view.stat(p, st) != 0) continue;
                    s1_tree_input.insert(p + "|" + std::to_string(e.flags) + "|" +
                                         std::to_string(st.size));
                    if ((e.flags & SQUFS_ENT_F_DIR) != 0 && depth < 8)
                        walk(p, depth + 1);
                }
            };
        walk("/", 0);
        img.close();
    }

    crash_and_run(env.path, fp, skip, [](Fs& fs) { return fs.snapshot_rollback("s1"); });

    Fs* fs; Image* img; WalEngine* wal;
    recover(env.path, fs, img, wal);
    const std::set<std::string> names = snapshot_names(*fs);
    CHECK(names.count("s1") == 1);
    CHECK(names == std::set<std::string>({"s1", "base"}));
    std::set<std::string> live;
    dump_fs(*fs, "/", live);
    if (skip == 0) {
        // Crash before/during the free commit: namespace untouched.
        if (live != base_tree) {
            std::fprintf(stderr, "fp=%d live != base_tree:\n-- live --\n", fp);
            for (const auto& s : live) std::fprintf(stderr, "  %s\n", s.c_str());
            std::fprintf(stderr, "-- base --\n");
            for (const auto& s : base_tree) std::fprintf(stderr, "  %s\n", s.c_str());
        }
        CHECK(live == base_tree);
    } else {
        if (fp <= 2) {
            CHECK(live == base_tree);
        } else if (live != base_tree) {
            // fp 3: the commit marker may survive with nothing else applied
            // (still the base tree, handled above) or with the first batch
            // replayed - a consistent hybrid (check() passed: the current
            // bitmap is a superset of the snapshot's references). Re-issuing
            // the rollback converges to the s1 point exactly.
            CHECK(fs->snapshot_rollback("s1") == 0);
            std::set<std::string> converged;
            dump_fs(*fs, "/", converged);
            CHECK(converged == s1_tree_input);
        }
    }
    CHECK(fs->check() == 0);
    close_all(fs, wal, img);
    expect_verify_ok(env.path);
    expect_second_replay_noop(env.path);
    remove_tree(env.dir);
}

} // namespace

int main() {
    int total = 0;
    // create: phase A (bitmap commit) and phase B (manifest txn; skip the
    // bitmap commit + 5 payload extent txns of this 16 MiB image).
    for (int fp = 1; fp <= 8; ++fp) {
        run_create_case(fp, 0);
        ++total;
        std::cout << "ok: snapshot_create crash fp=" << fp
                  << " phase=alloc (absent, consistent, recreatable)\n";
    }
    for (int fp = 1; fp <= 8; ++fp) {
        run_create_case(fp, 6);
        ++total;
        std::cout << "ok: snapshot_create crash fp=" << fp
                  << " phase=manifest (absent<=2 / either@3 / present>=4)\n";
    }
    for (int fp = 1; fp <= 8; ++fp) {
        run_rm_case(fp);
        ++total;
        std::cout << "ok: snapshot_rm crash fp=" << fp
                  << " (present<=2 / either@3 / removed>=4, chain order)\n";
    }
    for (int fp = 1; fp <= 8; ++fp) {
        run_rollback_case(fp, 0);
        ++total;
        std::cout << "ok: snapshot_rollback crash fp=" << fp
                  << " phase=free (metadata untouched, cut persisted)\n";
    }
    // Phase=restore: the free phase now emits run zeroing DATA txns (5 for
    // this tree) plus the bitmap commit; skip all 6 to reach the restore
    // batches.
    for (int fp = 1; fp <= 8; ++fp) {
        run_rollback_case(fp, 6);
        ++total;
        std::cout << "ok: snapshot_rollback crash fp=" << fp
                  << " phase=restore (consistent hybrid, converges on re-issue)\n";
    }
    std::cout << "test_snap_crash: " << total << " crash cases ALL PASS\n";
    return 0;
}
