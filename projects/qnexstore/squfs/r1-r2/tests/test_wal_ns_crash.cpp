// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-04: crash matrix for the six namespace operations.
// Each operation runs in a forked child that "crashes" (hard _Exit) at one of the
// eight WAL fault points; the parent replays and proves:
//   - fp 1..2 (before COMMITTED flush): the operation is absent (no-op on replay);
//   - fp 3    (COMMITTED marker, before flush): either pre or post state (no ACK);
//   - fp 4..8 (after ACK): the operation is present exactly once;
//   - a second replay never changes the image (idempotence after the crash);
//   - all checksums stay valid (Fs::check + read-only verify).
#include "squfs_fs.h"
#include "squfs_meta.h"
#include "squfs_verify.h"
#include "test_util.h"
#include <cstring>
#include <functional>
#include <iostream>
#include <sys/stat.h>
#include <sys/wait.h>

using namespace squfs;

namespace {

struct OpCase {
    const char* name;
    std::function<int(Fs&)> setup;
    std::function<int(Fs&)> op;
    std::function<int(Fs&)> check_post; // 0 iff the operation's effect is present
    std::function<int(Fs&)> check_pre;  // 0 iff the operation's effect is absent
};

std::vector<OpCase> make_cases() {
    return {
        {"create",
         [](Fs& fs) { return fs.mkdir("/d", 0755); },
         [](Fs& fs) { return fs.create("/d/newfile", 0644); },
         [](Fs& fs) {
             InodeV1 st{};
             return fs.stat("/d/newfile", st) == 0 && (st.mode & S_IFMT) == S_IFREG ? 0 : 1;
         },
         [](Fs& fs) {
             InodeV1 st{};
             return fs.stat("/d/newfile", st) == -ENOENT ? 0 : 1;
         }},
        {"mkdir",
         [](Fs& fs) { return fs.mkdir("/d", 0755); },
         [](Fs& fs) { return fs.mkdir("/d/newdir", 0755); },
         [](Fs& fs) {
             InodeV1 st{};
             return fs.stat("/d/newdir", st) == 0 && (st.mode & S_IFMT) == S_IFDIR ? 0 : 1;
         },
         [](Fs& fs) {
             InodeV1 st{};
             return fs.stat("/d/newdir", st) == -ENOENT ? 0 : 1;
         }},
        {"link",
         [](Fs& fs) {
             if (fs.mkdir("/d", 0755) != 0) return 1;
             return fs.create("/d/target", 0644) == 0 ? 0 : 1;
         },
         [](Fs& fs) { return fs.link("/d/target", "/d/alias"); },
         [](Fs& fs) {
             InodeV1 st{};
             if (fs.stat("/d/alias", st) != 0) return 1;
             if (fs.stat("/d/target", st) != 0 || st.nlink != 2) return 1;
             return 0;
         },
         [](Fs& fs) {
             InodeV1 st{};
             if (fs.stat("/d/alias", st) == 0) return 1;
             if (fs.stat("/d/target", st) != 0 || st.nlink != 1) return 1;
             return 0;
         }},
        {"unlink",
         [](Fs& fs) {
             if (fs.mkdir("/d", 0755) != 0) return 1;
             return fs.create("/d/victim", 0644) == 0 ? 0 : 1;
         },
         [](Fs& fs) { return fs.unlink("/d/victim"); },
         [](Fs& fs) {
             InodeV1 st{};
             return fs.stat("/d/victim", st) == -ENOENT ? 0 : 1;
         },
         [](Fs& fs) {
             InodeV1 st{};
             return fs.stat("/d/victim", st) == 0 ? 0 : 1;
         }},
        {"rename",
         [](Fs& fs) {
             if (fs.mkdir("/d", 0755) != 0) return 1;
             return fs.create("/d/old", 0644) == 0 ? 0 : 1;
         },
         [](Fs& fs) { return fs.rename("/d/old", "/d/new"); },
         [](Fs& fs) {
             InodeV1 st{};
             if (fs.stat("/d/new", st) != 0) return 1;
             return fs.stat("/d/old", st) == -ENOENT ? 0 : 1;
         },
         [](Fs& fs) {
             InodeV1 st{};
             if (fs.stat("/d/old", st) != 0) return 1;
             return fs.stat("/d/new", st) == -ENOENT ? 0 : 1;
         }},
        {"truncate",
         [](Fs& fs) {
             if (fs.mkdir("/d", 0755) != 0) return 1;
             return fs.create("/d/f", 0644) == 0 ? 0 : 1;
         },
         [](Fs& fs) { return fs.truncate("/d/f", 131072); },
         [](Fs& fs) {
             InodeV1 st{};
             return fs.stat("/d/f", st) == 0 && st.size == 131072 && st.extent_count == 2 ? 0 : 1;
         },
         [](Fs& fs) {
             InodeV1 st{};
             return fs.stat("/d/f", st) == 0 && st.size == 0 && st.extent_count == 0 ? 0 : 1;
         }},
    };
}

int run_case(const OpCase& tc, int fp) {
    std::string dir = make_temp_dir("nscrash");
    std::string path = dir + "/c.img";
    std::string err;
    CHECK(Image::create(path, 4 * 1024 * 1024, "ns-crash", err, 256) == 0);

    // Deterministic base state, fully persisted (all WAL transactions APPLIED).
    {
        Image img;
        CHECK(img.open_rw(path, err) == 0);
        WalEngine wal(img);
        Fs fs(img, wal);
        CHECK(fs.mount() == 0);
        CHECK(tc.setup(fs) == 0);
    }

    // Child performs the operation and hard-crashes at the requested WAL phase.
    pid_t pid = ::fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        Image img;
        std::string cerr;
        if (img.open_rw(path, cerr) != 0) std::_Exit(2);
        WalEngine wal(img);
        wal.set_fault_hook([fp](FaultPoint p) {
            if (static_cast<int>(p) == fp) std::_Exit(1);
            return false;
        });
        Fs fs(img, wal);
        if (fs.mount() != 0) std::_Exit(2);
        if (tc.op(fs) != 0) std::_Exit(2);
        std::_Exit(2); // the hook must fire before the operation completes
    }
    int status = 0;
    CHECK(::waitpid(pid, &status, 0) == pid);
    if (!(WIFEXITED(status) && WEXITSTATUS(status) == 1)) {
        std::fprintf(stderr, "case %s fp=%d: child did not crash at the fault point (status=%d)\n",
                     tc.name, fp, status);
        std::exit(1);
    }

    // Recovery: replay committed metadata transactions, then verify structure.
    {
        Image img;
        CHECK(img.open_rw(path, err) == 0);
        WalEngine wal(img);
        ReplayStats st{};
        CHECK(wal.replay(&st) == 0);
        Fs fs(img, wal);
        CHECK(fs.mount() == 0);
        CHECK(fs.check() == 0);
        int post = tc.check_post(fs);
        int pre = tc.check_pre(fs);
        if (fp <= 2) {
            CHECK(pre == 0 && post != 0);
        } else if (fp == 3) {
            // No ACK yet: the marker may or may not survive; either state is valid.
            CHECK(pre == 0 || post == 0);
        } else {
            CHECK(post == 0 && pre != 0);
        }
    }
    VerifyReport rep;
    CHECK(verify_image_ro(path, rep) == 0);
    CHECK(rep.ok && rep.meta_errors == 0);

    // Idempotence: a second replay must leave the image byte-identical.
    std::string h1 = file_streebog512(path);
    {
        Image img;
        CHECK(img.open_rw(path, err) == 0);
        WalEngine wal(img);
        ReplayStats st{};
        CHECK(wal.replay(&st) == 0);
        CHECK(st.applied_now == 0);
    }
    std::string h2 = file_streebog512(path);
    CHECK(h1 == h2);

    remove_tree(dir);
    return 0;
}

} // namespace

int main() {
    auto cases = make_cases();
    int total = 0;
    for (const auto& tc : cases) {
        for (int fp = 1; fp <= 8; ++fp) {
            run_case(tc, fp);
            ++total;
        }
        std::cout << "ok: op=" << tc.name << " crash matrix fp=1..8 (pre/ambiguous/post states, "
                  << "idempotent second replay, checksums intact)\n";
    }
    std::cout << "test_wal_ns_crash: " << total << " crash cases ALL PASS\n";
    return 0;
}
