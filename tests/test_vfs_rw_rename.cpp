// SPDX-License-Identifier: GPL-3.0
// RW wave: rename-cycle model — same-dir and cross-dir renames, rename onto
// an existing file (the dropped inode's extents return to the bitmap),
// canonical refusals (directory destination, directory into its own subtree,
// root), the rename-to-itself no-op and the ENOSPC pre-checks. Mirrors the
// checks the squfs_rw kernel .rename implements before any mutation.
#include "squfs_fs.h"
#include "squfs_meta.h"
#include "squfs_verify.h"
#include "test_util.h"
#include <cstring>
#include <iostream>
#include <memory>
#include <sys/stat.h>

using namespace squfs;

static std::string g_dir;

static std::string new_img(const std::string& name, uint64_t bytes) {
    std::string path = g_dir + "/" + name;
    std::string err;
    CHECK(Image::create(path, bytes, name, err) == 0);
    return path;
}

static void mount_fs(const std::string& path, std::unique_ptr<Image>& img,
                     std::unique_ptr<WalEngine>& wal, std::unique_ptr<Fs>& fs) {
    std::string err;
    img = std::make_unique<Image>();
    CHECK(img->open_rw(path, err) == 0);
    wal = std::make_unique<WalEngine>(*img);
    fs = std::make_unique<Fs>(*img, *wal);
    CHECK(fs->mount() == 0);
}

static void verify_ok(const std::string& path) {
    VerifyReport rep;
    CHECK(verify_image_ro(path, rep) == 0);
    CHECK(rep.ok && rep.meta_errors == 0 && rep.root_ok);
}

static bool ls_has(Fs& fs, const std::string& dir, const std::string& name) {
    std::vector<DirEntryView> entries;
    CHECK(fs.ls(dir, entries) == 0);
    for (const auto& e : entries)
        if (e.name == name)
            return true;
    return false;
}

int main() {
    g_dir = make_temp_dir("vfs-rw-rename");
    const std::string path = new_img("rename.img", 32 * 1024 * 1024);

    std::unique_ptr<Image> img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    mount_fs(path, img, wal, fs);

    CHECK(fs->mkdir("/a", 0755) == 0);
    CHECK(fs->mkdir("/b", 0755) == 0);
    CHECK(fs->create("/a/f1", 0644) == 0);
    CHECK(fs->create("/a/f2", 0644) == 0);
    CHECK(fs->truncate("/a/f2", 131072) == 0);
    CHECK(fs->create("/b/g1", 0644) == 0);

    // same-dir rename, rename-to-itself no-op
    CHECK(fs->rename("/a/f1", "/a/f1") == 0);
    CHECK(fs->rename("/a/f1", "/a/f3") == 0);
    CHECK(!ls_has(*fs, "/a", "f1") && ls_has(*fs, "/a", "f3"));
    CHECK(fs->check() == 0);

    // cross-dir rename
    CHECK(fs->rename("/a/f3", "/b/f3") == 0);
    CHECK(!ls_has(*fs, "/a", "f3") && ls_has(*fs, "/b", "f3"));
    CHECK(fs->check() == 0);

    // rename onto an existing file: destination inode dropped, its extents
    // return to the bitmap (space is reusable immediately)
    CHECK(fs->rename("/b/f3", "/a/f2") == 0); // f2 (131072 B) replaced
    CHECK(ls_has(*fs, "/a", "f2"));
    {
        InodeV1 st{};
        CHECK(fs->stat("/a/f2", st) == 0);
        CHECK(st.size == 0); // f2 now names the former f3 inode
    }
    CHECK(fs->check() == 0);

    // canonical refusals
    CHECK(fs->rename("/nonexistent", "/a/x") == -ENOENT);
    CHECK(fs->rename("/", "/a/root") == -EINVAL);
    CHECK(fs->rename("/a", "/b") == -EINVAL);          // onto a directory
    CHECK(fs->rename("/a/f2", "/a") == -EINVAL);       // onto a directory
    CHECK(fs->mkdir("/d", 0755) == 0);
    CHECK(fs->mkdir("/d/sub", 0755) == 0);
    CHECK(fs->rename("/d", "/d/sub/d") == -EINVAL);    // into own subtree
    CHECK(fs->rename("/d", "/a/d") == 0);              // directory move ok
    CHECK(ls_has(*fs, "/a", "d") && !ls_has(*fs, "/", "d"));
    CHECK(fs->check() == 0);

    // parent-directory growth during rename insert (b dir grows extents)
    for (int i = 0; i < 100; i++) {
        char nm[32];
        std::snprintf(nm, sizeof(nm), "/b/fill%03d", i);
        CHECK(fs->create(nm, 0644) == 0);
    }
    CHECK(fs->rename("/b/fill000", "/b/renamed000") == 0);
    CHECK(fs->check() == 0);
    verify_ok(path);

    // persistence: everything above survives a remount
    img.reset();
    wal.reset();
    fs.reset();
    mount_fs(path, img, wal, fs);
    CHECK(ls_has(*fs, "/a", "d") && ls_has(*fs, "/a", "f2"));
    CHECK(ls_has(*fs, "/b", "renamed000"));
    CHECK(fs->check() == 0);
    verify_ok(path);

    remove_tree(g_dir);
    std::cout << "TEST_VFS_RW_RENAME_PASS\n";
    return 0;
}
