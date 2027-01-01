// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-04: end-to-end namespace tests over the Fs manager
// (create/mkdir/link/unlink/rename/truncate/ls/stat, error codes, integrity).
#include "squfs_fs.h"
#include "squfs_meta.h"
#include "squfs_verify.h"
#include "test_util.h"
#include <cstring>
#include <iostream>
#include <sys/stat.h>

using namespace squfs;

static std::string g_dir;

static std::string new_img(const std::string& name, uint64_t bytes, uint32_t inodes = 0) {
    std::string path = g_dir + "/" + name;
    std::string err;
    CHECK(Image::create(path, bytes, name, err, inodes) == 0);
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

static void test_basic_ops(const std::string& path) {
    std::unique_ptr<Image> img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    mount_fs(path, img, wal, fs);

    InodeV1 st{};
    CHECK(fs->stat("/", st) == 0);
    CHECK((st.mode & S_IFMT) == S_IFDIR);
    CHECK(st.nlink == 1);
    std::vector<DirEntryView> entries;
    CHECK(fs->ls("/", entries) == 0 && entries.empty());

    CHECK(fs->create("/file1", 0644) == 0);
    CHECK(fs->create("/file2", 0600) == 0);
    CHECK(fs->mkdir("/dirA", 0755) == 0);
    CHECK(fs->mkdir("/dirA/sub", 0755) == 0);
    CHECK(fs->create("/dirA/sub/inner", 0644) == 0);
    CHECK(fs->check() == 0);
    verify_ok(path);

    CHECK(fs->create("/file1", 0644) == -EEXIST);
    CHECK(fs->mkdir("/dirA", 0755) == -EEXIST);
    CHECK(fs->create("/no/such/parent/f", 0644) == -ENOENT);
    CHECK(fs->mkdir("/file1/child", 0755) == -EINVAL);
    CHECK(fs->create("relative/path", 0644) == -EINVAL);
    CHECK(fs->create("", 0644) == -EINVAL);
    CHECK(fs->create("/bad..name", 0644) == 0); // dots inside a name are legal
    CHECK(fs->unlink("/bad..name") == 0);

    CHECK(fs->stat("/file1", st) == 0);
    CHECK((st.mode & S_IFMT) == S_IFREG && (st.mode & 07777) == 0644);
    CHECK(st.size == 0 && st.nlink == 1 && st.extent_count == 0);

    // "." and ".." resolution
    CHECK(fs->stat("/dirA/sub", st) == 0);
    CHECK(fs->stat("/dirA/./sub/inner", st) == 0);
    CHECK(fs->ls("/dirA/sub/..", entries) == 0);
    CHECK(entries.size() == 1); // /dirA holds only "sub"
    std::cout << "ok: create/mkdir/stat/ls, EEXIST/ENOENT/EINVAL, dot resolution\n";
}

static void test_link_unlink(const std::string& path) {
    std::unique_ptr<Image> img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    mount_fs(path, img, wal, fs);
    InodeV1 st{};

    CHECK(fs->create("/orig", 0644) == 0);
    CHECK(fs->stat("/orig", st) == 0);
    CHECK(st.nlink == 1);
    CHECK(fs->link("/orig", "/alias") == 0);
    CHECK(fs->stat("/alias", st) == 0);
    CHECK(fs->stat("/orig", st) == 0);
    CHECK(st.nlink == 2);
    CHECK(fs->check() == 0);
    verify_ok(path);

    CHECK(fs->unlink("/orig") == 0);
    CHECK(fs->stat("/orig", st) == -ENOENT);
    CHECK(fs->stat("/alias", st) == 0);
    CHECK(st.nlink == 1);
    CHECK(fs->unlink("/alias") == 0);
    CHECK(fs->stat("/alias", st) == -ENOENT);
    CHECK(fs->check() == 0);
    verify_ok(path);

    CHECK(fs->unlink("/alias") == -ENOENT);
    CHECK(fs->link("/missing", "/x") == -ENOENT);
    CHECK(fs->mkdir("/somedir", 0755) == 0);
    CHECK(fs->link("/somedir", "/dirlink") == -EINVAL); // no hard links to directories
    CHECK(fs->unlink("/somedir") == -EINVAL);          // no rmdir in rev1
    std::cout << "ok: hard link nlink lifecycle, ENOENT/EINVAL link+unlink rules\n";
}

static void test_rename(const std::string& path) {
    std::unique_ptr<Image> img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    mount_fs(path, img, wal, fs);
    InodeV1 st{};

    CHECK(fs->mkdir("/src", 0755) == 0);
    CHECK(fs->mkdir("/dst", 0755) == 0);
    CHECK(fs->create("/src/a", 0644) == 0);
    CHECK(fs->create("/dst/old", 0644) == 0);
    CHECK(fs->rename("/src/a", "/dst/new") == 0);
    CHECK(fs->stat("/src/a", st) == -ENOENT);
    CHECK(fs->stat("/dst/new", st) == 0);

    // rename onto an existing file replaces it
    CHECK(fs->create("/dst/old2", 0644) == 0);
    CHECK(fs->rename("/dst/old2", "/dst/old") == 0);
    CHECK(fs->stat("/dst/old2", st) == -ENOENT);
    CHECK(fs->stat("/dst/old", st) == 0);

    // rename onto a directory is forbidden
    CHECK(fs->rename("/dst/new", "/src") == -EINVAL);
    // rename a directory itself is allowed
    CHECK(fs->rename("/src", "/src2") == 0);
    CHECK(fs->stat("/src2", st) == 0);
    CHECK((st.mode & S_IFMT) == S_IFDIR);
    // rename to itself is a no-op
    CHECK(fs->rename("/dst/old", "/dst/old") == 0);
    CHECK(fs->rename("/missing", "/x") == -ENOENT);
    CHECK(fs->rename("/", "/x") == -EINVAL);
    CHECK(fs->check() == 0);
    verify_ok(path);
    std::cout << "ok: rename move/replace/no-op, directory rules, EINVAL/ENOENT\n";
}

static void test_truncate(const std::string& path) {
    std::unique_ptr<Image> img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    mount_fs(path, img, wal, fs);
    InodeV1 st{};

    CHECK(fs->create("/f", 0644) == 0);
    CHECK(fs->truncate("/f", 400000) == 0);
    CHECK(fs->stat("/f", st) == 0);
    CHECK(st.size == 400000 && st.extent_count == 7);
    CHECK(fs->check() == 0);

    CHECK(fs->truncate("/f", 100000) == 0);
    CHECK(fs->stat("/f", st) == 0);
    CHECK(st.size == 100000 && st.extent_count == 2);

    CHECK(fs->truncate("/f", 512 * 1024) == 0); // exactly the rev1 cap (8 extents)
    CHECK(fs->stat("/f", st) == 0);
    CHECK(st.extent_count == 8);
    CHECK(fs->truncate("/f", 512 * 1024 + 1) == -EINVAL);
    CHECK(fs->truncate("/missing", 1) == -ENOENT);
    CHECK(fs->mkdir("/d", 0755) == 0);
    CHECK(fs->truncate("/d", 10) == -EINVAL);
    CHECK(fs->check() == 0);
    verify_ok(path);
    std::cout << "ok: truncate grow/shrink/cap, extent accounting, EINVAL/ENOENT\n";
}

static void test_inode_exhaustion() {
    // --inodes 8 => slots 1..7: the root takes slot 1, six files fit exactly.
    std::string path = new_img("inospc.img", 2 * 1024 * 1024, 8);
    std::unique_ptr<Image> img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    mount_fs(path, img, wal, fs);
    for (int i = 0; i < 6; ++i) {
        std::string p = "/f" + std::to_string(i);
        CHECK(fs->create(p, 0644) == 0);
    }
    CHECK(fs->create("/one_too_many", 0644) == -ENOSPC);
    CHECK(fs->mkdir("/dir_no_space", 0755) == -ENOSPC);
    CHECK(fs->check() == 0);
    verify_ok(path);
    std::cout << "ok: inode table exhaustion returns -ENOSPC (ENOSPC path #1)\n";
}

static void test_truncate_enospc_small_volume() {
    // Minimal volume: 6 data extents, 5 free after the root directory — a 512 KiB
    // (8-extent) file cannot be backed.
    std::string path = new_img("trnospc.img", SQUFS_DATA_OFFSET + SQUFS_MIN_EXTENTS * SQUFS_EXTENT_BYTES);
    std::unique_ptr<Image> img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    mount_fs(path, img, wal, fs);
    CHECK(fs->create("/f", 0644) == 0);
    CHECK(fs->truncate("/f", 512 * 1024) == -ENOSPC);
    InodeV1 st{};
    CHECK(fs->stat("/f", st) == 0);
    CHECK(st.size == 0 && st.extent_count == 0);
    CHECK(fs->truncate("/f", 5 * SQUFS_EXTENT_BYTES) == 0); // exactly the free space
    CHECK(fs->stat("/f", st) == 0);
    CHECK(st.size == 5 * SQUFS_EXTENT_BYTES && st.extent_count == 5);
    CHECK(fs->truncate("/f", 6 * SQUFS_EXTENT_BYTES) == -ENOSPC); // root extent is taken
    CHECK(fs->check() == 0);
    verify_ok(path);
    std::cout << "ok: truncate grow ENOSPC at bitmap exhaustion (ENOSPC path #2)\n";
}

static void test_rofs() {
    std::string path = new_img("rofs.img", 2 * 1024 * 1024);
    {
        std::unique_ptr<Image> img;
        std::unique_ptr<WalEngine> wal;
        std::unique_ptr<Fs> fs;
        mount_fs(path, img, wal, fs);
        CHECK(fs->create("/f", 0644) == 0);
    }
    // read-only mount: ls/stat work, mutations fail with EROFS
    std::string err;
    Image img;
    CHECK(img.open_ro(path, err) == 0);
    WalEngine wal(img);
    Fs fs(img, wal);
    CHECK(fs.mount() == 0);
    CHECK(fs.create("/g", 0644) == -EROFS);
    CHECK(fs.mkdir("/d", 0755) == -EROFS);
    CHECK(fs.unlink("/f") == -EROFS);
    CHECK(fs.rename("/f", "/g") == -EROFS);
    CHECK(fs.truncate("/f", 10) == -EROFS);
    CHECK(fs.link("/f", "/g") == -EROFS);
    std::vector<DirEntryView> entries;
    CHECK(fs.ls("/", entries) == 0 && entries.size() == 1);
    InodeV1 st{};
    CHECK(fs.stat("/f", st) == 0);
    std::cout << "ok: read-only mount serves ls/stat, mutations fail with -EROFS\n";
}

static void test_corruption_eio() {
    // Root directory quantum corrupted -> mount refuses with -EIO.
    std::string p1 = new_img("badroot.img", 2 * 1024 * 1024);
    std::string err;
    {
        Image img;
        CHECK(img.open_rw(p1, err) == 0);
        uint64_t rootq = img.info().sb.data_offset + SQUFS_DIR_HEADER_BYTES + 5;
        uint8_t flip = 0x01;
        pwrite_raw(p1, rootq, &flip, 1);
    }
    {
        Image img;
        CHECK(img.open_rw(p1, err) == 0);
        WalEngine wal(img);
        Fs fs(img, wal);
        CHECK(fs.mount() == -EIO);
    }
    VerifyReport rep;
    CHECK(verify_image_ro(p1, rep) == -EIO);
    CHECK(!rep.ok && rep.meta_errors > 0);
    std::cout << "ok: corrupted root directory quantum -> mount and verify fail with -EIO\n";

    // Bitmap quantum corrupted -> mount refuses with -EIO.
    std::string p2 = new_img("badbm.img", 2 * 1024 * 1024);
    {
        Image img;
        CHECK(img.open_rw(p2, err) == 0);
        uint64_t bmq = SQUFS_META_OFFSET + SQUFS_BM_HEADER_BYTES + 3;
        uint8_t flip = 0x80;
        pwrite_raw(p2, bmq, &flip, 1);
    }
    {
        Image img;
        CHECK(img.open_rw(p2, err) == 0);
        WalEngine wal(img);
        Fs fs(img, wal);
        CHECK(fs.mount() == -EIO);
    }
    std::cout << "ok: corrupted bitmap quantum -> mount fails with -EIO\n";
}

static void test_replay_idempotence() {
    std::string path = new_img("replay.img", 4 * 1024 * 1024, 256);
    {
        std::unique_ptr<Image> img;
        std::unique_ptr<WalEngine> wal;
        std::unique_ptr<Fs> fs;
        mount_fs(path, img, wal, fs);
        for (int i = 0; i < 12; ++i)
            CHECK(fs->create("/r" + std::to_string(i), 0644) == 0);
        CHECK(fs->mkdir("/rd", 0755) == 0);
        CHECK(fs->rename("/r0", "/rd/r0") == 0);
    }
    std::string before = file_streebog512(path);
    {
        std::string err;
        Image img;
        CHECK(img.open_rw(path, err) == 0);
        WalEngine wal(img);
        ReplayStats st{};
        CHECK(wal.replay(&st) == 0);
        CHECK(st.applied_now == 0); // everything already APPLIED
        CHECK(st.committed_found == 0);
    }
    std::string after = file_streebog512(path);
    CHECK(before == after);
    {
        std::unique_ptr<Image> img;
        std::unique_ptr<WalEngine> wal;
        std::unique_ptr<Fs> fs;
        mount_fs(path, img, wal, fs);
        CHECK(fs->check() == 0);
        std::vector<DirEntryView> entries;
        CHECK(fs->ls("/rd", entries) == 0 && entries.size() == 1 && entries[0].name == "r0");
        CHECK(fs->ls("/", entries) == 0 && entries.size() == 12); // r1..r11 + rd
    }
    verify_ok(path);
    std::cout << "ok: repeated WAL replay is a no-op (image hash unchanged, state intact)\n";
}

int main() {
    g_dir = make_temp_dir("nse2e");

    std::string p1 = new_img("basic.img", 4 * 1024 * 1024, 256);
    test_basic_ops(p1);
    test_link_unlink(p1);
    test_rename(p1);
    test_truncate(p1);
    test_replay_idempotence();

    test_truncate_enospc_small_volume();
    test_inode_exhaustion();
    test_rofs();
    test_corruption_eio();

    remove_tree(g_dir);
    std::cout << "test_namespace: ALL PASS\n";
    return 0;
}
