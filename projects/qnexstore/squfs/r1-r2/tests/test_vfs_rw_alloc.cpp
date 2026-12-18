// SPDX-License-Identifier: GPL-3.0
// RW wave: extent-allocation model — create/truncate-grow/shrink cycles on a
// small volume, ENOSPC on bitmap exhaustion (with in-memory consistency after
// a failed grow), inode-table exhaustion, freed-extent reuse. Mirrors the
// allocation semantics the squfs_rw kernel module implements
// (pre-checked growth, rev1 op invariant: no failure after mutations begin).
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

static void remount_fs(const std::string& path, std::unique_ptr<Image>& img,
                       std::unique_ptr<WalEngine>& wal, std::unique_ptr<Fs>& fs) {
    img.reset();
    wal.reset();
    fs.reset();
    mount_fs(path, img, wal, fs);
}

static void verify_ok(const std::string& path) {
    VerifyReport rep;
    CHECK(verify_image_ro(path, rep) == 0);
    CHECK(rep.ok && rep.meta_errors == 0 && rep.root_ok);
}

// Grow/shrink cycles keep bitmap and inode table consistent at every step.
static void test_grow_shrink_cycles(const std::string& path) {
    std::unique_ptr<Image> img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    mount_fs(path, img, wal, fs);

    const uint64_t sizes[] = {1, 8192, 65535, 65536, 65537, 131072, 4096, 0, 524288};
    for (uint64_t sz : sizes) {
        CHECK(fs->create("/f", 0644) == 0);
        CHECK(fs->truncate("/f", sz) == 0);
        InodeV1 st{};
        CHECK(fs->stat("/f", st) == 0);
        CHECK(st.size == sz);
        CHECK(st.extent_count == (sz + SQUFS_EXTENT_BYTES - 1) / SQUFS_EXTENT_BYTES);
        CHECK(fs->check() == 0);
        CHECK(fs->unlink("/f") == 0);
        CHECK(fs->check() == 0);
    }
    verify_ok(path);
    std::cout << "ok: grow/shrink cycles keep allocation consistent\n";
}

// Fill the volume: a truncate needing more extents than free fails with
// ENOSPC and never reaches the disk (uncommitted); after remount the freed
// extents are reusable. 2 MiB image => 20 data extents; f1+f2 (512 KiB each)
// plus the root directory leave 3 free.
static void test_bitmap_exhaustion(const std::string& path) {
    std::unique_ptr<Image> img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    mount_fs(path, img, wal, fs);

    CHECK(fs->create("/f1", 0644) == 0);
    CHECK(fs->truncate("/f1", 8 * SQUFS_EXTENT_BYTES) == 0);
    CHECK(fs->create("/f2", 0644) == 0);
    CHECK(fs->truncate("/f2", 8 * SQUFS_EXTENT_BYTES) == 0);
    CHECK(fs->create("/f3", 0644) == 0);
    CHECK(fs->truncate("/f3", 4 * SQUFS_EXTENT_BYTES) == -ENOSPC); // needs 4, 3 free
    CHECK(fs->check() == 0); // failed grow stays consistent
    CHECK(fs->unlink("/f1") == 0);
    CHECK(fs->check() == 0);
    verify_ok(path); // the failed grow never hit the WAL

    // Remount: state comes from the disk (f2 + root); freed extents reusable.
    remount_fs(path, img, wal, fs);
    CHECK(fs->truncate("/f3", 8 * SQUFS_EXTENT_BYTES) == 0);
    InodeV1 st{};
    CHECK(fs->stat("/f3", st) == 0);
    CHECK(st.extent_count == 8);
    CHECK(fs->check() == 0);
    verify_ok(path);
    std::cout << "ok: ENOSPC on bitmap exhaustion, no half-applied grow, reuse after remount\n";
}

// Inode table exhaustion: slot 0 is never handed out.
static void test_inode_exhaustion(const std::string& path) {
    std::unique_ptr<Image> img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    mount_fs(path, img, wal, fs);

    CHECK(fs->create("/i1", 0644) == 0);
    CHECK(fs->create("/i2", 0644) == 0);
    CHECK(fs->create("/i3", 0644) == -ENOSPC); // count=4: slots 1..3, root=1
    CHECK(fs->check() == 0);
    CHECK(fs->unlink("/i2") == 0);
    CHECK(fs->create("/i4", 0644) == 0);
    CHECK(fs->check() == 0);
    verify_ok(path);
    std::cout << "ok: ENOSPC on inode table exhaustion, reuse after unlink\n";
}

int main() {
    g_dir = make_temp_dir("vfs-rw-alloc");
    const std::string img1 = new_img("cycles.img", 8 * 1024 * 1024);
    const std::string img2 = new_img("full.img", 2 * 1024 * 1024); // 20 data extents
    const std::string img3 = new_img("inodes.img", 2 * 1024 * 1024, 4);

    test_grow_shrink_cycles(img1);
    test_bitmap_exhaustion(img2);
    test_inode_exhaustion(img3);

    remove_tree(g_dir);
    std::cout << "TEST_VFS_RW_ALLOC_PASS\n";
    return 0;
}
