// SPDX-License-Identifier: GPL-3.0
// RW wave: truncate-boundary model — every interesting size around the
// 64K-extent and 512K-file limits, grow-after-shrink reuse, and the strict
// fs.check() invariant after every single step (bitmap cross-references,
// sealed records, root integrity).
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

static void verify_ok(const std::string& path) {
    VerifyReport rep;
    CHECK(verify_image_ro(path, rep) == 0);
    CHECK(rep.ok && rep.meta_errors == 0 && rep.root_ok);
}

int main() {
    g_dir = make_temp_dir("vfs-rw-truncate");
    const std::string path = g_dir + "/truncate.img";
    {
        std::string err;
        CHECK(Image::create(path, 8 * 1024 * 1024, "truncate", err) == 0);
    }

    std::unique_ptr<Image> img = std::make_unique<Image>();
    {
        std::string err;
        CHECK(img->open_rw(path, err) == 0);
    }
    std::unique_ptr<WalEngine> wal = std::make_unique<WalEngine>(*img);
    std::unique_ptr<Fs> fs = std::make_unique<Fs>(*img, *wal);
    CHECK(fs->mount() == 0);

    CHECK(fs->create("/f", 0644) == 0);

    // boundary sizes around extent and file limits
    const uint64_t sizes[] = {
        0, 1, 2, 4095, 4096, 8191, 8192, 8193,
        65535, 65536, 65537, 131071, 131072, 131073,
        393216, 524287, 524288, // 512K-1, 512K (max file)
    };
    for (uint64_t sz : sizes) {
        CHECK(fs->truncate("/f", sz) == 0);
        InodeV1 st{};
        CHECK(fs->stat("/f", st) == 0);
        CHECK(st.size == sz);
        CHECK(st.extent_count == (sz + SQUFS_EXTENT_BYTES - 1) / SQUFS_EXTENT_BYTES);
        CHECK(fs->check() == 0);
    }

    // beyond the 8-direct-extent limit: EINVAL, state unchanged
    CHECK(fs->truncate("/f", 524288 + 1) == -EINVAL);
    CHECK(fs->truncate("/f", 1 << 30) == -EINVAL);
    {
        InodeV1 st{};
        CHECK(fs->stat("/f", st) == 0);
        CHECK(st.size == 524288);
        CHECK(fs->check() == 0);
    }

    // shrink to zero releases everything; grow again reuses extents
    CHECK(fs->truncate("/f", 0) == 0);
    {
        InodeV1 st{};
        CHECK(fs->stat("/f", st) == 0);
        CHECK(st.size == 0 && st.extent_count == 0);
        CHECK(fs->check() == 0);
    }
    CHECK(fs->truncate("/f", 200000) == 0);
    CHECK(fs->check() == 0);
    verify_ok(path);

    // truncating a directory is refused
    CHECK(fs->mkdir("/dir", 0755) == 0);
    CHECK(fs->truncate("/dir", 65536) == -EINVAL);
    CHECK(fs->check() == 0);

    // missing path
    CHECK(fs->truncate("/missing", 65536) == -ENOENT);

    // all of it survives a remount
    img.reset();
    wal.reset();
    fs.reset();
    img = std::make_unique<Image>();
    {
        std::string err;
        CHECK(img->open_rw(path, err) == 0);
    }
    wal = std::make_unique<WalEngine>(*img);
    fs = std::make_unique<Fs>(*img, *wal);
    CHECK(fs->mount() == 0);
    {
        InodeV1 st{};
        CHECK(fs->stat("/f", st) == 0);
        CHECK(st.size == 200000);
        CHECK(fs->check() == 0);
    }
    verify_ok(path);

    remove_tree(g_dir);
    std::cout << "TEST_VFS_RW_TRUNCATE_PASS\n";
    return 0;
}
