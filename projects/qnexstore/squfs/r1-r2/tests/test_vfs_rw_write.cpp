// SPDX-License-Identifier: GPL-3.0
// RW wave: file-content write model — the exact data path the squfs_rw
// kernel writeback implements, exercised at the format level: full-extent
// WAL_TYPE_DATA transactions with per-quantum valid_mask, crash-after-commit
// (COMMITTED but unapplied) recovered by replay, replay idempotence, and
// byte-exact read-back through the raw image.
#include "squfs_fs.h"
#include "squfs_meta.h"
#include "squfs_verify.h"
#include "squfs_wal.h"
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

static void content_byte(uint8_t* out, uint64_t file_off, size_t len) {
    fill_pattern(out, len, 0);
    for (size_t i = 0; i < len; i++)
        out[i] ^= (uint8_t)((file_off + i) >> 13);
}

int main() {
    g_dir = make_temp_dir("vfs-rw-write");
    const std::string path = g_dir + "/write.img";
    {
        std::string err;
        CHECK(Image::create(path, 8 * 1024 * 1024, "write", err) == 0);
    }

    // ---- build: create + truncate + write extents through the WAL ----
    {
        std::unique_ptr<Image> img = std::make_unique<Image>();
        std::string err;
        CHECK(img->open_rw(path, err) == 0);
        std::unique_ptr<WalEngine> wal = std::make_unique<WalEngine>(*img);
        std::unique_ptr<Fs> fs = std::make_unique<Fs>(*img, *wal);
        CHECK(fs->mount() == 0);

        CHECK(fs->create("/data", 0644) == 0);
        const uint64_t size = 100000; // 1 full extent + 34464 bytes
        CHECK(fs->truncate("/data", size) == 0);
        InodeV1 st{};
        CHECK(fs->stat("/data", st) == 0);
        CHECK(st.extent_count == 2);

        const uint64_t base = fs->data_offset();
        std::vector<uint8_t> content(size);
        content_byte(content.data(), 0, size);
        for (uint32_t e = 0; e < st.extent_count; e++) {
            std::vector<uint8_t> image(SQUFS_EXTENT_BYTES, 0);
            const uint64_t ext_off = (uint64_t)e * SQUFS_EXTENT_BYTES;
            const uint64_t take = std::min<uint64_t>(SQUFS_EXTENT_BYTES, size - ext_off);
            memcpy(image.data(), content.data() + ext_off, take);
            const uint32_t nq = (uint32_t)((take + SQUFS_QUANTUM_BYTES - 1) / SQUFS_QUANTUM_BYTES);
            CHECK(wal->write_extent(base + (uint64_t)st.extents[e] * SQUFS_EXTENT_BYTES,
                                    image.data(), (1u << nq) - 1u) == 0);
        }
        CHECK(fs->check() == 0);
    }
    verify_ok(path);

    // ---- read back byte-exact through the raw image; replay idempotent ----
    {
        std::unique_ptr<Image> img = std::make_unique<Image>();
        std::string err;
        CHECK(img->open_rw(path, err) == 0);
        std::unique_ptr<Fs> fs_probe = nullptr;
        std::unique_ptr<WalEngine> wal = std::make_unique<WalEngine>(*img);
        fs_probe = std::make_unique<Fs>(*img, *wal);
        CHECK(fs_probe->mount() == 0); // replay ran (everything APPLIED)
        InodeV1 st{};
        CHECK(fs_probe->stat("/data", st) == 0);
        const uint64_t base = fs_probe->data_offset();
        std::vector<uint8_t> got(100000);
        for (uint32_t e = 0; e < st.extent_count; e++) {
            const uint64_t ext_off = (uint64_t)e * SQUFS_EXTENT_BYTES;
            const uint64_t take = std::min<uint64_t>(SQUFS_EXTENT_BYTES, (uint64_t)100000 - ext_off);
            CHECK(img->read_at(base + (uint64_t)st.extents[e] * SQUFS_EXTENT_BYTES,
                               got.data() + ext_off, take) == 0);
        }
        std::vector<uint8_t> want(100000);
        content_byte(want.data(), 0, 100000);
        CHECK(got == want);
        CHECK(fs_probe->check() == 0);
    }

    // ---- crash matrix at the format level: COMMITTED-but-unapplied ----
    {
        std::unique_ptr<Image> img = std::make_unique<Image>();
        std::string err;
        CHECK(img->open_rw(path, err) == 0);
        std::unique_ptr<WalEngine> wal = std::make_unique<WalEngine>(*img);
        std::unique_ptr<Fs> fs = std::make_unique<Fs>(*img, *wal);
        CHECK(fs->mount() == 0);

        CHECK(fs->create("/data2", 0644) == 0);
        CHECK(fs->truncate("/data2", 65536) == 0);
        InodeV1 st{};
        CHECK(fs->stat("/data2", st) == 0);

        // crash right after the COMMITTED flush: replay must complete it
        wal->set_fault_hook([](FaultPoint p) { return p == FaultPoint::AfterCommitFlush; });
        std::vector<uint8_t> image(SQUFS_EXTENT_BYTES, 0);
        content_byte(image.data(), 0, SQUFS_EXTENT_BYTES);
        const int rc = wal->write_extent(fs->data_offset() + (uint64_t)st.extents[0] * SQUFS_EXTENT_BYTES,
                                         image.data(), 0xff);
        CHECK(rc == -EINTR);
        wal->set_fault_hook(nullptr);
        // live view: the fault hit after commit but before the extent write;
        // the syscall failed, so the file content on disk is still the old
        // (zero) extent until replay completes the committed transaction.
        CHECK(fs->check() == 0);
    }
    // remount: replay applies the committed txn; content appears
    {
        std::unique_ptr<Image> img = std::make_unique<Image>();
        std::string err;
        CHECK(img->open_rw(path, err) == 0);
        std::unique_ptr<WalEngine> wal = std::make_unique<WalEngine>(*img);
        std::unique_ptr<Fs> fs = std::make_unique<Fs>(*img, *wal);
        CHECK(fs->mount() == 0);
        InodeV1 st{};
        CHECK(fs->stat("/data2", st) == 0);
        std::vector<uint8_t> got(SQUFS_EXTENT_BYTES);
        CHECK(img->read_at(fs->data_offset() + (uint64_t)st.extents[0] * SQUFS_EXTENT_BYTES,
                           got.data(), SQUFS_EXTENT_BYTES) == 0);
        std::vector<uint8_t> want(SQUFS_EXTENT_BYTES);
        content_byte(want.data(), 0, SQUFS_EXTENT_BYTES);
        CHECK(got == want);
        CHECK(fs->check() == 0);
        // second replay is a no-op (idempotent)
        CHECK(wal->replay() == 0);
        CHECK(fs->check() == 0);
    }
    verify_ok(path);

    remove_tree(g_dir);
    std::cout << "TEST_VFS_RW_WRITE_PASS\n";
    return 0;
}
