// SPDX-License-Identifier: GPL-3.0
#include "squfs_image.h"
#include "squfs_verify.h"
#include "test_util.h"
#include <iostream>

using namespace squfs;

int main() {
    std::string dir = make_temp_dir("sb");
    std::string path = dir + "/sb.img";
    std::string err;
    const uint64_t size = 2 * 1024 * 1024;
    CHECK(Image::create(path, size, "r1r2-test", err) == 0);

    {
        Image ro;
        CHECK(ro.open_ro(path, err) == 0);
        CHECK(!ro.writable());
        CHECK(!ro.info().used_backup);
        CHECK(ro.info().primary_status == SbStatus::Ok);
        CHECK(ro.info().backup_status == SbStatus::Ok);
        CHECK(std::string(ro.info().sb.label) == "r1r2-test");
        uint8_t z = 0;
        CHECK(ro.write_at(SQUFS_DATA_OFFSET, &z, 1) == -EPERM);
    }
    std::cout << "ok: primary+backup superblock open read-only (write refused)\n";

    // Deterministic multi-bit corruption: XOR the on-disk byte (a plain byte
    // overwrite vs a random uuid field is a 1-bit delta with prob. 3.1%, which
    // SECDED repairs silently and breaks the backup-fallback expectation).
    auto flip_bits_at = [](const std::string& p, uint64_t off, uint8_t mask) {
        int fd = ::open(p.c_str(), O_RDWR | O_CLOEXEC);
        CHECK(fd >= 0);
        uint8_t b = 0;
        CHECK(::pread(fd, &b, 1, static_cast<off_t>(off)) == 1);
        b = static_cast<uint8_t>(b ^ mask);
        CHECK(::pwrite(fd, &b, 1, static_cast<off_t>(off)) == 1);
        ::close(fd);
    };
    flip_bits_at(path, SQUFS_SB_OFFSET_PRIM + 28, 0x03); // 2 bits in one SECDED word
    {
        Image rw;
        CHECK(rw.open_rw(path, err) == 0);
        CHECK(rw.info().used_backup);
        CHECK(rw.info().primary_status == SbStatus::Corrupt);
        VerifyReport rep;
        CHECK(verify_image_ro(path, rep) == 2);
        CHECK(rep.ok && rep.degraded && rep.used_backup);
    }
    std::cout << "ok: corrupted primary superblock falls back to backup (degraded=2)\n";

    flip_bits_at(path, SQUFS_SB_OFFSET_BAK + 28, 0x03);
    {
        Image im;
        CHECK(im.open_ro(path, err) != 0);
        VerifyReport rep;
        CHECK(verify_image_ro(path, rep) != 0);
        CHECK(!rep.ok);
    }
    std::cout << "ok: both superblocks corrupted -> open and verify refuse\n";

    std::string vpath = dir + "/ver.img";
    CHECK(Image::create(vpath, size, "v", err) == 0);
    for (uint64_t off : {uint64_t(SQUFS_SB_OFFSET_PRIM), uint64_t(SQUFS_SB_OFFSET_BAK)}) {
        int fd = ::open(vpath.c_str(), O_RDWR);
        CHECK(fd >= 0);
        SuperblockV1 sb{};
        CHECK(::pread(fd, &sb, sizeof(sb), static_cast<off_t>(off)) == (ssize_t)sizeof(sb));
        sb.version = 2;
        seal_sb(sb);
        CHECK(::pwrite(fd, &sb, sizeof(sb), static_cast<off_t>(off)) == (ssize_t)sizeof(sb));
        ::close(fd);
    }
    {
        Image im;
        CHECK(im.open_ro(vpath, err) != 0);
        VerifyReport rep;
        CHECK(verify_image_ro(vpath, rep) != 0);
        CHECK(rep.primary_status == SbStatus::BadVersion);
        CHECK(rep.backup_status == SbStatus::BadVersion);
    }
    std::cout << "ok: unsupported SQUFS version rejected\n";

    std::string trunc = dir + "/trunc.img";
    CHECK(Image::create(trunc, size, "t", err) == 0);
    CHECK(::truncate(trunc.c_str(), SQUFS_WAL_OFFSET + 4096) == 0);
    {
        VerifyReport rep;
        CHECK(verify_image_ro(trunc, rep) == -EINVAL);
        CHECK(!rep.ok);
    }
    std::cout << "ok: truncated image rejected\n";

    remove_tree(dir);
    return 0;
}
