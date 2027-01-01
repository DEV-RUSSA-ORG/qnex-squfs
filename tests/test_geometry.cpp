// SPDX-License-Identifier: GPL-3.0
#include "squfs01.h"
#include "squfs_image.h"
#include "squfs_verify.h"
#include "test_util.h"
#include <dirent.h>
#include <iostream>
#include <sys/stat.h>

using namespace squfs;

int main() {
    CHECK(valid_geometry(8192, 65536));
    const uint32_t bad_pairs[][2] = {
        {512, 65536}, {1024, 65536}, {2048, 65536}, {4096, 65536},
        {16384, 65536}, {32768, 65536}, {8192, 512}, {8192, 4096},
        {8192, 8192}, {8192, 16384}, {8192, 32768}, {8192, 131072},
        {8192, 1048576}, {4096, 4096}, {0, 0}
    };
    for (const auto& p : bad_pairs) CHECK(!valid_geometry(p[0], p[1]));
    std::cout << "ok: strict 8 KiB / 64 KiB geometry (15 invalid combinations rejected)\n";

    std::string dir = make_temp_dir("geom");
    std::string err;
    CHECK(Image::create(dir + "/small.img", SQUFS_DATA_OFFSET + 3 * SQUFS_EXTENT_BYTES, "t", err) == -EINVAL);
    CHECK(Image::create(dir + "/unaligned.img", SQUFS_DATA_OFFSET + 8 * SQUFS_EXTENT_BYTES + 512, "t", err) == -EINVAL);
    CHECK(Image::create("/dev/null", 2 * 1024 * 1024, "t", err) == -EINVAL);
    CHECK(Image::create(dir, 2 * 1024 * 1024, "t", err) == -EINVAL);

    std::string img_path = dir + "/ok.img";
    CHECK(Image::create(img_path, 2 * 1024 * 1024, "t", err) == 0);
    CHECK(Image::create(img_path, 2 * 1024 * 1024, "t", err) == -EEXIST);

    bool tested_blk = false;
    const char* candidates[] = {"/dev/loop0", "/dev/sda", "/dev/nvme0n1", "/dev/vda", "/dev/xvda"};
    for (const char* dev : candidates) {
        struct stat st{};
        if (::stat(dev, &st) == 0 && S_ISBLK(st.st_mode)) {
            CHECK(Image::create(dev, 2 * 1024 * 1024, "t", err) == -EPERM);
            Image im;
            CHECK(im.open_rw(dev, err) == -EPERM);
            CHECK(im.open_ro(dev, err) == -EPERM);
            tested_blk = true;
            break;
        }
    }
    if (!tested_blk) {
        std::cout << "note: no block-device node visible in isolated container; non-regular refusal (/dev/null, dir, existing file) PASS\n";
    } else {
        std::cout << "ok: block device creation/open refused with -EPERM\n";
    }

    for (uint32_t field : {0u, 1u}) {
        std::string bad = dir + (field == 0 ? "/bad_q.img" : "/bad_e.img");
        CHECK(Image::create(bad, 2 * 1024 * 1024, "t", err) == 0);
        int fd = ::open(bad.c_str(), O_RDWR);
        CHECK(fd >= 0);
        SuperblockV1 sb{};
        CHECK(::pread(fd, &sb, sizeof(sb), SQUFS_SB_OFFSET_PRIM) == (ssize_t)sizeof(sb));
        if (field == 0) sb.quantum_bytes = 4096; else sb.extent_bytes = 131072;
        seal_sb(sb);
        CHECK(::pwrite(fd, &sb, sizeof(sb), SQUFS_SB_OFFSET_PRIM) == (ssize_t)sizeof(sb));
        ::close(fd);
        Image im;
        CHECK(im.open_ro(bad, err) == 0);
        CHECK(im.info().primary_status == SbStatus::BadGeometry);
        CHECK(im.info().used_backup);
        VerifyReport rep;
        CHECK(verify_image_ro(bad, rep) == 2);
        CHECK(rep.degraded && rep.used_backup);
        pwrite_raw(bad, SQUFS_SB_OFFSET_BAK + offsetof(SuperblockV1, quantum_bytes), &sb.quantum_bytes, 4);
        SuperblockV1 bsb{};
        fd = ::open(bad.c_str(), O_RDWR);
        CHECK(::pread(fd, &bsb, sizeof(bsb), SQUFS_SB_OFFSET_BAK) == (ssize_t)sizeof(bsb));
        bsb.extent_bytes = 131072;
        seal_sb(bsb);
        CHECK(::pwrite(fd, &bsb, sizeof(bsb), SQUFS_SB_OFFSET_BAK) == (ssize_t)sizeof(bsb));
        ::close(fd);
        CHECK(im.open_ro(bad, err) == -EINVAL);
        CHECK(verify_image_ro(bad, rep) == -EINVAL);
        CHECK(!rep.ok);
    }
    std::cout << "ok: tampered geometry in superblocks rejected even with valid CRC/Streebog\n";

    remove_tree(dir);
    return 0;
}
