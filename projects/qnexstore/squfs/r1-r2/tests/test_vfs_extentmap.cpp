// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-05 (ЭТАП 1.Б): VM helper — print the resolved path's inode
// extent map so the init script can place file contents at the right extents:
//   data_offset=<bytes> size=<bytes> nlink=<n> extents=<k> list=e0,e1,...
// Read-only user-space access only (same Fs/stat pipeline as `squfs stat`).
#include "squfs_fs.h"
#include "squfs_image.h"
#include "squfs_wal.h"
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>

using namespace squfs;

int main(int argc, char** argv) {
    if (argc != 3) {
        std::fprintf(stderr, "usage: %s <image> <path>\n", argv[0]);
        return 64;
    }
    std::string err;
    Image img;
    if (img.open_ro(argv[1], err) != 0) {
        std::fprintf(stderr, "extentmap: open: %s\n", err.c_str());
        return 1;
    }
    WalEngine wal(img);
    Fs fs(img, wal);
    if (fs.mount() != 0) {
        std::fprintf(stderr, "extentmap: mount failed\n");
        return 1;
    }
    InodeV1 ino{};
    int rc = fs.stat(argv[2], ino);
    if (rc != 0) {
        std::fprintf(stderr, "extentmap: stat %s: %s\n", argv[2], std::strerror(-rc));
        return -rc;
    }
    std::printf("data_offset=%llu size=%llu nlink=%u extents=%u list=",
                (unsigned long long)fs.data_offset(),
                (unsigned long long)ino.size, ino.nlink, ino.extent_count);
    for (uint32_t e = 0; e < ino.extent_count; ++e)
        std::printf("%s%u", e ? "," : "", ino.extents[e]);
    std::printf("\n");
    return 0;
}
