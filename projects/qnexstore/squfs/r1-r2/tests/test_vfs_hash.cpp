// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-05 (ЭТАП 1.Б): VM helper — sha256sum-style manifest tool using
// the SQUFS Streebog-256 (canonical RFC 6986 order, squfs::streebog256):
//   <hex64>  <path>
// one line per file, in argument order. Paths are printed exactly as given so
// manifests from the source tree and the mounted tree are directly comparable.
#include "squfs_crypto.h"
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <file>...\n", argv[0]);
        return 64;
    }
    squfs::crypto_init();
    for (int i = 1; i < argc; ++i) {
        std::ifstream in(argv[i], std::ios::binary);
        if (!in) {
            std::fprintf(stderr, "vfs_hash: cannot open %s\n", argv[i]);
            return 1;
        }
        std::vector<uint8_t> data((std::istreambuf_iterator<char>(in)),
                                  std::istreambuf_iterator<char>());
        uint8_t h[32];
        squfs::streebog256(data.data(), data.size(), h);
        for (int b = 0; b < 32; ++b) std::printf("%02x", h[b]);
        std::printf("  %s\n", argv[i]);
    }
    return 0;
}
