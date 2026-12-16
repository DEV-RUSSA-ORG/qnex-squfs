// SPDX-License-Identifier: GPL-3.0
#pragma once
#include "squfs_crypto.h"
#include <gcrypt.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <unistd.h>
#include <vector>

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "CHECK FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::exit(1); \
    } \
} while (0)

inline std::string make_temp_dir(const char* tag) {
    std::string tmpl = std::string("/tmp/squfs-") + tag + "-XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* p = ::mkdtemp(buf.data());
    CHECK(p != nullptr);
    return std::string(p);
}

inline void remove_tree(const std::string& dir) {
    std::string cmd = "rm -rf -- '" + dir + "'";
    int rc = std::system(cmd.c_str());
    (void)rc;
}

inline void fill_pattern(uint8_t* buf, size_t len, uint32_t seed) {
    uint32_t x = seed ? seed : 0x9e3779b9u;
    for (size_t i = 0; i < len; ++i) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        buf[i] = static_cast<uint8_t>(x & 0xff);
    }
}

inline std::string file_streebog512(const std::string& path) {
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    gcry_md_hd_t hd;
    CHECK(gcry_md_open(&hd, GCRY_MD_STRIBOG512, 0) == 0);
    std::vector<uint8_t> buf(65536);
    ssize_t n;
    while ((n = ::read(fd, buf.data(), buf.size())) > 0) gcry_md_write(hd, buf.data(), static_cast<size_t>(n));
    ::close(fd);
    uint8_t* d = gcry_md_read(hd, GCRY_MD_STRIBOG512);
    std::string hex = squfs::hex_encode(d, 64);
    gcry_md_close(hd);
    return hex;
}

inline void pwrite_raw(const std::string& path, uint64_t off, const void* data, size_t len) {
    int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    CHECK(::pwrite(fd, data, len, static_cast<off_t>(off)) == static_cast<ssize_t>(len));
    ::close(fd);
}
