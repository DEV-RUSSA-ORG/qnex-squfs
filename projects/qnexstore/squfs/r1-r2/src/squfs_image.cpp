// SPDX-License-Identifier: GPL-3.0
#include "squfs_image.h"
#include "squfs_crypto.h"
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/random.h>
#include <unistd.h>

namespace squfs {

static void sb_checksums(const SuperblockV1& in, uint8_t& secded, uint32_t& crc, uint8_t hash[32]) {
    uint8_t buf[192];
    std::memcpy(buf, &in, sizeof(buf));
    std::memset(buf + 20, 0, 4);
    buf[148] = 0;
    std::memset(buf + 160, 0, 32);

    uint8_t body[20 + 124];
    std::memcpy(body, buf, 20);
    std::memcpy(body + 20, buf + 24, 124);
    secded = secded32_encode(body, sizeof(body));

    buf[148] = secded;
    crc = crc32c(buf, 20) ^ crc32c(buf + 24, 160 - 24);
    std::memcpy(buf + 20, &crc, 4);
    streebog256(buf, 160, hash);
}

void seal_sb(SuperblockV1& sb) {
    uint8_t hash[32];
    uint8_t secded = 0;
    uint32_t crc = 0;
    sb_checksums(sb, secded, crc, hash);
    sb.secded = secded;
    sb.header_crc32c = crc;
    std::memcpy(sb.streebog256, hash, 32);
}

SbStatus validate_sb(const SuperblockV1& sb, uint64_t file_bytes) {
    if (std::memcmp(sb.magic, SQUFS_MAGIC, 8) != 0) return SbStatus::Corrupt;
    if (sb.version != SQUFS_VERSION) return SbStatus::BadVersion;
    if (!valid_geometry(sb.quantum_bytes, sb.extent_bytes)) return SbStatus::BadGeometry;
    if (sb.total_bytes != file_bytes || file_bytes < SQUFS_DATA_OFFSET + SQUFS_MIN_EXTENTS * SQUFS_EXTENT_BYTES ||
        (file_bytes % SQUFS_EXTENT_BYTES) != 0) return SbStatus::BadGeometry;
    if (sb.wal_offset != SQUFS_WAL_OFFSET || sb.wal_quanta != SQUFS_WAL_QUANTA || sb.data_offset != SQUFS_DATA_OFFSET)
        return SbStatus::BadGeometry;
    if (sb.extent_count != (file_bytes - SQUFS_DATA_OFFSET) / SQUFS_EXTENT_BYTES) return SbStatus::BadGeometry;

    uint8_t secded = 0, hash[32];
    uint32_t crc = 0;
    sb_checksums(sb, secded, crc, hash);
    if (secded != sb.secded) return SbStatus::Corrupt;
    if (crc != sb.header_crc32c) return SbStatus::Corrupt;
    if (std::memcmp(hash, sb.streebog256, 32) != 0) return SbStatus::Corrupt;
    return SbStatus::Ok;
}

static void wal_header_checksums(const WalTxnHeaderV1& in, uint8_t& secded, uint32_t& crc) {
    uint8_t buf[400];
    std::memcpy(buf, &in, sizeof(buf));
    std::memset(buf + 36, 0, 4);
    buf[392] = 0;
    secded = secded32_encode(buf, 36) ^ secded32_encode(buf + 40, 400 - 40);
    crc = crc32c(buf, 36) ^ crc32c(buf + 40, 400 - 40);
}

void seal_wal_header(WalTxnHeaderV1& h) {
    uint8_t secded = 0;
    uint32_t crc = 0;
    h.header_crc32c = 0;
    h.secded = 0;
    wal_header_checksums(h, secded, crc);
    h.secded = secded;
    h.header_crc32c = crc;
}

bool validate_wal_header(const WalTxnHeaderV1& h) {
    if (std::memcmp(h.magic, SQUFS_WAL_MAGIC, 8) != 0) return false;
    if (h.version != SQUFS_VERSION) return false;
    if (h.state < WAL_ST_PREPARED || h.state > WAL_ST_APPLIED) return false;
    if ((h.extent_offset % SQUFS_EXTENT_BYTES) != 0 || h.extent_offset < SQUFS_DATA_OFFSET) return false;
    if ((h.valid_mask & ~0xffu) != 0 || h.valid_mask == 0) return false;
    uint8_t secded = 0;
    uint32_t crc = 0;
    wal_header_checksums(h, secded, crc);
    return secded == h.secded && crc == h.header_crc32c;
}

bool wal_header_all_zero(const WalTxnHeaderV1& h) {
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&h);
    for (size_t i = 0; i < sizeof(h); ++i) if (p[i] != 0) return false;
    return true;
}

Image::~Image() { close(); }

void Image::close() {
    if (fd_ >= 0) { ::close(fd_); fd_ = -1; }
    writable_ = false;
}

int Image::create(const std::string& path, uint64_t total_bytes, const std::string& label, std::string& err) {
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0) {
        if (S_ISBLK(st.st_mode)) { err = "refused: block device is forbidden in increment-01"; return -EPERM; }
        if (!S_ISREG(st.st_mode)) { err = "refused: target exists and is not a regular file"; return -EINVAL; }
        err = "refused: image already exists (use a new synthetic path)";
        return -EEXIST;
    }
    if (total_bytes < SQUFS_DATA_OFFSET + SQUFS_MIN_EXTENTS * SQUFS_EXTENT_BYTES ||
        (total_bytes % SQUFS_EXTENT_BYTES) != 0) {
        err = "invalid total_bytes: must be a multiple of 65536 (>= 1179648)";
        return -EINVAL;
    }
    int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) { err = std::string("open failed: ") + std::strerror(errno); return -errno; }

    SuperblockV1 sb{};
    std::memcpy(sb.magic, SQUFS_MAGIC, 8);
    sb.version = SQUFS_VERSION;
    sb.quantum_bytes = SQUFS_QUANTUM_BYTES;
    sb.extent_bytes = SQUFS_EXTENT_BYTES;
    if (getrandom(sb.uuid, sizeof(sb.uuid), 0) != (ssize_t)sizeof(sb.uuid)) {
        for (size_t i = 0; i < sizeof(sb.uuid); ++i) sb.uuid[i] = static_cast<uint8_t>(0x51 + i);
    }
    sb.total_bytes = total_bytes;
    sb.wal_offset = SQUFS_WAL_OFFSET;
    sb.wal_quanta = SQUFS_WAL_QUANTA;
    sb.data_offset = SQUFS_DATA_OFFSET;
    sb.extent_count = (total_bytes - SQUFS_DATA_OFFSET) / SQUFS_EXTENT_BYTES;
    std::snprintf(sb.label, sizeof(sb.label), "%s", label.c_str());
    sb.seq = 1;
    seal_sb(sb);

    uint8_t q[SQUFS_QUANTUM_BYTES]{};
    std::memcpy(q, &sb, sizeof(sb));
    bool ok = ::pwrite(fd, q, sizeof(q), SQUFS_SB_OFFSET_PRIM) == (ssize_t)sizeof(q);
    ok = ok && ::pwrite(fd, q, sizeof(q), SQUFS_SB_OFFSET_BAK) == (ssize_t)sizeof(q);
    std::memset(q, 0, sizeof(q));
    uint64_t wal_bytes = static_cast<uint64_t>(SQUFS_WAL_QUANTA) * SQUFS_QUANTUM_BYTES;
    for (uint64_t off = 0; ok && off < wal_bytes; off += SQUFS_QUANTUM_BYTES)
        ok = ::pwrite(fd, q, sizeof(q), SQUFS_WAL_OFFSET + off) == (ssize_t)sizeof(q);
    if (ok && ::ftruncate(fd, static_cast<off_t>(total_bytes)) != 0) ok = false;
    if (ok && ::fdatasync(fd) != 0) ok = false;
    int saved = errno;
    ::close(fd);
    if (!ok) { err = std::string("write failed: ") + std::strerror(saved); return -EIO; }
    return 0;
}

static SbStatus load_sb(int fd, uint64_t offset, uint64_t file_bytes, SuperblockV1& out) {
    uint8_t q[SQUFS_QUANTUM_BYTES];
    ssize_t r = ::pread(fd, q, sizeof(q), static_cast<off_t>(offset));
    if (r != static_cast<ssize_t>(sizeof(q))) return SbStatus::Corrupt;
    std::memcpy(&out, q, sizeof(out));
    return validate_sb(out, file_bytes);
}

int Image::open_common(const std::string& path, bool rw, std::string& err) {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) { err = "image not found"; return -ENOENT; }
    if (S_ISBLK(st.st_mode)) { err = "refused: block device is forbidden in increment-01"; return -EPERM; }
    if (!S_ISREG(st.st_mode)) { err = "refused: not a regular file"; return -EINVAL; }
    int fd = ::open(path.c_str(), (rw ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    if (fd < 0) { err = std::strerror(errno); return -errno; }
    close();
    fd_ = fd;
    writable_ = rw;
    uint64_t file_bytes = static_cast<uint64_t>(st.st_size);
    if (file_bytes < SQUFS_DATA_OFFSET + SQUFS_MIN_EXTENTS * SQUFS_EXTENT_BYTES ||
        (file_bytes % SQUFS_EXTENT_BYTES) != 0) {
        err = "bad image size: must be a 64 KiB multiple >= 1179648";
        close();
        return -EINVAL;
    }
    SuperblockV1 prim{}, bak{};
    info_.primary_status = load_sb(fd_, SQUFS_SB_OFFSET_PRIM, file_bytes, prim);
    info_.backup_status = load_sb(fd_, SQUFS_SB_OFFSET_BAK, file_bytes, bak);
    info_.used_backup = false;
    if (info_.primary_status == SbStatus::Ok) {
        info_.sb = prim;
    } else if (info_.backup_status == SbStatus::Ok) {
        info_.sb = bak;
        info_.used_backup = true;
    } else {
        err = "no valid superblock (primary and backup failed validation)";
        SbStatus ps = info_.primary_status, bs = info_.backup_status;
        close();
        return (ps == SbStatus::BadGeometry || bs == SbStatus::BadGeometry) ? -EINVAL : -EIO;
    }
    info_.next_seq = static_cast<uint64_t>(info_.sb.seq);
    return 0;
}

int Image::open_rw(const std::string& path, std::string& err) {
    return open_common(path, true, err);
}

int Image::open_ro(const std::string& path, std::string& err) {
    return open_common(path, false, err);
}

int Image::read_at(uint64_t offset, void* buf, size_t len) {
    if (fd_ < 0) return -EBADF;
    if (len == 0) return 0;
    ssize_t r = ::pread(fd_, buf, len, static_cast<off_t>(offset));
    return r == static_cast<ssize_t>(len) ? 0 : -EIO;
}

int Image::write_at(uint64_t offset, const void* buf, size_t len) {
    if (!writable_) return -EPERM;
    ssize_t w = ::pwrite(fd_, buf, len, static_cast<off_t>(offset));
    return w == static_cast<ssize_t>(len) ? 0 : -EIO;
}

int Image::sync() {
    if (!writable_) return 0;
    return ::fdatasync(fd_) == 0 ? 0 : -EIO;
}

} // namespace squfs
