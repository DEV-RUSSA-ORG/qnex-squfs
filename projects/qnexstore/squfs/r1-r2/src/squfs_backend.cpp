// SPDX-License-Identifier: GPL-3.0
#include "squfs_backend.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <set>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/fs.h>
#endif
#include <unordered_map>

#ifndef O_DIRECT
#define O_DIRECT 00040000
#endif

namespace squfs {

namespace {

// ---- posix file backend ----
class FileBackend : public IBackend {
public:
    FileBackend(std::string path, bool want_direct) : path_(std::move(path)) {
        const int flags = O_RDWR | O_CREAT | O_CLOEXEC;
        if (want_direct) {
            fd_ = ::open(path_.c_str(), flags | O_DIRECT, 0600);
            if (fd_ >= 0) { direct_ = true; return; }
            if (errno != EINVAL && errno != EOPNOTSUPP && errno != ENOTSUP) return;  // real error
        }
        fd_ = ::open(path_.c_str(), flags, 0600);
    }
    ~FileBackend() override { if (fd_ >= 0) ::close(fd_); }
    bool ok() const { return fd_ >= 0; }
    const char* name() const override { return direct_ ? "file-direct" : "file"; }
    bool direct() const override { return direct_; }

    ssize_t pread(uint64_t off, void* buf, size_t len) override {
        ssize_t r = ::pread(fd_, buf, len, static_cast<off_t>(off));
        return r < 0 ? -errno : r;
    }
    ssize_t pwrite(uint64_t off, const void* buf, size_t len) override {
        ssize_t w = ::pwrite(fd_, buf, len, static_cast<off_t>(off));
        return w < 0 ? -errno : w;
    }
    int flush() override { return ::fdatasync(fd_) == 0 ? 0 : -errno; }
    int trim(uint64_t off, size_t len) override {
        if (len == 0) return 0;
#if defined(FALLOC_FL_PUNCH_HOLE) && defined(FALLOC_FL_KEEP_SIZE)
        if (::fallocate(fd_, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                        static_cast<off_t>(off), static_cast<off_t>(len)) == 0)
            return 0;
        return -errno;
#else
        (void)off;
        return -EOPNOTSUPP;
#endif
    }
    uint64_t size() const override {
        struct stat st {};
        return ::fstat(fd_, &st) == 0 ? uint64_t(st.st_size) : 0;
    }
private:
    std::string path_;
    int fd_ = -1;
    bool direct_ = false;
};

// ---- block backend (blkdev or regular-file loop emulation) ----
class BlockBackend : public IBackend {
public:
    BlockBackend(std::string dev, bool want_direct) : dev_(std::move(dev)) {
        const int flags = O_RDWR | O_CLOEXEC;
        if (want_direct) {
            fd_ = ::open(dev_.c_str(), flags | O_DIRECT);
            if (fd_ >= 0) { direct_ = true; }
            else if (errno != EINVAL && errno != EOPNOTSUPP && errno != ENOTSUP) return;
        }
        if (fd_ < 0) fd_ = ::open(dev_.c_str(), flags);
        if (fd_ < 0) return;
#ifdef BLKSSZGET
        int lb = 0;
        if (::ioctl(fd_, BLKSSZGET, &lb) == 0 && lb > 0) lb_ = unsigned(lb);
#endif
    }
    ~BlockBackend() override { if (fd_ >= 0) ::close(fd_); }
    bool ok() const { return fd_ >= 0; }
    const char* name() const override { return direct_ ? "block-direct" : "block"; }
    bool direct() const override { return direct_; }

    ssize_t pread(uint64_t off, void* buf, size_t len) override {
        ssize_t r = ::pread(fd_, buf, len, static_cast<off_t>(off));
        return r < 0 ? -errno : r;
    }
    ssize_t pwrite(uint64_t off, const void* buf, size_t len) override {
        ssize_t w = ::pwrite(fd_, buf, len, static_cast<off_t>(off));
        return w < 0 ? -errno : w;
    }
    int flush() override { return ::fdatasync(fd_) == 0 ? 0 : -errno; }
    int trim(uint64_t off, size_t len) override {
        if (len == 0) return 0;
#ifdef BLKDISCARD
        uint64_t range[2] = { off, (len / lb_) * lb_ };
        if (range[1] && ::ioctl(fd_, BLKDISCARD, &range) == 0) return 0;
#endif
#if defined(FALLOC_FL_PUNCH_HOLE) && defined(FALLOC_FL_KEEP_SIZE)
        if (::fallocate(fd_, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                        static_cast<off_t>(off), static_cast<off_t>(len)) == 0)
            return 0;
#endif
        return -EOPNOTSUPP;
    }
    uint64_t size() const override {
#ifdef BLKGETSIZE64
        uint64_t bytes = 0;
        if (::ioctl(fd_, BLKGETSIZE64, &bytes) == 0) return bytes;
#endif
        struct stat st {};
        return ::fstat(fd_, &st) == 0 ? uint64_t(st.st_size) : 0;
    }
private:
    std::string dev_;
    int fd_ = -1;
    bool direct_ = false;
    unsigned lb_ = 512;
};

// ---- tape-stub backend: sequential medium with index positioning ----
// Record on the medium: { "QTAP1"(5), u32 idx, u32 len, data[len] } — 13-byte
// header, self-describing length. Writes append at the current end of the
// medium (sequential, like an LTO drive in write mode); reads position through
// the in-memory index rebuilt by scanning the medium (LOCATE by record number);
// trim invalidates the index entry (the bytes stay, unreachable).
class TapeStubBackend : public IBackend {
public:
    explicit TapeStubBackend(std::string path) : path_(std::move(path)) {
        fd_ = ::open(path_.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd_ < 0) return;
        // rebuild the positioning index by scanning the medium
        struct stat st {};
        if (::fstat(fd_, &st) != 0) return;
        uint64_t pos = 0, end = uint64_t(st.st_size);
        while (pos + 13 <= end) {
            uint8_t hdr[13];
            if (::pread(fd_, hdr, sizeof(hdr), static_cast<off_t>(pos)) != (ssize_t)sizeof(hdr)) break;
            if (std::memcmp(hdr, "QTAP1", 5) != 0) break;      // garbage/EOF: stop scan
            uint32_t idx = uint32_t(hdr[5]) | (uint32_t(hdr[6]) << 8) |
                           (uint32_t(hdr[7]) << 16) | (uint32_t(hdr[8]) << 24);
            uint32_t len = uint32_t(hdr[9]) | (uint32_t(hdr[10]) << 8) |
                           (uint32_t(hdr[11]) << 16) | (uint32_t(hdr[12]) << 24);
            idx_pos_[idx] = pos;
            idx_len_[idx] = len;
            pos += 13 + len;
        }
    }
    ~TapeStubBackend() override { if (fd_ >= 0) ::close(fd_); }
    bool ok() const { return fd_ >= 0; }
    const char* name() const override { return "tape-stub"; }

    ssize_t pread(uint64_t offset, void* buf, size_t len) override {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = idx_pos_.find(uint32_t(offset));
        if (it == idx_pos_.end() || dead_.count(uint32_t(offset))) return -ENODATA;
        uint32_t rlen = idx_len_[uint32_t(offset)];
        size_t want = len < rlen ? len : rlen;
        ssize_t r = ::pread(fd_, buf, want, static_cast<off_t>(it->second + 13));
        return r < 0 ? -errno : r;
    }
    ssize_t pwrite(uint64_t offset, const void* buf, size_t len) override {
        // sequential medium: the new record version is appended at the end and
        // the index re-points to it (older bytes stay as unreachable gaps)
        std::lock_guard<std::mutex> lk(mu_);
        uint8_t hdr[13];
        std::memcpy(hdr, "QTAP1", 5);
        uint32_t idx = uint32_t(offset);
        hdr[5] = uint8_t(idx); hdr[6] = uint8_t(idx >> 8);
        hdr[7] = uint8_t(idx >> 16); hdr[8] = uint8_t(idx >> 24);
        hdr[9] = uint8_t(len); hdr[10] = uint8_t(len >> 8);
        hdr[11] = uint8_t(len >> 16); hdr[12] = uint8_t(len >> 24);
        struct stat st {};
        uint64_t pos = (::fstat(fd_, &st) == 0) ? uint64_t(st.st_size) : 0;
        if (::pwrite(fd_, hdr, sizeof(hdr), static_cast<off_t>(pos)) != (ssize_t)sizeof(hdr)) return -EIO;
        ssize_t w = ::pwrite(fd_, buf, len, static_cast<off_t>(pos + 13));
        if (w < 0) return -errno;
        idx_pos_[idx] = pos;
        idx_len_[idx] = uint32_t(w);
        dead_.erase(idx);
        return w;
    }
    int flush() override { return ::fdatasync(fd_) == 0 ? 0 : -errno; }
    int trim(uint64_t offset, size_t len) override {
        (void)len;   // erase-invalidate: the medium is not rewound
        std::lock_guard<std::mutex> lk(mu_);
        dead_.insert(uint32_t(offset));
        return 0;
    }
    uint64_t size() const override {
        struct stat st {};
        return ::fstat(fd_, &st) == 0 ? uint64_t(st.st_size) : 0;
    }
private:
    std::string path_;
    int fd_ = -1;
    std::mutex mu_;
    std::unordered_map<uint32_t, uint64_t> idx_pos_;
    std::unordered_map<uint32_t, uint32_t> idx_len_;
    std::set<uint32_t> dead_;
};

} // namespace

std::unique_ptr<IBackend> make_file_backend(const std::string& path, bool direct, std::string* err) {
    auto b = std::make_unique<FileBackend>(path, direct);
    if (!b->ok()) {
        if (err) *err = "file backend '" + path + "': " + std::strerror(errno);
        return nullptr;
    }
    return b;
}

std::unique_ptr<IBackend> make_block_backend(const std::string& dev, bool direct, std::string* err) {
    struct stat st {};
    if (::stat(dev.c_str(), &st) != 0) {
        if (err) *err = "block backend '" + dev + "': " + std::strerror(errno);
        return nullptr;
    }
    if (!S_ISBLK(st.st_mode) && !S_ISREG(st.st_mode)) {
        if (err) *err = "block backend '" + dev + "': not a block device or regular file";
        return nullptr;
    }
    auto b = std::make_unique<BlockBackend>(dev, direct);
    if (!b->ok()) {
        if (err) *err = "block backend '" + dev + "': open failed: " + std::strerror(errno);
        return nullptr;
    }
    if (S_ISREG(st.st_mode) && b->size() == 0) {
        // regular-file emulation of a device: pre-size so alignment has room
        if (::truncate(dev.c_str(), 8 * 1024 * 1024) != 0) {
            if (err) *err = "block backend '" + dev + "': cannot pre-size emulation file";
            return nullptr;
        }
    }
    return b;
}

std::unique_ptr<IBackend> make_tape_stub_backend(const std::string& path, std::string* err) {
    auto b = std::make_unique<TapeStubBackend>(path);
    if (!b->ok()) {
        if (err) *err = "tape-stub backend '" + path + "': open failed: " + std::strerror(errno);
        return nullptr;
    }
    return b;
}

} // namespace squfs
