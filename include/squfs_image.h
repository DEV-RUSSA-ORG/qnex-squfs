// SPDX-License-Identifier: GPL-3.0
#pragma once
#include "squfs01.h"
#include "squfs_meta.h"
#include <cstdint>
#include <string>
#include <vector>

namespace squfs {

enum class SbStatus { Ok, Corrupt, BadVersion, BadGeometry };

struct OpenInfo {
    SuperblockV1 sb{};
    bool used_backup = false;
    SbStatus primary_status = SbStatus::Corrupt;
    SbStatus backup_status = SbStatus::Corrupt;
    uint64_t next_seq = 1;
};

void seal_sb(SuperblockV1& sb);
// Validates and, on a single-bit error, repairs sb in place (SECDED correction
// before CRC32C/Streebog). *corrected (if given) reports an in-memory repair.
SbStatus validate_sb(SuperblockV1& sb, uint64_t file_bytes, bool* corrected = nullptr);
void seal_wal_header(WalTxnHeaderV1& h);
// Same contract as validate_sb for one WAL txn header.
bool validate_wal_header(WalTxnHeaderV1& h, bool* corrected = nullptr);
bool wal_header_all_zero(const WalTxnHeaderV1& h);

class Image {
public:
    Image() = default;
    ~Image();
    Image(const Image&) = delete;
    Image& operator=(const Image&) = delete;

    // Increment 04: regular-file images are created with metadata revision 1
    // (free-extent bitmap + fixed inode table + QNXDIR01 root directory).
    // inodes == 0 selects the default table size heuristic.
    static int create(const std::string& path, uint64_t total_bytes, const std::string& label,
                      std::string& err, uint32_t inodes = 0);
    int open_rw(const std::string& path, std::string& err);
    int open_ro(const std::string& path, std::string& err);
    // Increment 02: attach a synthetic block device (loop/ram/virtio) exclusively through /dev/qnex.
    int open_qnex_block(const std::string& blk_path, bool rw, bool allow_blank, std::string& err);
    int init_superblocks(uint64_t total_bytes, const std::string& label, std::string& err);
    void close();

    int fd() const { return fd_; }
    bool via_qnex() const { return qfd_ >= 0; }
    uint32_t epoch() const { return epoch_; }
    uint32_t owner_id() const { return owner_id_; }
    const OpenInfo& info() const { return info_; }
    bool writable() const { return writable_; }

    int read_at(uint64_t offset, void* buf, size_t len);
    int write_at(uint64_t offset, const void* buf, size_t len);
    int sync();

private:
    int open_common(const std::string& path, bool rw, std::string& err);
    void reset_info();
    int fd_ = -1;
    int qfd_ = -1;
    int blk_fd_ = -1;
    uint32_t epoch_ = 0;
    uint32_t owner_id_ = 0;
    bool writable_ = false;
    OpenInfo info_;
};

} // namespace squfs
