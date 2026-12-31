// SPDX-License-Identifier: GPL-3.0
#pragma once
#include "squfs_scsi.h"
#include <atomic>
#include <cstdint>
#include <array>
#include <mutex>
#include <string>

namespace squfs {

// File or block-device backend for the target layer: a raw image file or a
// /dev device (e.g. /dev/qnex-bound block device) behind IBlockDev.
// O_DIRECT is used by default (target data path avoids page-cache double
// buffering); pass direct=false for --buffered (loop files, filesystems
// without O_DIRECT support).
class FileBlockDev final : public IBlockDev {
public:
    FileBlockDev() = default;
    ~FileBlockDev() override;
    FileBlockDev(const FileBlockDev&) = delete;
    FileBlockDev& operator=(const FileBlockDev&) = delete;

    // open device; rw=false opens read-only. On success returns 0.
    int open(const std::string& path, bool rw, bool direct, std::string& err);

    BlockDevInfo info() const override { return bi_; }
    int read_blocks(uint64_t lba, uint32_t nblk, uint8_t* out) override;
    int write_blocks(uint64_t lba, uint32_t nblk, const uint8_t* in) override;
    int flush() override;

    int fd() const { return fd_; }

private:
    int io(bool write, uint64_t lba, uint32_t nblk, uint8_t* buf);
    int fd_ = -1;
    bool direct_ = false;
    BlockDevInfo bi_;
    void* bounce_ = nullptr; // 1 MiB, 4096-aligned; used when O_DIRECT meets unaligned callers
    std::mutex mu_;          // one I/O in flight per device (v1: single-LUN target)
};

// User-space iSCSI target (RFC 3720 subset) over ScsiEngine — qtafs
// handle_iscsi_conn design, M3/M4-proven on 4 OS: one listener, one thread per
// TCP connection, one initiator context per connection, single shared engine.
// v1 subset: no CHAP, no HeaderDigest/DataDigest, no multi-connection sessions,
// no task queuing (one outstanding command per connection).
class IscsiTarget {
public:
    IscsiTarget(IBlockDev* dev, IFence* fence, std::string product);
    ~IscsiTarget();
    IscsiTarget(const IscsiTarget&) = delete;
    IscsiTarget& operator=(const IscsiTarget&) = delete;

    // Bind and listen. port=0 selects an ephemeral port (tests); query port().
    int init(const std::string& ip, uint16_t port, std::string& err);
    uint16_t port() const { return port_; }
    int listen_fd() const { return lfd_; }

    // Accept loop; returns on request_stop(). Connection threads are detached.
    int run();
    void request_stop() { stop_.store(true); }

private:
    static void handle_conn(int c, IscsiTarget* self);
    IBlockDev* dev_;
    IFence* fence_;
    std::string product_;
    ScsiEngine eng_;
    // R2 (19.12): striped execution locks by LBA — команды разных диапазонов
    // параллельны, пересечения сериализуются; SYNC берёт все шарды по возрастанию.
    static constexpr size_t kEngShards = 16;
    static size_t eng_shard(uint64_t lba) { return (size_t)((lba >> 16) & (kEngShards - 1)); }
    std::array<std::mutex, kEngShards> eng_mu_;
    std::atomic<bool> stop_ { false };
    int lfd_ = -1;
    uint16_t port_ = 0;
};

} // namespace squfs
