// SPDX-License-Identifier: GPL-3.0
#pragma once
#include "qnex_uapi_v1.h"
#include <cstdint>
#include <string>

namespace squfs {

int abi_negotiate_fd(int fd, uint64_t requested_features, qnex_abi_hello& out);
int abi_negotiate_dev(const std::string& dev_path, uint64_t requested_features, qnex_abi_hello& out);

// Increment 02: user-space wrappers for /dev/qnex kernel block data path.
int qnex_ioctl_attach(int qfd, int blk_fd, qnex_attach_req& out);
int qnex_ioctl_detach(int qfd, qnex_stats_resp& out);
int qnex_ioctl_acquire(int qfd, uint32_t expected_epoch, qnex_owner_req& out);
int qnex_ioctl_transfer(int qfd, uint32_t epoch, uint32_t owner_id, uint32_t target, qnex_owner_req& out);
int qnex_ioctl_release(int qfd, uint32_t epoch, uint32_t owner_id, qnex_owner_req& out);
int qnex_ioctl_io(int qfd, bool write, uint32_t epoch, uint32_t owner_id,
                  uint64_t offset, uint32_t length, void* buf, uint64_t& ack_seq);
int qnex_ioctl_sync(int qfd, qnex_stats_resp& out);
int qnex_ioctl_set_fault(int qfd, uint32_t mode);
int qnex_ioctl_hash(int qfd, const void* data, uint32_t len, uint8_t digest[32]);
int qnex_ioctl_stats(int qfd, qnex_stats_resp& out);

// Fail-open usage-metering stub (Canon G,2): licensing is frozen; never blocks I/O or recovery.
struct UsageMeterStub {
    uint64_t bytes_read = 0;
    uint64_t bytes_written = 0;
    void account_read(uint64_t n) noexcept { bytes_read += n; }
    void account_write(uint64_t n) noexcept { bytes_written += n; }
    bool allow_operation() const noexcept { return true; }
};

} // namespace squfs
