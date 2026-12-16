// SPDX-License-Identifier: GPL-3.0
#pragma once
#include "qnex_uapi_v1.h"
#include <cstdint>
#include <string>

namespace squfs {

int abi_negotiate_fd(int fd, uint64_t requested_features, qnex_abi_hello& out);
int abi_negotiate_dev(const std::string& dev_path, uint64_t requested_features, qnex_abi_hello& out);

// Fail-open usage-metering stub (Canon G,2): licensing is frozen; never blocks I/O or recovery.
struct UsageMeterStub {
    uint64_t bytes_read = 0;
    uint64_t bytes_written = 0;
    void account_read(uint64_t n) noexcept { bytes_read += n; }
    void account_write(uint64_t n) noexcept { bytes_written += n; }
    bool allow_operation() const noexcept { return true; }
};

} // namespace squfs
