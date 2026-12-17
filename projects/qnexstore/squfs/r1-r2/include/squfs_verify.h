// SPDX-License-Identifier: GPL-3.0
#pragma once
#include "squfs01.h"
#include "squfs_image.h"
#include <cstdint>
#include <string>

namespace squfs {

struct VerifyReport {
    bool ok = false;
    bool degraded = false;
    bool used_backup = false;
    SbStatus primary_status = SbStatus::Corrupt;
    SbStatus backup_status = SbStatus::Corrupt;
    uint32_t quantum_bytes = 0;
    uint32_t extent_bytes = 0;
    uint64_t total_bytes = 0;
    uint64_t extent_count = 0;
    uint64_t extents_nonzero = 0;
    uint64_t quanta_nonzero = 0;
    uint32_t wal_empty = 0;
    uint32_t wal_prepared = 0;
    uint32_t wal_committed_pending = 0;
    uint32_t wal_applied = 0;
    uint32_t wal_invalid_headers = 0;
    uint32_t wal_payload_errors = 0;
    // Increment 04: metadata revision 1 integrity
    uint32_t meta_rev = 0;
    uint32_t meta_bitmap_quanta = 0;
    uint32_t meta_inode_quanta = 0;
    uint32_t meta_inode_count = 0;
    uint32_t meta_inodes_used = 0;
    uint64_t meta_extents_used = 0;
    uint32_t meta_dir_quanta = 0;
    uint32_t meta_errors = 0;
    bool root_ok = false;
    std::string error;
    std::string to_json() const;
};

int verify_image_ro(const std::string& path, VerifyReport& rep, bool via_qnex = false);

} // namespace squfs
