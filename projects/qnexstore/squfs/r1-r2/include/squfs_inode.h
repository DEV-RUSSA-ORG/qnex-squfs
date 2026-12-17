// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-04: fixed-size inode table over the on-disk 8 KiB quanta.
#pragma once
#include "squfs_meta.h"
#include <cstdint>
#include <set>
#include <vector>

namespace squfs {

class InodeTable {
public:
    // Allocate an all-free table of `count` slots (slot 0 is never handed out).
    // The backing array spans `quanta` 8 KiB quantum images (default: the minimum
    // needed for `count` slots); alloc/release never touch slots >= count even
    // though the on-disk area may be larger.
    int reset(uint32_t count, uint32_t quanta = 0);
    // Decode and validate one on-disk quantum image (index qidx).
    int import_quantum(uint32_t qidx, const uint8_t image[SQUFS_QUANTUM_BYTES]);
    // Seal one quantum image (recomputes every used record's Streebog-256 checksum).
    int export_quantum(uint32_t qidx, uint8_t out[SQUFS_QUANTUM_BYTES]) const;

    int alloc(uint32_t& ino); // first free slot; -ENOSPC when the table is full
    void release(uint32_t ino); // back to the all-zero free record
    InodeV1* get(uint32_t ino);
    const InodeV1* get(uint32_t ino) const;
    bool has_free() const;
    uint32_t count() const { return count_; }
    uint32_t used() const { return used_; }
    uint32_t quantum_count() const { return static_cast<uint32_t>(inodes_.size() / SQUFS_INODES_PER_QUANT); }

    void mark_dirty(uint32_t ino);
    const std::set<uint32_t>& dirty() const { return dirty_; }
    void clear_dirty() { dirty_.clear(); }

private:
    std::vector<InodeV1> inodes_; // quantum_count() * SQUFS_INODES_PER_QUANT
    uint32_t count_ = 0;
    uint32_t used_ = 0;
    std::set<uint32_t> dirty_;
};

} // namespace squfs
