// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-04: in-memory free-extent bitmap over the on-disk QNXBM01 quanta.
#pragma once
#include "squfs_meta.h"
#include <cstdint>
#include <set>
#include <vector>

namespace squfs {

class Image;

class Bitmap {
public:
    // Allocate an in-memory bitmap covering `capacity` data extents (zero-filled).
    // The backing bit array spans `quanta` 8 KiB quantum images (default: the
    // minimum area needed for `capacity`); alloc/free never touch extents
    // >= capacity even though the on-disk area may be larger.
    int reset(uint64_t capacity, uint32_t quanta = 0);
    // Decode and validate one on-disk quantum image (index qidx). Merges into bits_.
    int import_quantum(uint32_t qidx, const uint8_t image[SQUFS_QUANTUM_BYTES]);
    // Seal one quantum image (recomputes used_bits and the Streebog-256 checksum).
    int export_quantum(uint32_t qidx, uint8_t out[SQUFS_QUANTUM_BYTES]) const;

    int alloc(uint64_t& idx); // first-fit; -ENOSPC when capacity exhausted
    // Idempotent mark of one extent as used WITHOUT dirtying its quantum:
    // the mark stays session-only and is never persisted by commit().
    // 1.0.2 (EVO-TASK-D2-ROOTCAUSE): Fs::mount uses this to make raw WAL
    // data extents visible to the allocator after replay.
    int set(uint64_t idx); // 0 = marked (or already used); -EINVAL out of range
    // Allocate a specific run [start, start+count) of currently free extents
    // (marks their quanta dirty). -EINVAL/-ENOSPC when unavailable. Used by
    // the snapshot layer, whose payload run must be contiguous (ADR-116).
    int alloc_run(uint64_t start, uint64_t count);
    void free(uint64_t idx);
    bool get(uint64_t idx) const;
    bool has_free() const;
    uint64_t capacity() const { return capacity_; }
    uint64_t used() const { return used_; }
    uint32_t quantum_count() const;

    void mark_all_dirty();
    const std::set<uint32_t>& dirty() const { return dirty_; }
    void clear_dirty() { dirty_.clear(); }

private:
    uint64_t capacity_ = 0;
    std::vector<uint8_t> bits_; // quantum_count() * SQUFS_BM_BITS_BYTES
    uint64_t used_ = 0;
    std::set<uint32_t> dirty_;
};

} // namespace squfs
