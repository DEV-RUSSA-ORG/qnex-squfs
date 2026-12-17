// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-04: QNXDIR01 directory — packed variable-length entries in 8 KiB
// quanta, up to 8 direct 64 KiB extents per directory. Stored names are indexed by
// their Streebog-256 hash; the checksum of every quantum covers the whole 8 KiB.
#pragma once
#include "squfs_meta.h"
#include "squfs_inode.h"
#include "squfs_bitmap.h"
#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace squfs {

class Image;

struct DirEntryView {
    uint32_t ino = 0;
    uint32_t flags = 0; // SQUFS_ENT_F_REG / SQUFS_ENT_F_FDIR
    std::string name;
};

class Dir {
public:
    // Load and validate all quanta of the directory inode (-EIO on any checksum
    // or magic mismatch). The table/bitmap pointers let the directory grow by
    // allocating data extents and updating its own inode record.
    int load(Image& img, uint64_t data_offset, InodeTable* itab, Bitmap* bitmap, uint32_t ino);

    int lookup(const std::string& name, uint32_t& ino) const;
    int insert(const std::string& name, uint32_t ino, uint32_t flags); // -EEXIST / -ENOSPC / -EINVAL
    int remove(const std::string& name, uint32_t* ino_out = nullptr);  // -ENOENT

    uint32_t ino() const { return ino_; }
    const std::vector<uint32_t>& extents() const { return extents_; }
    uint32_t quantum_count() const { return static_cast<uint32_t>(quanta_used_.size()); }
    uint64_t free_bytes() const;
    bool can_insert(uint32_t entry_bytes) const;   // space-wise, ignoring the bitmap
    bool would_allocate(uint32_t entry_bytes) const; // insert needs a new data extent

    // Flattened entry list in on-disk order (quantum by quantum).
    std::vector<DirEntryView> entries() const;

    bool is_dirty() const { return !dirty_.empty(); }
    const std::map<uint32_t, std::array<uint8_t, SQUFS_QUANTUM_BYTES>>& dirty_images() const {
        return dirty_;
    }
    void clear_dirty() { dirty_.clear(); }
    // Serialize (and seal) any loaded quantum; used by integrity self-checks.
    int export_quantum(uint32_t linear_q, uint8_t out[SQUFS_QUANTUM_BYTES]) const;
    // Increment 06 (ADR-116): true when the on-disk quantum is still all-zero
    // (lazily formatted, never sealed) — snapshot copying skips such quanta.
    bool quantum_is_unwritten(uint32_t linear_q) const;
    // Rename pre-check (same-directory moves): would an entry of
    // `new_entry_bytes` fit after removing `name`? Precise first-fit
    // simulation; rename must fail before mutating if this is false.
    bool would_fit_after_remove(const std::string& name, uint32_t new_entry_bytes) const;
    // Precise first-fit: does an entry of `entry_bytes` fit right now
    // (existing quantum room, or a new extent below the 8-extent cap)?
    bool can_fit(uint32_t entry_bytes) const;

private:
    int decode_quantum(const uint8_t image[SQUFS_QUANTUM_BYTES], uint32_t linear_q);
    int seal_into(uint32_t linear_q, uint8_t out[SQUFS_QUANTUM_BYTES]) const;
    void touch_inode();

    uint32_t ino_ = 0;
    InodeTable* itab_ = nullptr;
    Bitmap* bitmap_ = nullptr;
    uint64_t data_offset_ = 0;
    std::vector<uint32_t> extents_;
    std::vector<uint32_t> quanta_used_;                       // bytes used per quantum
    std::vector<std::vector<DirEntryView>> quanta_entries_;   // entries per quantum
    std::vector<bool> quanta_unwritten_;                      // all-zero on disk (lazy format)
    std::map<uint32_t, std::array<uint8_t, SQUFS_QUANTUM_BYTES>> dirty_;
};

bool valid_leaf_name(const std::string& name);

} // namespace squfs
