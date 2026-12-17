// SPDX-License-Identifier: GPL-3.0
#include "squfs_inode.h"
#include <cerrno>
#include <cstring>

namespace squfs {

int InodeTable::reset(uint32_t count, uint32_t quanta) {
    if (count < 2 || count > 1024u * 1024u) return -EINVAL;
    count_ = count;
    uint32_t q = (count + SQUFS_INODES_PER_QUANT - 1) / SQUFS_INODES_PER_QUANT;
    if (q == 0) q = 1;
    if (quanta != 0) {
        if (quanta < q) return -EINVAL;
        q = quanta;
    }
    inodes_.assign(static_cast<size_t>(q) * SQUFS_INODES_PER_QUANT, InodeV1{});
    used_ = 0;
    dirty_.clear();
    return 0;
}

int InodeTable::import_quantum(uint32_t qidx, const uint8_t image[SQUFS_QUANTUM_BYTES]) {
    if (!image || inodes_.empty() || qidx >= quantum_count()) return -EINVAL;
    const InodeV1* recs = reinterpret_cast<const InodeV1*>(image);
    for (uint32_t s = 0; s < SQUFS_INODES_PER_QUANT; ++s) {
        if (!validate_inode(recs[s])) return -EIO;
    }
    for (uint32_t s = 0; s < SQUFS_INODES_PER_QUANT; ++s) {
        InodeV1& dst = inodes_[static_cast<size_t>(qidx) * SQUFS_INODES_PER_QUANT + s];
        if (dst.state == 1) --used_;
        dst = recs[s];
        if (dst.state == 1) ++used_;
    }
    return 0;
}

int InodeTable::export_quantum(uint32_t qidx, uint8_t out[SQUFS_QUANTUM_BYTES]) const {
    if (!out || inodes_.empty() || qidx >= quantum_count()) return -EINVAL;
    InodeV1 sealed[SQUFS_INODES_PER_QUANT]{};
    for (uint32_t s = 0; s < SQUFS_INODES_PER_QUANT; ++s) {
        sealed[s] = inodes_[static_cast<size_t>(qidx) * SQUFS_INODES_PER_QUANT + s];
        if (sealed[s].state == 1) seal_inode(sealed[s]);
    }
    std::memcpy(out, sealed, sizeof(sealed));
    return 0;
}

int InodeTable::alloc(uint32_t& ino) {
    if (inodes_.empty()) return -EINVAL;
    for (uint32_t i = 1; i < count_; ++i) {
        if (inodes_[i].state == 0) {
            inodes_[i] = InodeV1{};
            inodes_[i].state = 1;
            ++used_;
            mark_dirty(i);
            ino = i;
            return 0;
        }
    }
    return -ENOSPC;
}

void InodeTable::release(uint32_t ino) {
    if (ino == 0 || ino >= count_) return;
    if (inodes_[ino].state == 1) --used_;
    inodes_[ino] = InodeV1{};
    mark_dirty(ino);
}

InodeV1* InodeTable::get(uint32_t ino) {
    if (ino == 0 || ino >= count_) return nullptr;
    return &inodes_[ino];
}

const InodeV1* InodeTable::get(uint32_t ino) const {
    if (ino == 0 || ino >= count_) return nullptr;
    return &inodes_[ino];
}

bool InodeTable::has_free() const {
    return used_ < count_ - 1; // slot 0 is never handed out
}

void InodeTable::mark_dirty(uint32_t ino) {
    if (inodes_.empty() || ino >= count_) return;
    dirty_.insert(ino / SQUFS_INODES_PER_QUANT);
}

} // namespace squfs
