// SPDX-License-Identifier: GPL-3.0
#include "squfs_bitmap.h"
#include <cerrno>
#include <cstring>

namespace squfs {

uint32_t Bitmap::quantum_count() const {
    return static_cast<uint32_t>(bits_.size() / SQUFS_BM_BITS_BYTES);
}

int Bitmap::reset(uint64_t capacity, uint32_t quanta) {
    if (capacity == 0 || capacity > static_cast<uint64_t>(SQUFS_BM_CAPACITY) * 64) return -EINVAL;
    capacity_ = capacity;
    uint32_t q = (capacity + SQUFS_BM_CAPACITY - 1) / SQUFS_BM_CAPACITY;
    if (q == 0) q = 1;
    if (quanta != 0) {
        if (quanta < q) return -EINVAL;
        q = quanta;
    }
    bits_.assign(static_cast<size_t>(q) * SQUFS_BM_BITS_BYTES, 0);
    used_ = 0;
    dirty_.clear();
    return 0;
}

int Bitmap::import_quantum(uint32_t qidx, const uint8_t image[SQUFS_QUANTUM_BYTES]) {
    if (!image || bits_.empty()) return -EINVAL;
    if (qidx >= quantum_count()) return -EINVAL;
    BitmapQuantumV1 q{};
    std::memcpy(&q, image, sizeof(q));
    if (!validate_bitmap_quantum(q) || q.quantum_index != qidx) return -EIO;

    uint8_t* dst = bits_.data() + static_cast<size_t>(qidx) * SQUFS_BM_BITS_BYTES;
    // Rewind the previous contribution of this quantum, then merge the new image.
    uint64_t base = static_cast<uint64_t>(qidx) * SQUFS_BM_CAPACITY;
    for (uint32_t i = 0; i < SQUFS_BM_BITS_BYTES; ++i) {
        uint64_t ext = base + i * 8;
        if (ext >= capacity_) break;
        uint8_t old_mask = dst[i];
        for (int b = 0; b < 8 && ext + b < capacity_; ++b)
            if ((old_mask >> b) & 1) --used_;
    }
    std::memcpy(dst, q.bits, SQUFS_BM_BITS_BYTES);
    for (uint32_t i = 0; i < SQUFS_BM_BITS_BYTES; ++i) {
        uint64_t ext = base + i * 8;
        if (ext >= capacity_) break;
        uint8_t m = q.bits[i];
        for (int b = 0; b < 8 && ext + b < capacity_; ++b)
            if ((m >> b) & 1) ++used_;
    }
    return 0;
}

int Bitmap::export_quantum(uint32_t qidx, uint8_t out[SQUFS_QUANTUM_BYTES]) const {
    if (!out || bits_.empty() || qidx >= quantum_count()) return -EINVAL;
    BitmapQuantumV1 q{};
    std::memcpy(q.magic, SQUFS_BM_MAGIC, 8);
    q.version = SQUFS_VERSION;
    q.quantum_index = qidx;
    q.base_extent = static_cast<uint64_t>(qidx) * SQUFS_BM_CAPACITY;
    q.capacity_bits = SQUFS_BM_CAPACITY;
    std::memcpy(q.bits, bits_.data() + static_cast<size_t>(qidx) * SQUFS_BM_BITS_BYTES,
                SQUFS_BM_BITS_BYTES);
    uint64_t base = q.base_extent;
    uint32_t used = 0;
    for (uint32_t i = 0; i < SQUFS_BM_BITS_BYTES; ++i) {
        uint64_t ext = base + i * 8;
        if (ext >= capacity_) break;
        uint8_t m = q.bits[i];
        for (int b = 0; b < 8 && ext + b < capacity_; ++b)
            if ((m >> b) & 1) ++used;
    }
    q.used_bits = used;
    seal_bitmap_quantum(q);
    std::memcpy(out, &q, sizeof(q));
    return 0;
}

int Bitmap::set(uint64_t idx) {
    if (idx >= capacity_) return -EINVAL;
    const uint64_t byte = idx / 8;
    const uint8_t bit = static_cast<uint8_t>(1u << (idx % 8));
    if ((bits_[byte] & bit) == 0) {
        bits_[byte] |= bit;
        ++used_;
    }
    return 0;
}

int Bitmap::alloc(uint64_t& idx) {
    if (bits_.empty()) return -EINVAL;
    for (uint64_t e = 0; e < capacity_; ++e) {
        uint8_t& byte = bits_[static_cast<size_t>(e >> 3)];
        uint8_t mask = static_cast<uint8_t>(1u << (e & 7));
        if (!(byte & mask)) {
            byte |= mask;
            ++used_;
            dirty_.insert(static_cast<uint32_t>(e / SQUFS_BM_CAPACITY));
            idx = e;
            return 0;
        }
    }
    return -ENOSPC;
}

int Bitmap::alloc_run(uint64_t start, uint64_t count) {
    if (bits_.empty() || count == 0) return -EINVAL;
    if (start >= capacity_ || count > capacity_ - start) return -ENOSPC;
    for (uint64_t e = start; e < start + count; ++e)
        if (get(e)) return -ENOSPC;
    for (uint64_t e = start; e < start + count; ++e) {
        bits_[static_cast<size_t>(e >> 3)] |= static_cast<uint8_t>(1u << (e & 7));
        ++used_;
        dirty_.insert(static_cast<uint32_t>(e / SQUFS_BM_CAPACITY));
    }
    return 0;
}

void Bitmap::free(uint64_t idx) {
    if (bits_.empty() || idx >= capacity_) return;
    uint8_t& byte = bits_[static_cast<size_t>(idx >> 3)];
    uint8_t mask = static_cast<uint8_t>(1u << (idx & 7));
    if (byte & mask) {
        byte &= static_cast<uint8_t>(~mask);
        --used_;
        dirty_.insert(static_cast<uint32_t>(idx / SQUFS_BM_CAPACITY));
    }
}

bool Bitmap::get(uint64_t idx) const {
    if (bits_.empty() || idx >= capacity_) return false;
    return (bits_[static_cast<size_t>(idx >> 3)] >> (idx & 7)) & 1;
}

bool Bitmap::has_free() const {
    return used_ < capacity_;
}

void Bitmap::mark_all_dirty() {
    for (uint32_t q = 0; q < quantum_count(); ++q) dirty_.insert(q);
}

} // namespace squfs
