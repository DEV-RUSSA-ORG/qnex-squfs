// SPDX-License-Identifier: GPL-3.0
#include "squfs_meta.h"
#include "squfs_crypto.h"
#include <cstring>

namespace squfs {

static uint32_t round_up_8(uint32_t v) { return (v + 7u) & ~7u; }

bool meta_compute_layout(uint64_t total_bytes, uint32_t inodes, MetaLayoutV1& out) {
    if (total_bytes < SQUFS_DATA_OFFSET + SQUFS_MIN_EXTENTS * SQUFS_EXTENT_BYTES ||
        (total_bytes % SQUFS_EXTENT_BYTES) != 0)
        return false;

    uint64_t n = inodes ? inodes : total_bytes / (256 * 1024);
    if (!inodes) {
        if (n < 64) n = 64;
        if (n > 8192) n = 8192;
    }
    if (n < 2 || n > 1024u * 1024u) return false;

    MetaLayoutV1 m{};
    m.meta_rev = SQUFS_META_REV1;
    m.inode_count = static_cast<uint32_t>(n);
    m.inode_quanta = round_up_8((m.inode_count + SQUFS_INODES_PER_QUANT - 1) / SQUFS_INODES_PER_QUANT);
    m.bitmap_quanta = 8;
    // Converge: the bitmap area size depends on the data extent count, which depends
    // on the total metadata area size. Two passes always settle.
    for (int i = 0; i < 8; ++i) {
        uint64_t data_off = meta_data_offset(m);
        if (data_off >= total_bytes) return false;
        uint64_t ec = (total_bytes - data_off) / SQUFS_EXTENT_BYTES;
        uint32_t need = (ec + SQUFS_BM_CAPACITY - 1) / SQUFS_BM_CAPACITY;
        uint32_t k = round_up_8(need < 8 ? 8 : need);
        if (k == m.bitmap_quanta && i > 0) break;
        m.bitmap_quanta = k;
    }
    uint64_t data_off = meta_data_offset(m);
    if (data_off >= total_bytes ||
        (total_bytes - data_off) / SQUFS_EXTENT_BYTES == 0)
        return false;
    out = m;
    return true;
}

static void quantum_checksum(const void* q, size_t len, uint8_t hash_out[32], const uint8_t* hash_field) {
    uint8_t buf[SQUFS_QUANTUM_BYTES];
    std::memcpy(buf, q, len);
    std::memset(buf + (hash_field - static_cast<const uint8_t*>(q)), 0, 32);
    streebog256(buf, len, hash_out);
}

void seal_bitmap_quantum(BitmapQuantumV1& q) {
    std::memset(q.reserved, 0, sizeof(q.reserved));
    uint8_t h[32];
    quantum_checksum(&q, sizeof(q), h, q.streebog256);
    std::memcpy(q.streebog256, h, 32);
}

bool validate_bitmap_quantum(const BitmapQuantumV1& q) {
    if (std::memcmp(q.magic, SQUFS_BM_MAGIC, 8) != 0) return false;
    if (q.version != SQUFS_VERSION) return false;
    if (q.capacity_bits != SQUFS_BM_CAPACITY) return false;
    if (q.base_extent != static_cast<uint64_t>(q.quantum_index) * SQUFS_BM_CAPACITY) return false;
    uint8_t h[32];
    quantum_checksum(&q, sizeof(q), h, q.streebog256);
    return std::memcmp(h, q.streebog256, 32) == 0;
}

void seal_inode(InodeV1& ino) {
    uint8_t h[32];
    InodeV1 tmp = ino;
    std::memset(tmp.streebog256, 0, 32);
    streebog256(&tmp, sizeof(tmp), h);
    std::memcpy(ino.streebog256, h, 32);
}

bool validate_inode(const InodeV1& ino) {
    static const uint8_t zero[SQUFS_INODE_BYTES]{};
    if (std::memcmp(&ino, zero, sizeof(ino)) == 0) return true; // free slot
    if (ino.state != 1) return false;
    InodeV1 tmp = ino;
    std::memset(tmp.streebog256, 0, 32);
    uint8_t h[32];
    streebog256(&tmp, sizeof(tmp), h);
    return std::memcmp(h, ino.streebog256, 32) == 0;
}

void seal_dir_quantum(DirQuantumV1& q) {
    uint8_t h[32];
    quantum_checksum(&q, sizeof(q), h, q.streebog256);
    std::memcpy(q.streebog256, h, 32);
}

bool validate_dir_quantum(const DirQuantumV1& q) {
    if (std::memcmp(q.magic, SQUFS_DIR_MAGIC, 8) != 0) return false;
    if (q.version != SQUFS_VERSION) return false;
    if (q.used_bytes > SQUFS_DIR_ENTRIES_BYTES) return false;
    uint8_t h[32];
    quantum_checksum(&q, sizeof(q), h, q.streebog256);
    return std::memcmp(h, q.streebog256, 32) == 0;
}

} // namespace squfs
