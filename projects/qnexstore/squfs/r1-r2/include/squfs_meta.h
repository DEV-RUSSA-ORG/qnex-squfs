// SPDX-License-Identifier: GPL-3.0
// SQUFS01 metadata revision 1 (Increment R1-R2-04):
// free-extent bitmap, fixed inode table, QNXDIR01 directories.
// All metadata quanta are 8 KiB; every structure carries a GOST R 34.11-2012
// Streebog-256 checksum (canonical RFC 6986 byte order via squfs::streebog256).
#pragma once
#include "squfs01.h"
#include <cstdint>
#include <cstddef>

namespace squfs {

constexpr uint8_t  SQUFS_BM_MAGIC[8]  = {'Q','N','X','B','M','0','1','\0'};
constexpr uint8_t  SQUFS_DIR_MAGIC[8] = {'Q','N','X','D','I','R','0','1'};

// Number of data extents described by one bitmap quantum.
constexpr uint32_t SQUFS_BM_HEADER_BYTES   = 128;
constexpr uint32_t SQUFS_BM_BITS_BYTES     = SQUFS_QUANTUM_BYTES - SQUFS_BM_HEADER_BYTES;
constexpr uint32_t SQUFS_BM_CAPACITY       = SQUFS_BM_BITS_BYTES * 8; // 64512 extents (~3.94 TiB)

constexpr uint32_t SQUFS_INODE_BYTES       = 256;
constexpr uint32_t SQUFS_INODES_PER_QUANT  = SQUFS_QUANTUM_BYTES / SQUFS_INODE_BYTES; // 32
constexpr uint32_t SQUFS_MAX_EXTENTS_PER_INODE = 8; // direct extents only in rev1 (max file/dir 512 KiB)

constexpr uint32_t SQUFS_DIR_HEADER_BYTES  = 128;
constexpr uint32_t SQUFS_DIR_ENTRIES_BYTES = SQUFS_QUANTUM_BYTES - SQUFS_DIR_HEADER_BYTES;
constexpr uint32_t SQUFS_MAX_NAME_LEN      = 255;

constexpr uint32_t SQUFS_INO_NONE          = 0;
constexpr uint32_t SQUFS_INO_ROOT          = 1;

constexpr uint32_t SQUFS_ENT_F_REG = 1;
constexpr uint32_t SQUFS_ENT_F_DIR = 2;

// Bitmap quantum: header + raw bit array, one bit per 64 KiB data extent (1 = allocated).
struct __attribute__((packed)) BitmapQuantumV1 {
    uint8_t  magic[8];        // SQUFS_BM_MAGIC
    uint32_t version;         // 1
    uint32_t quantum_index;   // index within the bitmap area
    uint64_t base_extent;     // first data extent covered (quantum_index * SQUFS_BM_CAPACITY)
    uint32_t capacity_bits;   // SQUFS_BM_CAPACITY
    uint32_t used_bits;
    uint8_t  streebog256[32]; // over the whole 8 KiB quantum, this field zeroed
    uint8_t  reserved[64];
    uint8_t  bits[SQUFS_BM_BITS_BYTES];
};
static_assert(sizeof(BitmapQuantumV1) == SQUFS_QUANTUM_BYTES, "BitmapQuantumV1 must be 8 KiB");

// Fixed-size inode record (slot 0 = NULL, slot 1 = root directory).
struct __attribute__((packed)) InodeV1 {
    uint32_t state;      // 0 = free, 1 = used (free records are all-zero, checksum excluded)
    uint32_t mode;       // S_IFMT | permissions
    uint32_t uid;
    uint32_t gid;
    uint64_t size;       // file: bytes; directory: sum of entry record bytes
    uint64_t atime;      // unix seconds
    uint64_t mtime;
    uint64_t ctime;
    uint32_t nlink;
    uint32_t extent_count;                      // valid entries in extents[]
    uint32_t extents[SQUFS_MAX_EXTENTS_PER_INODE]; // data-extent indices, 0xffffffff = none
    uint8_t  streebog256[32]; // over this record with this field zeroed
    uint8_t  reserved[136];
};
static_assert(sizeof(InodeV1) == SQUFS_INODE_BYTES, "InodeV1 must be 256 bytes");

// Directory quantum: header + packed variable-length entries.
struct __attribute__((packed)) DirEntryHeadV1 {
    uint32_t ino;
    uint16_t name_len;
    uint16_t flags;        // SQUFS_ENT_F_REG / SQUFS_ENT_F_DIR
    uint8_t  name_hash[32]; // Streebog-256 of the name bytes
};
static_assert(sizeof(DirEntryHeadV1) == 40, "DirEntryHeadV1 must be 40 bytes");
inline uint32_t dir_entry_total_bytes(uint16_t name_len) {
    uint32_t raw = static_cast<uint32_t>(sizeof(DirEntryHeadV1)) + name_len;
    return (raw + 7u) & ~7u;
}

struct __attribute__((packed)) DirQuantumV1 {
    uint8_t  magic[8];        // SQUFS_DIR_MAGIC
    uint32_t version;         // 1
    uint32_t flags;           // 0
    uint64_t ino;             // owning directory inode
    uint32_t entry_count;
    uint32_t used_bytes;      // bytes used in the entries[] area
    uint8_t  streebog256[32]; // over the whole 8 KiB quantum, this field zeroed
    uint8_t  reserved[64];
    uint8_t  entries[SQUFS_DIR_ENTRIES_BYTES];
};
static_assert(sizeof(DirQuantumV1) == SQUFS_QUANTUM_BYTES, "DirQuantumV1 must be 8 KiB");

// Compute the rev1 metadata layout for a volume. inodes == 0 selects the default
// heuristic (1 inode per 256 KiB of volume, clamped to [64, 8192]).
// Bitmap and inode-table areas are each rounded up to whole 64 KiB extents so that
// data_offset stays 64 KiB aligned. Returns false if the volume is too small.
bool meta_compute_layout(uint64_t total_bytes, uint32_t inodes, MetaLayoutV1& out);

inline uint64_t meta_bitmap_base() { return SQUFS_META_OFFSET; }
inline uint64_t meta_inode_base(const MetaLayoutV1& m) {
    return SQUFS_META_OFFSET + static_cast<uint64_t>(m.bitmap_quanta) * SQUFS_QUANTUM_BYTES;
}
inline uint64_t meta_data_offset(const MetaLayoutV1& m) {
    return SQUFS_META_OFFSET +
           static_cast<uint64_t>(m.bitmap_quanta + m.inode_quanta) * SQUFS_QUANTUM_BYTES;
}
inline uint64_t meta_extent_count(uint64_t total_bytes, const MetaLayoutV1& m) {
    return (total_bytes - meta_data_offset(m)) / SQUFS_EXTENT_BYTES;
}

// Seal/validate helpers (implementations in squfs_meta.cpp).
void seal_bitmap_quantum(BitmapQuantumV1& q);
bool validate_bitmap_quantum(const BitmapQuantumV1& q);
void seal_inode(InodeV1& ino);
bool validate_inode(const InodeV1& ino); // all-zero (free) records are valid
void seal_dir_quantum(DirQuantumV1& q);
bool validate_dir_quantum(const DirQuantumV1& q);

} // namespace squfs
