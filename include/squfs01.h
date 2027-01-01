// SPDX-License-Identifier: GPL-3.0
// SQUFS01 on-disk format (Increment R1-R2-01): strict 8 KiB quantum / 64 KiB extent geometry.
// Increment R1-R2-04: metadata revision 1 (bitmap + inode table + QNXDIR01 directories),
// recorded in the superblock without changing the SQUFS01 magic or geometry.
#pragma once
#include <cstdint>
#include <cstddef>

namespace squfs {

constexpr uint8_t  SQUFS_MAGIC[8]        = {'S','Q','U','F','S','0','1','\0'};
constexpr uint8_t  SQUFS_WAL_MAGIC[8]    = {'S','Q','U','F','S','W','1','\0'};
constexpr uint32_t SQUFS_VERSION         = 1;
constexpr uint32_t SQUFS_QUANTUM_BYTES   = 8192;
constexpr uint32_t SQUFS_EXTENT_BYTES    = 65536;
constexpr uint32_t SQUFS_QUANTA_PER_EXT  = SQUFS_EXTENT_BYTES / SQUFS_QUANTUM_BYTES;
constexpr uint32_t SQUFS_SB_OFFSET_PRIM  = 0;
constexpr uint32_t SQUFS_SB_OFFSET_BAK   = SQUFS_EXTENT_BYTES;
constexpr uint32_t SQUFS_WAL_OFFSET      = 2 * SQUFS_EXTENT_BYTES;
constexpr uint32_t SQUFS_WAL_QUANTA      = 64;
constexpr uint32_t SQUFS_WAL_TXN_QUANTA  = 1 + SQUFS_QUANTA_PER_EXT;
constexpr uint32_t SQUFS_WAL_MAX_TXN     = SQUFS_WAL_QUANTA / SQUFS_WAL_TXN_QUANTA;
constexpr uint64_t SQUFS_DATA_OFFSET     = SQUFS_WAL_OFFSET + (uint64_t)SQUFS_WAL_QUANTA * SQUFS_QUANTUM_BYTES;
constexpr uint64_t SQUFS_MIN_EXTENTS     = 8;

// Increment 04: post-WAL metadata region starts at SQUFS_DATA_OFFSET (640 KiB).
// Layout: [SQUFS_META_OFFSET, data_offset) = bitmap quanta + inode-table quanta;
// file data extents live at [data_offset, total_bytes), data_offset is extent-aligned.
constexpr uint64_t SQUFS_META_OFFSET     = SQUFS_DATA_OFFSET;
constexpr uint32_t SQUFS_META_REV_NONE   = 0;
constexpr uint32_t SQUFS_META_REV1       = 1;
// SECDED coverage: one Hamming(39,32) code byte per 32-bit word of the protected body.
// The WAL fold slot at 392 and reserved_pad stay outside the SECDED body: the fold
// byte is self-checking, the pad bytes are covered by header_crc32c.
constexpr uint32_t SQUFS_SB_SECDED_WORDS  = (20 + 124) / 4;   // [0..20) + [24..148)
constexpr uint32_t SQUFS_WAL_SECDED_WORDS = (36 + 352) / 4;   // [0..36) + [40..392)

constexpr uint32_t WAL_ST_EMPTY     = 0;
constexpr uint32_t WAL_ST_PREPARED  = 1;
constexpr uint32_t WAL_ST_COMMITTED = 2;
constexpr uint32_t WAL_ST_APPLIED   = 3;

// Increment 04: WAL transaction payload type (header field `type`, CRC/SECDED-protected).
constexpr uint32_t WAL_TYPE_DATA = 0; // payload = one 64 KiB data extent image (legacy)
constexpr uint32_t WAL_TYPE_META = 1; // payload = up to 8 metadata quantum images;
                                      // quanta[i].offset_in_extent = absolute target quantum index
// Increment 06 (ADR-116): snapshot manifest quantum image; payload = 1 quantum,
// quanta[0].offset_in_extent = absolute target quantum index of the manifest.
// Replay applies it exactly like META (image to absolute target).
constexpr uint32_t WAL_TYPE_SNAPSHOT = 2;

// Increment 06 (ADR-116): snapshot anchor double-buffer. Quanta 1 and 2 of the
// primary superblock extent (offsets 8 KiB / 16 KiB) were never used (the SB
// occupies 2048 bytes of quantum 0); they now hold alternate SnapAnchorV1
// images (head pointer of the newest-first snapshot chain, A/B torn-write safe).
constexpr uint64_t SQUFS_SNAP_ANCHOR_A = 1 * SQUFS_QUANTUM_BYTES;
constexpr uint64_t SQUFS_SNAP_ANCHOR_B = 2 * SQUFS_QUANTUM_BYTES;

// Metadata layout descriptor, embedded into SuperblockV1.reserved_geom (offset 116, inside
// the checksummed region [0..160)). Zero-filled by pre-rev1 images => meta_rev == 0.
struct __attribute__((packed)) MetaLayoutV1 {
    uint32_t meta_rev;     // SQUFS_META_REV_NONE or SQUFS_META_REV1
    uint32_t inode_count;  // fixed inode table slots (slot 0 = NULL, slot 1 = root)
    uint32_t bitmap_quanta;   // K: 8 KiB quanta in the free-extent bitmap area
    uint32_t inode_quanta;    // T: 8 KiB quanta in the inode table area
    uint32_t flags;           // 0
    uint32_t reserved[3];     // 0
};
static_assert(sizeof(MetaLayoutV1) == 32, "MetaLayoutV1 must be 32 bytes");

// MetaLayoutV1.flags feature bits (Stage 3 probe capability matrix): set by the
// tooling that activates a feature on a volume; squfs-probe reports them in the
// image capability matrix. Zero on images built before the feature existed.
constexpr uint32_t SQUFS_FEAT_CAS_ACTIVE   = 1u << 0;  // CAS dedup layer populated (ADR-113)
constexpr uint32_t SQUFS_FEAT_ZERO_ELISION = 1u << 1;  // zero-elision active on extents
constexpr uint32_t SQUFS_FEAT_QMEM_LAYOUT  = 1u << 2;  // qmem GF(2) layouts on volume
constexpr uint32_t SQUFS_FEAT_TIERING      = 1u << 3;  // extent tiering metadata present

struct __attribute__((packed)) SuperblockV1 {
    uint8_t  magic[8];
    uint32_t version;
    uint32_t quantum_bytes;
    uint32_t extent_bytes;
    uint32_t header_crc32c;
    uint8_t  uuid[16];
    uint64_t total_bytes;
    uint64_t wal_offset;
    uint32_t wal_quanta;
    uint32_t reserved0;
    uint64_t data_offset;
    uint64_t extent_count;
    char     label[32];
    uint32_t seq;
    MetaLayoutV1 meta; // offset 116 (was reserved_geom[8]); rev1 metadata layout
    uint8_t  secded;                                  // XOR fold of secded_words (fast reject)
    uint8_t  reserved1[11];
    uint8_t  streebog256[32];
    uint8_t  secded_words[SQUFS_SB_SECDED_WORDS];     // per-word codes over [0..20)+[24..148)
    uint8_t  reserved2[2048 - 192 - SQUFS_SB_SECDED_WORDS];
};
static_assert(sizeof(SuperblockV1) == 2048, "SuperblockV1 must be 2048 bytes");
static_assert(offsetof(SuperblockV1, header_crc32c) == 20, "SB header_crc32c at 20");
static_assert(offsetof(SuperblockV1, meta) == 116, "SB meta layout at 116");
static_assert(offsetof(SuperblockV1, secded) == 148, "SB secded at 148");
static_assert(offsetof(SuperblockV1, streebog256) == 160, "SB streebog256 at 160");
static_assert(offsetof(SuperblockV1, secded_words) == 192, "SB secded_words at 192");

struct __attribute__((packed)) WalQuantumDesc {
    uint32_t crc32c;
    uint8_t  streebog[32];
    uint32_t offset_in_extent;
};
static_assert(sizeof(WalQuantumDesc) == 40, "WalQuantumDesc must be 40 bytes");

struct __attribute__((packed)) WalTxnHeaderV1 {
    uint8_t  magic[8];
    uint32_t version;
    uint32_t state;
    uint64_t seq;
    uint64_t extent_offset;
    uint32_t valid_mask;
    uint32_t header_crc32c;
    WalQuantumDesc quanta[8];
    uint8_t  extent_streebog[32];
    uint8_t  secded;          // XOR fold of secded_words (fast reject)
    uint8_t  reserved_pad0;   // 393
    uint32_t type;            // 394: WAL_TYPE_DATA / WAL_TYPE_META (inside CRC coverage)
    uint8_t  reserved_pad1[2];// 398
    uint8_t  secded_words[SQUFS_WAL_SECDED_WORDS];     // per-word codes over [0..36)+[40..392)
    uint8_t  reserved[8192 - 400 - SQUFS_WAL_SECDED_WORDS];
};
static_assert(sizeof(WalTxnHeaderV1) == SQUFS_QUANTUM_BYTES, "WalTxnHeaderV1 must be 8 KiB");
static_assert(offsetof(WalTxnHeaderV1, state) == 12, "state must be at offset 12");
static_assert(offsetof(WalTxnHeaderV1, header_crc32c) == 36, "WAL header_crc32c at 36");
static_assert(offsetof(WalTxnHeaderV1, quanta) == 40, "WAL quanta at 40");
static_assert(offsetof(WalTxnHeaderV1, secded) == 392, "WAL secded at 392");
static_assert(offsetof(WalTxnHeaderV1, type) == 394, "WAL type at 394");
static_assert(offsetof(WalTxnHeaderV1, secded_words) == 400, "WAL secded_words at 400");

inline bool valid_geometry(uint32_t quantum_bytes, uint32_t extent_bytes) {
    return quantum_bytes == SQUFS_QUANTUM_BYTES && extent_bytes == SQUFS_EXTENT_BYTES;
}

inline uint64_t wal_slot_offset(uint32_t slot) {
    return SQUFS_WAL_OFFSET + static_cast<uint64_t>(slot) * SQUFS_WAL_TXN_QUANTA * SQUFS_QUANTUM_BYTES;
}

} // namespace squfs
