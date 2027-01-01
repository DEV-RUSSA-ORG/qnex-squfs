// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-06 (ADR-116): SQUFS01 snapshots, rollback and recovery.
// A snapshot is a user-space consistency point of the Fs metadata layer: the
// whole bitmap area, the whole inode table and every written directory quantum
// are copied into a payload run of data extents; a self-checksummed manifest
// quantum (QNXSNP01) describes the run and links to the older manifest, forming
// a newest-first chain anchored by the double-buffered SnapAnchorV1 images in
// the superblock extent (quanta 1 and 2, offsets 8 KiB / 16 KiB — previously
// unused). Manifest create/delete is journaled as WAL_TYPE_SNAPSHOT; rollback
// restores the journaled quantum images via WAL_TYPE_META transactions, cuts
// the chain at the target snapshot and erases the WAL, and is idempotent.
#pragma once
#include "squfs01.h"
#include "squfs_meta.h"
#include "squfs_dir.h"
#include "squfs_bitmap.h"
#include "squfs_inode.h"
#include "squfs_image.h"
#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace squfs {

constexpr uint8_t  SQUFS_SNAP_MANIFEST_MAGIC[8] = {'Q','N','X','S','N','P','0','1'};
constexpr uint8_t  SQUFS_SNAP_ANCHOR_MAGIC[8]   = {'Q','N','X','S','N','C','T','1'};
constexpr uint32_t SQUFS_SNAP_VERSION           = 1;
constexpr uint32_t SQUFS_SNAP_MAX_NAME          = 48;
constexpr uint32_t SQUFS_SNAP_NONE              = 0xffffffffu;
// Directory-quantum map entries are 8 bytes inside the manifest quantum.
constexpr uint32_t SQUFS_SNAP_MAX_DIR_QUANTA =
    (SQUFS_QUANTUM_BYTES - 168) / 8;

// Snapshot manifest: one 8 KiB quantum living in the last quantum of the
// payload run. entries[dir_quanta] maps every copied directory quantum back to
// its absolute live quantum index (target of a rollback restore).
struct __attribute__((packed)) SnapManifestV1 {
    uint8_t  magic[8];          // SQUFS_SNAP_MANIFEST_MAGIC
    uint32_t version;           // 1
    uint32_t name_len;
    char     name[SQUFS_SNAP_MAX_NAME];
    uint64_t created_unix;      // creation time, unix seconds
    uint64_t wal_epoch;         // last acked WAL seq at creation (consistency point)
    uint32_t bm_quanta;         // K: bitmap images at payload linear quanta [0, K)
    uint32_t in_quanta;         // T: inode images at [K, K+T)
    uint32_t dir_quanta;        // D: dir images at [K+T, K+T+D), map in entries[]
    uint32_t payload_extent0;   // first extent of the contiguous payload run
    uint32_t payload_extents;   // run length in extents (includes the manifest quantum)
    uint32_t prev_qidx;         // absolute quantum index of the older manifest
    uint32_t prev_valid;        // 1 = prev_qidx meaningful (quantum 0 is legal)
    uint32_t payload_quanta;    // K+T+D (redundant self-check)
    uint8_t  streebog256[32];   // over the whole 8 KiB quantum, this field zeroed
    uint8_t  reserved[24];
    // followed by entries[dir_quanta]: { uint32 target_qidx; uint32 ino; }
};
static_assert(sizeof(SnapManifestV1) == 168, "SnapManifestV1 header must be 168 bytes");

struct __attribute__((packed)) SnapDirEntV1 {
    uint32_t target_qidx;       // absolute quantum index of the live dir quantum
    uint32_t ino;               // owning directory inode
};
static_assert(sizeof(SnapDirEntV1) == 8, "SnapDirEntV1 must be 8 bytes");

// Double-buffered chain anchor in the primary superblock extent.
struct __attribute__((packed)) SnapAnchorV1 {
    uint8_t  magic[8];          // SQUFS_SNAP_ANCHOR_MAGIC
    uint32_t version;           // 1
    uint32_t seq;               // anchor write sequence; the valid image with
                                // the higher seq wins (A/B torn-write safety)
    uint32_t head_qidx;         // absolute quantum index of the newest manifest;
                                // SQUFS_SNAP_NONE = empty chain
    uint32_t snap_count;
    uint64_t volume_epoch;      // WAL next_seq at write time (diagnostics)
    uint8_t  streebog256[32];   // over the whole 8 KiB quantum, this field zeroed
    uint8_t  reserved[SQUFS_QUANTUM_BYTES - 64];
};
static_assert(sizeof(SnapAnchorV1) == SQUFS_QUANTUM_BYTES, "SnapAnchorV1 must be 8 KiB");

// Seal/validate an 8 KiB manifest quantum image (streebog256 field is zeroed
// for the checksum computation). The manifest header starts at offset 0.
void snap_seal_manifest_image(uint8_t image[SQUFS_QUANTUM_BYTES]);
bool snap_validate_manifest_image(const uint8_t image[SQUFS_QUANTUM_BYTES]);
void snap_seal_anchor(SnapAnchorV1& a);
bool snap_validate_anchor(const SnapAnchorV1& a);

// Absolute byte offset of payload linear quantum n within the run.
inline uint64_t snap_payload_abs(uint64_t data_offset, uint32_t extent0, uint32_t linear_q) {
    return data_offset +
           (static_cast<uint64_t>(extent0) + linear_q / SQUFS_QUANTA_PER_EXT) * SQUFS_EXTENT_BYTES +
           static_cast<uint64_t>(linear_q % SQUFS_QUANTA_PER_EXT) * SQUFS_QUANTUM_BYTES;
}

struct SnapRef {
    uint32_t qidx = SQUFS_SNAP_NONE; // absolute quantum index of the manifest
    std::string name;
    uint64_t created_unix = 0;
    uint64_t wal_epoch = 0;
};

// Load the winning anchor image (higher seq of A/B; zero images => empty).
// Returns 0 even when no snapshot was ever created.
int snap_anchor_load(Image& img, SnapAnchorV1& out);
// Write the next anchor image to the alternate slot (seq = cur.seq + 1) and
// flush. slot_out (if given) receives the slot index written (0 = A, 1 = B).
int snap_anchor_store(Image& img, const SnapAnchorV1& cur, const SnapAnchorV1& next,
                      uint32_t* slot_out = nullptr);

// Read and validate the manifest quantum at its absolute quantum index.
// image_out receives the full 8 KiB image (kept for payload interpretation by
// the caller).
int snap_manifest_load(Image& img, uint32_t qidx, std::vector<uint8_t>& image_out);
inline const SnapManifestV1* snap_manifest_ptr(const std::vector<uint8_t>& image) {
    return reinterpret_cast<const SnapManifestV1*>(image.data());
}

// Walk the chain newest -> oldest. Stops with -EIO on the first manifest that
// fails validation or on a cycle (guarded).
int snap_chain_list(Image& img, const SnapAnchorV1& anchor, std::vector<SnapRef>& out);
// Locate a snapshot by name. When found, pred_is_anchor/pred_qidx describe the
// link cell pointing at it (the anchor itself, or the predecessor manifest) —
// snapshot_rm rewrites that cell.
int snap_chain_find(Image& img, const SnapAnchorV1& anchor, const std::string& name,
                    SnapRef& out, bool* pred_is_anchor = nullptr,
                    uint32_t* pred_qidx = nullptr);

// Read-only namespace view over one snapshot's payload (no live metadata is
// consulted except shared file-data extents, which rev1 never rewrites in
// place — truncate only re-allocs). Usable on a read-only opened image.
class SnapshotView {
public:
    int open(Image& img, const std::string& name);

    int ls(const std::string& path, std::vector<DirEntryView>& out) const;
    int stat(const std::string& path, InodeV1& out) const;
    // File bytes [offset, offset+out.size()) from the shared data extents.
    int read(const std::string& path, uint64_t offset, std::vector<uint8_t>& out) const;

    const std::string& name() const { return name_; }
    uint64_t wal_epoch() const { return man_ ? man_->wal_epoch : 0; }

private:
    int walk(const std::string& path, uint32_t& ino_out) const;
    int dir_entries(uint32_t ino, std::vector<DirEntryView>& out) const;

    Image* img_ = nullptr;
    uint64_t data_offset_ = 0;
    std::vector<uint8_t> manifest_image_;
    const SnapManifestV1* man_ = nullptr;
    std::vector<std::array<uint8_t, SQUFS_QUANTUM_BYTES>> payload_; // K+T+D images
    std::map<uint32_t, uint32_t> dir_qidx_;  // live target absolute qidx -> payload linear q
    Bitmap bm_;
    InodeTable itab_;
    std::string name_;
};

} // namespace squfs
