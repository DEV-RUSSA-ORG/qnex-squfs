// SPDX-License-Identifier: GPL-3.0
#pragma once
#include "squfs_image.h"
#include <cstdint>
#include <functional>
#include <vector>

namespace squfs {

enum class FaultPoint {
    None = 0,
    AfterWalData = 1,
    AfterWalFlush = 2,
    AfterCommitMarker = 3,
    AfterCommitFlush = 4,
    AfterExtentWrite = 5,
    AfterExtentFlush = 6,
    AfterAppliedMarker = 7,
    AfterAppliedFlush = 8
};

using FaultHook = std::function<bool(FaultPoint)>;

struct ReplayStats {
    uint32_t slots_scanned = 0;
    uint32_t prepared_ignored = 0;
    uint32_t invalid_headers = 0;
    uint32_t committed_found = 0;
    uint32_t applied_now = 0;
    uint32_t already_applied = 0;
};

// Increment 04: one target quantum image of a metadata (WAL_TYPE_META) transaction.
struct MetaTarget {
    uint64_t quantum_offset;   // absolute, multiple of 8192, within the metadata region
    const uint8_t* image;      // caller-owned, must stay valid for the call duration
};

class WalEngine {
public:
    explicit WalEngine(Image& img) : img_(img) {}
    void set_fault_hook(FaultHook hook) { hook_ = std::move(hook); }

    int write_quantum(uint64_t offset, const uint8_t data[SQUFS_QUANTUM_BYTES]);
    int write_extent(uint64_t extent_offset, const uint8_t extent[SQUFS_EXTENT_BYTES], uint32_t valid_mask);
    // Increment 04: journal up to 8 metadata quantum images as one WAL transaction
    // (PREPARED -> COMMITTED -> APPLIED); replay applies them idempotently.
    int write_meta(const MetaTarget* targets, uint32_t count);
    // Increment 06 (ADR-116): journal one snapshot manifest quantum image as a
    // WAL_TYPE_SNAPSHOT transaction (same commit protocol and replay apply path
    // as META: image to absolute quantum target).
    int write_snapshot_q(uint64_t quantum_offset, const uint8_t image[SQUFS_QUANTUM_BYTES]);
    int sync();
    int replay(ReplayStats* stats = nullptr);
    // 1.0.2 (EVO-TASK-D2-ROOTCAUSE): absolute offsets of data extents seen by
    // the last replay() scan, in any txn state (PREPARED/COMMITTED/APPLIED),
    // collected conservatively. Fs::mount marks them in the bitmap after
    // load_meta() so the snapshot run search never recycles raw-written
    // user data. Empty when replay never ran (read-only mounts).
    const std::vector<uint64_t>& replay_data_extents() const { return data_extents_; }
    int read_quantum(uint64_t offset, uint8_t out[SQUFS_QUANTUM_BYTES]);

    uint64_t acked_txns() const { return acked_txns_; }
    uint64_t next_seq() const { return next_seq_; }

private:
    int write_meta_typed(const MetaTarget* targets, uint32_t count, uint32_t type);
    int ensure_scanned();
    int allocate_txn(uint64_t& seq, uint32_t& slot, uint64_t& hdr_offset);
    int start_txn(WalTxnHeaderV1& hdr, const uint8_t combined[SQUFS_EXTENT_BYTES], uint64_t& hdr_offset);
    int commit_txn(WalTxnHeaderV1& hdr, uint64_t hdr_offset);
    int finish_txn(WalTxnHeaderV1& hdr, uint64_t hdr_offset);
    uint64_t data_floor() const { return img_.info().sb.data_offset; }
    bool hit(FaultPoint p) { return hook_ && hook_(p); }

    Image& img_;
    FaultHook hook_;
    uint64_t next_seq_ = 1;
    uint32_t cursor_ = 0;
    bool scanned_ = false;
    uint64_t acked_txns_ = 0;
    std::vector<uint64_t> data_extents_; // last replay scan (D2, 1.0.2)
};

} // namespace squfs
