// SPDX-License-Identifier: GPL-3.0
#include "squfs_wal.h"
#include "squfs_accel.h"
#include "squfs_crypto.h"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <utility>
#include <vector>

namespace squfs {

int WalEngine::allocate_txn(uint64_t& seq, uint32_t& slot, uint64_t& hdr_offset) {
    if (int rc = ensure_scanned(); rc != 0) return rc;
    seq = next_seq_++;
    slot = cursor_;
    hdr_offset = wal_slot_offset(slot);
    cursor_ = (cursor_ + 1) % SQUFS_WAL_MAX_TXN;
    return 0;
}

int WalEngine::ensure_scanned() {
    if (scanned_) return 0;
    int rc = replay();
    if (rc == 0) scanned_ = true;
    return rc;
}

// Shared commit protocol (Increment 01, ADR-103), phase 1: zero the old header,
// write the 8 payload quanta, write the PREPARED header, flush.
int WalEngine::start_txn(WalTxnHeaderV1& hdr, const uint8_t combined[SQUFS_EXTENT_BYTES],
                         uint64_t& hdr_offset) {
    uint64_t seq = 0;
    uint32_t slot = 0;
    if (int rc = allocate_txn(seq, slot, hdr_offset); rc != 0) return rc;
    hdr.seq = seq;
    // The caller sealed the header before the sequence number existed; reseal
    // so the PREPARED state on disk validates on its own (state/seq are both
    // inside the CRC/SECDED coverage).
    seal_wal_header(hdr);

    WalTxnHeaderV1 empty_hdr{};
    if (img_.write_at(hdr_offset, &empty_hdr, sizeof(empty_hdr)) != 0) return -EIO;
    for (uint32_t i = 0; i < SQUFS_QUANTA_PER_EXT; ++i) {
        if (img_.write_at(hdr_offset + (1 + i) * SQUFS_QUANTUM_BYTES,
                          combined + i * SQUFS_QUANTUM_BYTES, SQUFS_QUANTUM_BYTES) != 0)
            return -EIO;
    }
    if (img_.write_at(hdr_offset, &hdr, sizeof(hdr)) != 0) return -EIO;
    if (hit(FaultPoint::AfterWalData)) return -EINTR;

    if (img_.sync() != 0) return -EIO;
    if (hit(FaultPoint::AfterWalFlush)) return -EINTR;
    return 0;
}

// Phase 2: publish the COMMITTED header and flush; the transaction is acknowledged
// to the caller only after this point.
int WalEngine::commit_txn(WalTxnHeaderV1& hdr, uint64_t hdr_offset) {
    hdr.state = WAL_ST_COMMITTED;
    seal_wal_header(hdr);
    if (img_.write_at(hdr_offset, &hdr, sizeof(hdr)) != 0) return -EIO;
    if (hit(FaultPoint::AfterCommitMarker)) return -EINTR;

    if (img_.sync() != 0) return -EIO;
    ++acked_txns_;
    if (hit(FaultPoint::AfterCommitFlush)) return -EINTR;
    return 0;
}

// Phase 4: publish APPLIED and flush.
int WalEngine::finish_txn(WalTxnHeaderV1& hdr, uint64_t hdr_offset) {
    hdr.state = WAL_ST_APPLIED;
    seal_wal_header(hdr);
    if (img_.write_at(hdr_offset, &hdr, sizeof(hdr)) != 0) return -EIO;
    if (hit(FaultPoint::AfterAppliedMarker)) return -EINTR;

    if (img_.sync() != 0) return -EIO;
    if (hit(FaultPoint::AfterAppliedFlush)) return -EINTR;
    return 0;
}

int WalEngine::write_quantum(uint64_t offset, const uint8_t data[SQUFS_QUANTUM_BYTES]) {
    if (!data) return -EINVAL;
    if ((offset % SQUFS_QUANTUM_BYTES) != 0 || offset < data_floor() ||
        offset + SQUFS_QUANTUM_BYTES > img_.info().sb.total_bytes)
        return -EINVAL;
    uint8_t extent[SQUFS_EXTENT_BYTES];
    uint64_t base = offset - (offset % SQUFS_EXTENT_BYTES);
    if (img_.read_at(base, extent, sizeof(extent)) != 0) return -EIO;
    uint32_t idx = static_cast<uint32_t>((offset % SQUFS_EXTENT_BYTES) / SQUFS_QUANTUM_BYTES);
    accel_copy(extent + idx * SQUFS_QUANTUM_BYTES, data, SQUFS_QUANTUM_BYTES);
    return write_extent(base, extent, 1u << idx);
}

int WalEngine::write_extent(uint64_t extent_offset, const uint8_t extent[SQUFS_EXTENT_BYTES], uint32_t valid_mask) {
    if (!img_.writable() || !extent) return -EPERM;
    if (valid_mask == 0 || (valid_mask & ~0xffu) != 0) return -EINVAL;
    if (extent_offset < data_floor() || (extent_offset % SQUFS_EXTENT_BYTES) != 0 ||
        extent_offset + SQUFS_EXTENT_BYTES > img_.info().sb.total_bytes)
        return -EINVAL;

    WalTxnHeaderV1 hdr{};
    std::memcpy(hdr.magic, SQUFS_WAL_MAGIC, 8);
    hdr.version = SQUFS_VERSION;
    hdr.state = WAL_ST_PREPARED;
    hdr.type = WAL_TYPE_DATA;
    hdr.extent_offset = extent_offset;
    hdr.valid_mask = valid_mask;

    uint8_t zero_q[SQUFS_QUANTUM_BYTES]{};
    uint8_t combined[SQUFS_EXTENT_BYTES];
    for (uint32_t i = 0; i < SQUFS_QUANTA_PER_EXT; ++i) {
        const uint8_t* q = (valid_mask & (1u << i)) ? extent + i * SQUFS_QUANTUM_BYTES : zero_q;
        hdr.quanta[i].crc32c = crc32c(q, SQUFS_QUANTUM_BYTES);
        streebog256(q, SQUFS_QUANTUM_BYTES, hdr.quanta[i].streebog);
        hdr.quanta[i].offset_in_extent = i * SQUFS_QUANTUM_BYTES;
        accel_copy(combined + i * SQUFS_QUANTUM_BYTES, q, SQUFS_QUANTUM_BYTES);
    }
    streebog256(combined, sizeof(combined), hdr.extent_streebog);
    seal_wal_header(hdr);

    uint64_t hdr_off = 0;
    if (int rc = start_txn(hdr, combined, hdr_off); rc != 0) return rc;
    if (int rc = commit_txn(hdr, hdr_off); rc != 0) return rc;

    uint8_t old_extent[SQUFS_EXTENT_BYTES];
    if (img_.read_at(extent_offset, old_extent, sizeof(old_extent)) != 0) return -EIO;
    for (uint32_t i = 0; i < SQUFS_QUANTA_PER_EXT; ++i) {
        if (valid_mask & (1u << i))
            accel_copy(old_extent + i * SQUFS_QUANTUM_BYTES, extent + i * SQUFS_QUANTUM_BYTES, SQUFS_QUANTUM_BYTES);
    }
    if (img_.write_at(extent_offset, old_extent, sizeof(old_extent)) != 0) return -EIO;
    if (hit(FaultPoint::AfterExtentWrite)) return -EINTR;

    if (img_.sync() != 0) return -EIO;
    if (hit(FaultPoint::AfterExtentFlush)) return -EINTR;

    return finish_txn(hdr, hdr_off);
}

int WalEngine::write_meta(const MetaTarget* targets, uint32_t count) {
    return write_meta_typed(targets, count, WAL_TYPE_META);
}

int WalEngine::write_snapshot_q(uint64_t quantum_offset, const uint8_t image[SQUFS_QUANTUM_BYTES]) {
    MetaTarget t{quantum_offset, image};
    return write_meta_typed(&t, 1, WAL_TYPE_SNAPSHOT);
}

int WalEngine::write_meta_typed(const MetaTarget* targets, uint32_t count, uint32_t type) {
    if (!img_.writable() || !targets) return -EPERM;
    if (count == 0 || count > SQUFS_QUANTA_PER_EXT) return -EINVAL;
    const uint64_t floor = SQUFS_META_OFFSET;
    const uint64_t ceil_off = img_.info().sb.total_bytes;
    for (uint32_t i = 0; i < count; ++i) {
        if (!targets[i].image) return -EINVAL;
        // Directory quanta live in data extents, so META targets cover both the
        // metadata region and the data area; superblocks and WAL are off limits.
        if ((targets[i].quantum_offset % SQUFS_QUANTUM_BYTES) != 0 ||
            targets[i].quantum_offset < floor || targets[i].quantum_offset + SQUFS_QUANTUM_BYTES > ceil_off)
            return -EINVAL;
        for (uint32_t j = i + 1; j < count; ++j)
            if (targets[j].quantum_offset == targets[i].quantum_offset) return -EINVAL;
    }

    WalTxnHeaderV1 hdr{};
    std::memcpy(hdr.magic, SQUFS_WAL_MAGIC, 8);
    hdr.version = SQUFS_VERSION;
    hdr.state = WAL_ST_PREPARED;
    hdr.type = type;
    hdr.extent_offset = 0;
    for (uint32_t i = 0; i < count; ++i) hdr.valid_mask |= 1u << i;

    uint8_t zero_q[SQUFS_QUANTUM_BYTES]{};
    uint8_t combined[SQUFS_EXTENT_BYTES];
    for (uint32_t i = 0; i < SQUFS_QUANTA_PER_EXT; ++i) {
        const uint8_t* q = (i < count) ? targets[i].image : zero_q;
        hdr.quanta[i].crc32c = crc32c(q, SQUFS_QUANTUM_BYTES);
        streebog256(q, SQUFS_QUANTUM_BYTES, hdr.quanta[i].streebog);
        hdr.quanta[i].offset_in_extent = (i < count)
            ? static_cast<uint32_t>(targets[i].quantum_offset / SQUFS_QUANTUM_BYTES)
            : 0;
        accel_copy(combined + i * SQUFS_QUANTUM_BYTES, q, SQUFS_QUANTUM_BYTES);
    }
    streebog256(combined, sizeof(combined), hdr.extent_streebog);
    seal_wal_header(hdr);

    uint64_t hdr_off = 0;
    if (int rc = start_txn(hdr, combined, hdr_off); rc != 0) return rc;
    if (int rc = commit_txn(hdr, hdr_off); rc != 0) return rc;

    for (uint32_t i = 0; i < count; ++i) {
        if (img_.write_at(targets[i].quantum_offset, targets[i].image, SQUFS_QUANTUM_BYTES) != 0)
            return -EIO;
    }
    if (hit(FaultPoint::AfterExtentWrite)) return -EINTR;

    if (img_.sync() != 0) return -EIO;
    if (hit(FaultPoint::AfterExtentFlush)) return -EINTR;

    return finish_txn(hdr, hdr_off);
}

int WalEngine::sync() {
    return img_.sync();
}

int WalEngine::replay(ReplayStats* stats) {
    if (!img_.writable()) return -EPERM;
    ReplayStats local{};
    data_extents_.clear();
    std::vector<std::pair<WalTxnHeaderV1, uint64_t>> committed;
    uint64_t max_seq = 0;
    uint32_t max_slot = 0;

    for (uint32_t s = 0; s < SQUFS_WAL_MAX_TXN; ++s) {
        WalTxnHeaderV1 hdr{};
        uint64_t hdr_off = wal_slot_offset(s);
        if (img_.read_at(hdr_off, &hdr, sizeof(hdr)) != 0) return -EIO;
        ++local.slots_scanned;
        if (wal_header_all_zero(hdr)) continue;
        bool corrected = false;
        if (!validate_wal_header(hdr, &corrected)) {
            ++local.invalid_headers;
            continue;
        }
        if (corrected) {
            std::fprintf(stderr, "squfs: secded: repaired single-bit error in WAL header at offset %llu\n",
                         static_cast<unsigned long long>(hdr_off));
        }
        // 1.0.2 (EVO-TASK-D2-ROOTCAUSE): remember the data extent of every
        // WAL_TYPE_DATA record in any state; Fs::mount turns this into
        // bitmap marks so snapshot payload allocation skips live data.
        if (hdr.type == WAL_TYPE_DATA)
            data_extents_.push_back(hdr.extent_offset);
        if (hdr.seq >= max_seq) {
            max_seq = hdr.seq;
            max_slot = s;
        }
        if (hdr.state == WAL_ST_PREPARED) {
            ++local.prepared_ignored;
        } else if (hdr.state == WAL_ST_COMMITTED) {
            ++local.committed_found;
            committed.emplace_back(hdr, hdr_off);
        } else if (hdr.state == WAL_ST_APPLIED) {
            ++local.already_applied;
        }
    }

    std::sort(committed.begin(), committed.end(),
              [](const auto& a, const auto& b) { return a.first.seq < b.first.seq; });

    for (const auto& entry : committed) {
        const WalTxnHeaderV1& hdr = entry.first;
        uint64_t hdr_off = entry.second;

        uint8_t combined[SQUFS_EXTENT_BYTES];
        for (uint32_t i = 0; i < SQUFS_QUANTA_PER_EXT; ++i) {
            uint8_t qbuf[SQUFS_QUANTUM_BYTES];
            if (img_.read_at(hdr_off + (1 + i) * SQUFS_QUANTUM_BYTES, qbuf, sizeof(qbuf)) != 0) return -EIO;
            if (crc32c(qbuf, sizeof(qbuf)) != hdr.quanta[i].crc32c) return -EIO;
            uint8_t h[32];
            streebog256(qbuf, sizeof(qbuf), h);
            if (std::memcmp(h, hdr.quanta[i].streebog, 32) != 0) return -EIO;
            accel_copy(combined + i * SQUFS_QUANTUM_BYTES, qbuf, SQUFS_QUANTUM_BYTES);
        }
        uint8_t eh[32];
        streebog256(combined, sizeof(combined), eh);
        if (std::memcmp(eh, hdr.extent_streebog, 32) != 0) return -EIO;

        if (hdr.type == WAL_TYPE_META || hdr.type == WAL_TYPE_SNAPSHOT) {
            // Increment 04/06: apply each journaled quantum image to its metadata
            // target (metadata region quanta, directory quanta in data extents, or
            // a snapshot manifest quantum in a data extent).
            for (uint32_t i = 0; i < SQUFS_QUANTA_PER_EXT; ++i) {
                if (!(hdr.valid_mask & (1u << i))) continue;
                uint64_t target = static_cast<uint64_t>(hdr.quanta[i].offset_in_extent) * SQUFS_QUANTUM_BYTES;
                if (target < SQUFS_META_OFFSET || target + SQUFS_QUANTUM_BYTES > img_.info().sb.total_bytes)
                    return -EIO;
                if (img_.write_at(target, combined + i * SQUFS_QUANTUM_BYTES, SQUFS_QUANTUM_BYTES) != 0)
                    return -EIO;
            }
        } else {
            if (hdr.extent_offset + SQUFS_EXTENT_BYTES > img_.info().sb.total_bytes) return -EIO;
            uint8_t merged[SQUFS_EXTENT_BYTES];
            if (img_.read_at(hdr.extent_offset, merged, sizeof(merged)) != 0) return -EIO;
            for (uint32_t i = 0; i < SQUFS_QUANTA_PER_EXT; ++i) {
                if (hdr.valid_mask & (1u << i))
                    accel_copy(merged + i * SQUFS_QUANTUM_BYTES,
                                combined + i * SQUFS_QUANTUM_BYTES, SQUFS_QUANTUM_BYTES);
            }
            if (img_.write_at(hdr.extent_offset, merged, sizeof(merged)) != 0) return -EIO;
        }
        if (img_.sync() != 0) return -EIO;

        WalTxnHeaderV1 applied = hdr;
        applied.state = WAL_ST_APPLIED;
        seal_wal_header(applied);
        if (img_.write_at(hdr_off, &applied, sizeof(applied)) != 0) return -EIO;
        if (img_.sync() != 0) return -EIO;
        ++local.applied_now;
    }

    next_seq_ = std::max<uint64_t>(max_seq + 1, img_.info().sb.seq);
    cursor_ = max_seq > 0 ? (max_slot + 1) % SQUFS_WAL_MAX_TXN : 0;
    scanned_ = true;
    if (stats) *stats = local;
    return 0;
}

int WalEngine::read_quantum(uint64_t offset, uint8_t out[SQUFS_QUANTUM_BYTES]) {
    if (!out) return -EINVAL;
    if ((offset % SQUFS_QUANTUM_BYTES) != 0 || offset < data_floor() ||
        offset + SQUFS_QUANTUM_BYTES > img_.info().sb.total_bytes)
        return -EINVAL;
    return img_.read_at(offset, out, SQUFS_QUANTUM_BYTES);
}

} // namespace squfs
