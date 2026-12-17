// SPDX-License-Identifier: GPL-3.0
#include "squfs_wal.h"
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

int WalEngine::write_quantum(uint64_t offset, const uint8_t data[SQUFS_QUANTUM_BYTES]) {
    if (!data) return -EINVAL;
    if ((offset % SQUFS_QUANTUM_BYTES) != 0 || offset < SQUFS_DATA_OFFSET ||
        offset + SQUFS_QUANTUM_BYTES > img_.info().sb.total_bytes)
        return -EINVAL;
    uint8_t extent[SQUFS_EXTENT_BYTES];
    uint64_t base = offset - (offset % SQUFS_EXTENT_BYTES);
    if (img_.read_at(base, extent, sizeof(extent)) != 0) return -EIO;
    uint32_t idx = static_cast<uint32_t>((offset % SQUFS_EXTENT_BYTES) / SQUFS_QUANTUM_BYTES);
    std::memcpy(extent + idx * SQUFS_QUANTUM_BYTES, data, SQUFS_QUANTUM_BYTES);
    return write_extent(base, extent, 1u << idx);
}

int WalEngine::write_extent(uint64_t extent_offset, const uint8_t extent[SQUFS_EXTENT_BYTES], uint32_t valid_mask) {
    if (!img_.writable() || !extent) return -EPERM;
    if (valid_mask == 0 || (valid_mask & ~0xffu) != 0) return -EINVAL;
    if (extent_offset < SQUFS_DATA_OFFSET || (extent_offset % SQUFS_EXTENT_BYTES) != 0 ||
        extent_offset + SQUFS_EXTENT_BYTES > img_.info().sb.total_bytes)
        return -EINVAL;

    uint64_t seq = 0, hdr_off = 0;
    uint32_t slot = 0;
    if (int rc = allocate_txn(seq, slot, hdr_off); rc != 0) return rc;

    WalTxnHeaderV1 hdr{};
    std::memcpy(hdr.magic, SQUFS_WAL_MAGIC, 8);
    hdr.version = SQUFS_VERSION;
    hdr.state = WAL_ST_PREPARED;
    hdr.seq = seq;
    hdr.extent_offset = extent_offset;
    hdr.valid_mask = valid_mask;

    uint8_t zero_q[SQUFS_QUANTUM_BYTES]{};
    uint8_t combined[SQUFS_EXTENT_BYTES];
    for (uint32_t i = 0; i < SQUFS_QUANTA_PER_EXT; ++i) {
        const uint8_t* q = (valid_mask & (1u << i)) ? extent + i * SQUFS_QUANTUM_BYTES : zero_q;
        hdr.quanta[i].crc32c = crc32c(q, SQUFS_QUANTUM_BYTES);
        streebog256(q, SQUFS_QUANTUM_BYTES, hdr.quanta[i].streebog);
        hdr.quanta[i].offset_in_extent = i * SQUFS_QUANTUM_BYTES;
        std::memcpy(combined + i * SQUFS_QUANTUM_BYTES, q, SQUFS_QUANTUM_BYTES);
    }
    streebog256(combined, sizeof(combined), hdr.extent_streebog);
    seal_wal_header(hdr);

    WalTxnHeaderV1 empty_hdr{};
    if (img_.write_at(hdr_off, &empty_hdr, sizeof(empty_hdr)) != 0) return -EIO;
    for (uint32_t i = 0; i < SQUFS_QUANTA_PER_EXT; ++i) {
        if (img_.write_at(hdr_off + (1 + i) * SQUFS_QUANTUM_BYTES,
                          combined + i * SQUFS_QUANTUM_BYTES, SQUFS_QUANTUM_BYTES) != 0)
            return -EIO;
    }
    if (img_.write_at(hdr_off, &hdr, sizeof(hdr)) != 0) return -EIO;
    if (hit(FaultPoint::AfterWalData)) return -EINTR;

    if (img_.sync() != 0) return -EIO;
    if (hit(FaultPoint::AfterWalFlush)) return -EINTR;

    hdr.state = WAL_ST_COMMITTED;
    seal_wal_header(hdr);
    if (img_.write_at(hdr_off, &hdr, sizeof(hdr)) != 0) return -EIO;
    if (hit(FaultPoint::AfterCommitMarker)) return -EINTR;

    if (img_.sync() != 0) return -EIO;
    ++acked_txns_;
    if (hit(FaultPoint::AfterCommitFlush)) return -EINTR;

    uint8_t old_extent[SQUFS_EXTENT_BYTES];
    if (img_.read_at(extent_offset, old_extent, sizeof(old_extent)) != 0) return -EIO;
    for (uint32_t i = 0; i < SQUFS_QUANTA_PER_EXT; ++i) {
        if (valid_mask & (1u << i))
            std::memcpy(old_extent + i * SQUFS_QUANTUM_BYTES, extent + i * SQUFS_QUANTUM_BYTES, SQUFS_QUANTUM_BYTES);
    }
    if (img_.write_at(extent_offset, old_extent, sizeof(old_extent)) != 0) return -EIO;
    if (hit(FaultPoint::AfterExtentWrite)) return -EINTR;

    if (img_.sync() != 0) return -EIO;
    if (hit(FaultPoint::AfterExtentFlush)) return -EINTR;

    hdr.state = WAL_ST_APPLIED;
    seal_wal_header(hdr);
    if (img_.write_at(hdr_off, &hdr, sizeof(hdr)) != 0) return -EIO;
    if (hit(FaultPoint::AfterAppliedMarker)) return -EINTR;

    if (img_.sync() != 0) return -EIO;
    if (hit(FaultPoint::AfterAppliedFlush)) return -EINTR;
    return 0;
}

int WalEngine::sync() {
    return img_.sync();
}

int WalEngine::replay(ReplayStats* stats) {
    if (!img_.writable()) return -EPERM;
    ReplayStats local{};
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
        if (hdr.extent_offset + SQUFS_EXTENT_BYTES > img_.info().sb.total_bytes) return -EIO;

        uint8_t merged[SQUFS_EXTENT_BYTES];
        if (img_.read_at(hdr.extent_offset, merged, sizeof(merged)) != 0) return -EIO;
        uint8_t combined[SQUFS_EXTENT_BYTES];
        for (uint32_t i = 0; i < SQUFS_QUANTA_PER_EXT; ++i) {
            uint8_t qbuf[SQUFS_QUANTUM_BYTES];
            if (img_.read_at(hdr_off + (1 + i) * SQUFS_QUANTUM_BYTES, qbuf, sizeof(qbuf)) != 0) return -EIO;
            if (crc32c(qbuf, sizeof(qbuf)) != hdr.quanta[i].crc32c) return -EIO;
            uint8_t h[32];
            streebog256(qbuf, sizeof(qbuf), h);
            if (std::memcmp(h, hdr.quanta[i].streebog, 32) != 0) return -EIO;
            std::memcpy(combined + i * SQUFS_QUANTUM_BYTES, qbuf, SQUFS_QUANTUM_BYTES);
            if (hdr.valid_mask & (1u << i))
                std::memcpy(merged + i * SQUFS_QUANTUM_BYTES, qbuf, SQUFS_QUANTUM_BYTES);
        }
        uint8_t eh[32];
        streebog256(combined, sizeof(combined), eh);
        if (std::memcmp(eh, hdr.extent_streebog, 32) != 0) return -EIO;

        if (img_.write_at(hdr.extent_offset, merged, sizeof(merged)) != 0) return -EIO;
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
    if ((offset % SQUFS_QUANTUM_BYTES) != 0 || offset < SQUFS_DATA_OFFSET ||
        offset + SQUFS_QUANTUM_BYTES > img_.info().sb.total_bytes)
        return -EINVAL;
    return img_.read_at(offset, out, SQUFS_QUANTUM_BYTES);
}

} // namespace squfs
