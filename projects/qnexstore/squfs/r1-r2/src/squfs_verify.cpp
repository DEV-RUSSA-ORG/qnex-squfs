// SPDX-License-Identifier: GPL-3.0
#include "squfs_verify.h"
#include "squfs_crypto.h"
#include <cstring>
#include <sstream>

namespace squfs {

static const char* sb_status_str(SbStatus s) {
    switch (s) {
        case SbStatus::Ok: return "ok";
        case SbStatus::Corrupt: return "corrupt";
        case SbStatus::BadVersion: return "bad_version";
        case SbStatus::BadGeometry: return "bad_geometry";
    }
    return "unknown";
}

std::string VerifyReport::to_json() const {
    std::ostringstream os;
    os << "{\n"
       << "  \"schema\": \"squfs-verify/1\",\n"
       << "  \"ok\": " << (ok ? "true" : "false") << ",\n"
       << "  \"degraded\": " << (degraded ? "true" : "false") << ",\n"
       << "  \"used_backup\": " << (used_backup ? "true" : "false") << ",\n"
       << "  \"primary_status\": \"" << sb_status_str(primary_status) << "\",\n"
       << "  \"backup_status\": \"" << sb_status_str(backup_status) << "\",\n"
       << "  \"geometry\": {\"quantum_bytes\": " << quantum_bytes << ", \"extent_bytes\": " << extent_bytes << "},\n"
       << "  \"total_bytes\": " << total_bytes << ",\n"
       << "  \"extent_count\": " << extent_count << ",\n"
       << "  \"extents_nonzero\": " << extents_nonzero << ",\n"
       << "  \"quanta_nonzero\": " << quanta_nonzero << ",\n"
       << "  \"wal\": {\n"
       << "    \"empty\": " << wal_empty << ",\n"
       << "    \"prepared\": " << wal_prepared << ",\n"
       << "    \"committed_pending\": " << wal_committed_pending << ",\n"
       << "    \"applied\": " << wal_applied << ",\n"
       << "    \"invalid_headers\": " << wal_invalid_headers << ",\n"
       << "    \"payload_errors\": " << wal_payload_errors << "\n"
       << "  },\n"
       << "  \"error\": \"" << error << "\"\n"
       << "}\n";
    return os.str();
}

int verify_image_ro(const std::string& path, VerifyReport& rep, bool via_qnex) {
    rep = VerifyReport{};
    Image img;
    std::string err;
    int rc = via_qnex ? img.open_qnex_block(path, false, false, err) : img.open_ro(path, err);
    if (rc != 0) {
        rep.primary_status = img.info().primary_status;
        rep.backup_status = img.info().backup_status;
        rep.error = err;
        return rc;
    }
    const OpenInfo& oi = img.info();
    rep.primary_status = oi.primary_status;
    rep.backup_status = oi.backup_status;
    rep.used_backup = oi.used_backup;
    rep.degraded = (oi.primary_status != SbStatus::Ok || oi.backup_status != SbStatus::Ok);
    rep.quantum_bytes = oi.sb.quantum_bytes;
    rep.extent_bytes = oi.sb.extent_bytes;
    rep.total_bytes = oi.sb.total_bytes;
    rep.extent_count = oi.sb.extent_count;

    for (uint32_t s = 0; s < SQUFS_WAL_MAX_TXN; ++s) {
        WalTxnHeaderV1 hdr{};
        uint64_t hdr_off = wal_slot_offset(s);
        if (img.read_at(hdr_off, &hdr, sizeof(hdr)) != 0) {
            rep.error = "failed reading WAL header";
            return -EIO;
        }
        if (wal_header_all_zero(hdr)) {
            ++rep.wal_empty;
            continue;
        }
        if (!validate_wal_header(hdr)) {
            ++rep.wal_invalid_headers;
            continue;
        }
        if (hdr.extent_offset + SQUFS_EXTENT_BYTES > rep.total_bytes) {
            ++rep.wal_payload_errors;
            rep.error = "WAL extent_offset out of bounds";
            return -EIO;
        }
        uint8_t combined[SQUFS_EXTENT_BYTES];
        uint8_t merged[SQUFS_EXTENT_BYTES];
        if (img.read_at(hdr.extent_offset, merged, sizeof(merged)) != 0) {
            rep.error = "failed reading target extent";
            return -EIO;
        }
        bool pending_diff = false;
        for (uint32_t i = 0; i < SQUFS_QUANTA_PER_EXT; ++i) {
            uint8_t qbuf[SQUFS_QUANTUM_BYTES];
            if (img.read_at(hdr_off + (1 + i) * SQUFS_QUANTUM_BYTES, qbuf, sizeof(qbuf)) != 0) {
                rep.error = "failed reading WAL payload";
                return -EIO;
            }
            uint8_t h[32];
            streebog256(qbuf, sizeof(qbuf), h);
            if (crc32c(qbuf, sizeof(qbuf)) != hdr.quanta[i].crc32c ||
                std::memcmp(h, hdr.quanta[i].streebog, 32) != 0) {
                ++rep.wal_payload_errors;
                rep.error = "WAL payload checksum mismatch";
                return -EIO;
            }
            std::memcpy(combined + i * SQUFS_QUANTUM_BYTES, qbuf, SQUFS_QUANTUM_BYTES);
            if ((hdr.valid_mask & (1u << i)) &&
                std::memcmp(merged + i * SQUFS_QUANTUM_BYTES, qbuf, SQUFS_QUANTUM_BYTES) != 0) {
                pending_diff = true;
            }
        }
        uint8_t eh[32];
        streebog256(combined, sizeof(combined), eh);
        if (std::memcmp(eh, hdr.extent_streebog, 32) != 0) {
            ++rep.wal_payload_errors;
            rep.error = "WAL extent Streebog mismatch";
            return -EIO;
        }
        if (hdr.state == WAL_ST_PREPARED) {
            ++rep.wal_prepared;
        } else if (hdr.state == WAL_ST_COMMITTED) {
            if (pending_diff) ++rep.wal_committed_pending;
            else ++rep.wal_applied;
        } else if (hdr.state == WAL_ST_APPLIED) {
            ++rep.wal_applied;
        }
    }

    uint8_t extent[SQUFS_EXTENT_BYTES];
    for (uint64_t e = 0; e < rep.extent_count; ++e) {
        if (img.read_at(SQUFS_DATA_OFFSET + e * SQUFS_EXTENT_BYTES, extent, sizeof(extent)) != 0) {
            rep.error = "failed reading data extent";
            return -EIO;
        }
        bool nz_extent = false;
        for (uint32_t q = 0; q < SQUFS_QUANTA_PER_EXT; ++q) {
            const uint8_t* p = extent + q * SQUFS_QUANTUM_BYTES;
            uint8_t acc = 0;
            for (uint32_t b = 0; b < SQUFS_QUANTUM_BYTES; ++b) acc |= p[b];
            if (acc != 0) { nz_extent = true; ++rep.quanta_nonzero; }
        }
        if (nz_extent) ++rep.extents_nonzero;
    }

    rep.ok = true;
    return rep.degraded ? 2 : 0;
}

} // namespace squfs
