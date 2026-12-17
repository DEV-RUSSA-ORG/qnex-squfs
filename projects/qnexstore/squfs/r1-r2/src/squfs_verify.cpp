// SPDX-License-Identifier: GPL-3.0
#include "squfs_verify.h"
#include "squfs_meta.h"
#include "squfs_crypto.h"
#include <cstring>
#include <sstream>
#include <sys/stat.h>
#include <vector>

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
       << "  \"meta\": {\n"
       << "    \"rev\": " << meta_rev << ",\n"
       << "    \"bitmap_quanta\": " << meta_bitmap_quanta << ",\n"
       << "    \"inode_quanta\": " << meta_inode_quanta << ",\n"
       << "    \"inode_count\": " << meta_inode_count << ",\n"
       << "    \"inodes_used\": " << meta_inodes_used << ",\n"
       << "    \"extents_used\": " << meta_extents_used << ",\n"
       << "    \"dir_quanta\": " << meta_dir_quanta << ",\n"
       << "    \"errors\": " << meta_errors << ",\n"
       << "    \"root_ok\": " << (root_ok ? "true" : "false") << "\n"
       << "  },\n"
       << "  \"error\": \"" << error << "\"\n"
       << "}\n";
    return os.str();
}

// Increment 04: structural validation of the metadata region (read-only).
static int verify_metadata_ro(Image& img, VerifyReport& rep) {
    const SuperblockV1& sb = img.info().sb;
    const MetaLayoutV1& m = sb.meta;
    rep.meta_rev = m.meta_rev;
    rep.meta_bitmap_quanta = m.bitmap_quanta;
    rep.meta_inode_quanta = m.inode_quanta;
    rep.meta_inode_count = m.inode_count;

    uint8_t qbuf[SQUFS_QUANTUM_BYTES];
    std::vector<uint8_t> bits;
    bits.resize(static_cast<size_t>(m.bitmap_quanta) * SQUFS_BM_BITS_BYTES, 0);

    for (uint32_t bq = 0; bq < m.bitmap_quanta; ++bq) {
        if (img.read_at(meta_bitmap_base() + static_cast<uint64_t>(bq) * SQUFS_QUANTUM_BYTES,
                        qbuf, sizeof(qbuf)) != 0) {
            rep.error = "failed reading bitmap quantum";
            return -EIO;
        }
        const BitmapQuantumV1* bmq = reinterpret_cast<const BitmapQuantumV1*>(qbuf);
        if (!validate_bitmap_quantum(*bmq) || bmq->quantum_index != bq) {
            ++rep.meta_errors;
            rep.error = "bitmap quantum checksum/magic mismatch";
            return -EIO;
        }
        rep.meta_extents_used += bmq->used_bits;
        std::memcpy(bits.data() + static_cast<size_t>(bq) * SQUFS_BM_BITS_BYTES,
                    bmq->bits, SQUFS_BM_BITS_BYTES);
    }

    std::vector<InodeV1> inodes;
    inodes.resize(static_cast<size_t>(m.inode_quanta) * SQUFS_INODES_PER_QUANT);
    for (uint32_t iq = 0; iq < m.inode_quanta; ++iq) {
        if (img.read_at(meta_inode_base(m) + static_cast<uint64_t>(iq) * SQUFS_QUANTUM_BYTES,
                        inodes.data() + static_cast<size_t>(iq) * SQUFS_INODES_PER_QUANT,
                        SQUFS_QUANTUM_BYTES) != 0) {
            rep.error = "failed reading inode table quantum";
            return -EIO;
        }
        for (uint32_t s = 0; s < SQUFS_INODES_PER_QUANT; ++s) {
            const InodeV1& ino = inodes[static_cast<size_t>(iq) * SQUFS_INODES_PER_QUANT + s];
            if (!validate_inode(ino)) {
                ++rep.meta_errors;
                rep.error = "inode record checksum mismatch";
                return -EIO;
            }
        }
    }
    for (uint32_t i = 0; i < m.inode_count; ++i)
        if (inodes[i].state == 1) ++rep.meta_inodes_used;

    auto bit_test = [&](uint64_t ext) -> bool {
        return (bits[static_cast<size_t>(ext >> 3)] >> (ext & 7)) & 1;
    };

    for (uint32_t i = 0; i < m.inode_count; ++i) {
        const InodeV1& ino = inodes[i];
        if (ino.state != 1) continue;
        if ((ino.mode & S_IFMT) == 0 || ino.nlink == 0) {
            ++rep.meta_errors;
            rep.error = "allocated inode with invalid mode/nlink";
            return -EIO;
        }
        for (uint32_t e = 0; e < ino.extent_count; ++e) {
            uint64_t ext = ino.extents[e];
            if (ext >= sb.extent_count || !bit_test(ext)) {
                ++rep.meta_errors;
                rep.error = "inode extent not marked allocated in bitmap";
                return -EIO;
            }
            if ((ino.mode & S_IFMT) == S_IFDIR) {
                for (uint32_t dq = 0; dq < SQUFS_QUANTA_PER_EXT; ++dq) {
                    if (img.read_at(sb.data_offset + ext * SQUFS_EXTENT_BYTES +
                                    static_cast<uint64_t>(dq) * SQUFS_QUANTUM_BYTES,
                                    qbuf, sizeof(qbuf)) != 0) {
                        rep.error = "failed reading directory quantum";
                        return -EIO;
                    }
                    static const uint8_t zero_quantum[SQUFS_QUANTUM_BYTES]{};
                    if (std::memcmp(qbuf, zero_quantum, sizeof(qbuf)) == 0) continue; // unwritten, lazily formatted
                    const DirQuantumV1* dqm = reinterpret_cast<const DirQuantumV1*>(qbuf);
                    if (!validate_dir_quantum(*dqm) || dqm->ino != i) {
                        ++rep.meta_errors;
                        rep.error = "directory quantum checksum/magic/owner mismatch";
                        return -EIO;
                    }
                    ++rep.meta_dir_quanta;
                }
            }
        }
    }

    const InodeV1& root = inodes[SQUFS_INO_ROOT];
    rep.root_ok = root.state == 1 && (root.mode & S_IFMT) == S_IFDIR &&
                  root.extent_count >= 1 && root.extents[0] < sb.extent_count;
    if (!rep.root_ok) {
        ++rep.meta_errors;
        rep.error = "root directory inode invalid";
        return -EIO;
    }
    return 0;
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
    rep.meta_rev = oi.sb.meta.meta_rev;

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
        uint8_t combined[SQUFS_EXTENT_BYTES];
        uint8_t merged[SQUFS_EXTENT_BYTES];
        bool pending_diff = false;
        if (hdr.type == WAL_TYPE_DATA) {
            if (hdr.extent_offset + SQUFS_EXTENT_BYTES > rep.total_bytes) {
                ++rep.wal_payload_errors;
                rep.error = "WAL extent_offset out of bounds";
                return -EIO;
            }
            if (img.read_at(hdr.extent_offset, merged, sizeof(merged)) != 0) {
                rep.error = "failed reading target extent";
                return -EIO;
            }
        }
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
            if (hdr.type == WAL_TYPE_DATA &&
                (hdr.valid_mask & (1u << i)) &&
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
            if (hdr.type == WAL_TYPE_META || pending_diff) ++rep.wal_committed_pending;
            else ++rep.wal_applied;
        } else if (hdr.state == WAL_ST_APPLIED) {
            ++rep.wal_applied;
        }
    }

    uint8_t extent[SQUFS_EXTENT_BYTES];
    for (uint64_t e = 0; e < rep.extent_count; ++e) {
        if (img.read_at(oi.sb.data_offset + e * SQUFS_EXTENT_BYTES, extent, sizeof(extent)) != 0) {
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

    if (oi.sb.meta.meta_rev == SQUFS_META_REV1) {
        if (verify_metadata_ro(img, rep) != 0) return -EIO;
    }

    rep.ok = true;
    return rep.degraded ? 2 : 0;
}

} // namespace squfs
