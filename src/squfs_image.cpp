// SPDX-License-Identifier: GPL-3.0
#include "squfs_image.h"
#include "squfs_crypto.h"
#include "qnex_abi.h"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/random.h>
#include <unistd.h>

namespace squfs {

// SECDED-protected superblock body: [0..20) + [24..148) = 36 little-endian words.
static void sb_secded_body(const SuperblockV1& in, uint8_t* body) {
    const uint8_t* raw = reinterpret_cast<const uint8_t*>(&in);
    std::memcpy(body, raw, 20);
    std::memcpy(body + 20, raw + 24, 124);
}

// SECDED-protected WAL header body: [0..36) + [40..392) = 97 little-endian words.
static void wal_secded_body(const WalTxnHeaderV1& in, uint8_t* body) {
    const uint8_t* raw = reinterpret_cast<const uint8_t*>(&in);
    std::memcpy(body, raw, 36);
    std::memcpy(body + 36, raw + 40, 352);
}

// SECDED repair pass over a metadata body: single-bit errors are corrected in
// place (data words, stored code bytes and the fold byte); double-bit errors
// and worse are reported as failure, never mis-fixed. Returns false when the
// body cannot be made consistent with its codes.
static bool secded_repair_body(uint8_t* raw, size_t head_len, size_t body_gap_off, size_t body_gap_len,
                               uint8_t* body, size_t body_len, uint8_t* stored_codes, size_t ncodes,
                               uint8_t& fold_byte, bool& repaired) {
    repaired = false;
    uint8_t codes_from_data[SQUFS_WAL_SECDED_WORDS];
    secded_block_encode(body, body_len, codes_from_data, ncodes);
    const uint8_t fold_from_data = secded_block_fold(codes_from_data, ncodes);
    if (std::memcmp(codes_from_data, stored_codes, ncodes) == 0 && fold_from_data == fold_byte) return true;

    uint8_t fixed[SQUFS_WAL_SECDED_WORDS * 4];
    std::memcpy(fixed, body, body_len);
    const SecdedStatus st = secded_block_decode(fixed, body_len, stored_codes, ncodes);
    if (st == SecdedStatus::DoubleError || st == SecdedStatus::Uncorrectable) return false;

    uint8_t fixed_codes[SQUFS_WAL_SECDED_WORDS];
    secded_block_encode(fixed, body_len, fixed_codes, ncodes);
    if (std::memcmp(fixed, body, body_len) != 0) {
        std::memcpy(raw, fixed, head_len);
        std::memcpy(raw + body_gap_off, fixed + head_len, body_gap_len);
        repaired = true;
    }
    if (std::memcmp(fixed_codes, stored_codes, ncodes) != 0) {
        std::memcpy(stored_codes, fixed_codes, ncodes);
        repaired = true;
    }
    const uint8_t fixed_fold = secded_block_fold(fixed_codes, ncodes);
    if (fixed_fold != fold_byte) {
        fold_byte = fixed_fold;
        repaired = true;
    }
    return repaired;
}

static void sb_checksums(const SuperblockV1& in, uint8_t& secded, uint8_t codes[SQUFS_SB_SECDED_WORDS],
                         uint32_t& crc, uint8_t hash[32]) {
    uint8_t buf[160];
    std::memcpy(buf, &in, sizeof(buf));
    std::memset(buf + 20, 0, 4);
    buf[148] = 0;

    uint8_t body[20 + 124];
    sb_secded_body(in, body);
    secded_block_encode(body, sizeof(body), codes, SQUFS_SB_SECDED_WORDS);
    secded = secded_block_fold(codes, SQUFS_SB_SECDED_WORDS);

    buf[148] = secded;
    crc = crc32c(buf, 20) ^ crc32c(buf + 24, 160 - 24);
    std::memcpy(buf + 20, &crc, 4);
    streebog256(buf, 160, hash);
}

void seal_sb(SuperblockV1& sb) {
    uint8_t hash[32];
    uint8_t secded = 0;
    uint32_t crc = 0;
    sb.secded = 0;
    sb_checksums(sb, secded, sb.secded_words, crc, hash);
    sb.secded = secded;
    sb.header_crc32c = crc;
    std::memcpy(sb.streebog256, hash, 32);
}

SbStatus validate_sb(SuperblockV1& sb, uint64_t file_bytes, bool* corrected) {
    if (corrected) *corrected = false;

    // SECDED first: a single-bit error anywhere in the protected body (magic,
    // version and geometry included) is repaired before the field checks.
    uint8_t body[20 + 124];
    sb_secded_body(sb, body);
    uint8_t* raw = reinterpret_cast<uint8_t*>(&sb);
    bool repaired = false;
    if (!secded_repair_body(raw, 20, 24, 124, body, sizeof(body), sb.secded_words, SQUFS_SB_SECDED_WORDS,
                            sb.secded, repaired))
        return SbStatus::Corrupt;
    if (corrected) *corrected = repaired;

    if (std::memcmp(sb.magic, SQUFS_MAGIC, 8) != 0) return SbStatus::Corrupt;
    if (sb.version != SQUFS_VERSION) return SbStatus::BadVersion;
    if (!valid_geometry(sb.quantum_bytes, sb.extent_bytes)) return SbStatus::BadGeometry;
    if (sb.total_bytes != file_bytes || file_bytes < SQUFS_DATA_OFFSET + SQUFS_MIN_EXTENTS * SQUFS_EXTENT_BYTES ||
        (file_bytes % SQUFS_EXTENT_BYTES) != 0) return SbStatus::BadGeometry;
    if (sb.wal_offset != SQUFS_WAL_OFFSET || sb.wal_quanta != SQUFS_WAL_QUANTA) return SbStatus::BadGeometry;
    if (sb.meta.meta_rev > SQUFS_META_REV1) return SbStatus::BadVersion;
    if (sb.meta.meta_rev == SQUFS_META_REV_NONE) {
        // Legacy flat layout (increments 01-03, kvolinit block devices): data starts
        // immediately after the WAL area.
        if (sb.data_offset != SQUFS_DATA_OFFSET) return SbStatus::BadGeometry;
        if (sb.extent_count != (file_bytes - SQUFS_DATA_OFFSET) / SQUFS_EXTENT_BYTES) return SbStatus::BadGeometry;
    } else {
        // Metadata revision 1: [SQUFS_META_OFFSET, data_offset) = bitmap + inode table.
        if (sb.meta.inode_count < 2) return SbStatus::BadGeometry;
        if (sb.meta.bitmap_quanta < 8 || (sb.meta.bitmap_quanta % 8) != 0 ||
            sb.meta.inode_quanta < 8 || (sb.meta.inode_quanta % 8) != 0) return SbStatus::BadGeometry;
        uint64_t data_off = meta_data_offset(sb.meta);
        if (sb.data_offset != data_off || (sb.data_offset % SQUFS_EXTENT_BYTES) != 0 ||
            sb.data_offset < SQUFS_META_OFFSET || sb.data_offset >= file_bytes) return SbStatus::BadGeometry;
        if (sb.extent_count != (file_bytes - sb.data_offset) / SQUFS_EXTENT_BYTES) return SbStatus::BadGeometry;
        uint32_t need_inodes = sb.meta.inode_quanta * SQUFS_INODES_PER_QUANT;
        if (need_inodes < sb.meta.inode_count) return SbStatus::BadGeometry;
        uint64_t bm_capacity = static_cast<uint64_t>(sb.meta.bitmap_quanta) * SQUFS_BM_CAPACITY;
        if (bm_capacity < sb.extent_count) return SbStatus::BadGeometry;
    }

    uint8_t secded = 0, hash[32], codes[SQUFS_SB_SECDED_WORDS];
    uint32_t crc = 0;
    sb_checksums(sb, secded, codes, crc, hash);
    if (secded != sb.secded) return SbStatus::Corrupt;
    if (crc != sb.header_crc32c) return SbStatus::Corrupt;
    if (std::memcmp(hash, sb.streebog256, 32) != 0) return SbStatus::Corrupt;
    return SbStatus::Ok;
}

static void wal_header_checksums(const WalTxnHeaderV1& in, uint8_t& secded, uint32_t& crc) {
    uint8_t buf[400];
    std::memcpy(buf, &in, sizeof(buf));
    std::memset(buf + 36, 0, 4);
    buf[392] = 0;
    uint8_t body[36 + 352];
    wal_secded_body(in, body);
    uint8_t codes[SQUFS_WAL_SECDED_WORDS];
    secded_block_encode(body, sizeof(body), codes, SQUFS_WAL_SECDED_WORDS);
    secded = secded_block_fold(codes, SQUFS_WAL_SECDED_WORDS);
    crc = crc32c(buf, 36) ^ crc32c(buf + 40, 400 - 40);
}

void seal_wal_header(WalTxnHeaderV1& h) {
    uint8_t body[36 + 352];
    wal_secded_body(h, body);
    h.header_crc32c = 0;
    h.secded = 0;
    secded_block_encode(body, sizeof(body), h.secded_words, SQUFS_WAL_SECDED_WORDS);
    h.secded = secded_block_fold(h.secded_words, SQUFS_WAL_SECDED_WORDS);
    uint8_t buf[400];
    std::memcpy(buf, &h, sizeof(buf));
    std::memset(buf + 36, 0, 4);
    buf[392] = 0;
    h.header_crc32c = crc32c(buf, 36) ^ crc32c(buf + 40, 400 - 40);
}

bool validate_wal_header(WalTxnHeaderV1& h, bool* corrected) {
    if (corrected) *corrected = false;

    // SECDED repair pass first (see validate_sb).
    uint8_t body[36 + 352];
    wal_secded_body(h, body);
    uint8_t* raw = reinterpret_cast<uint8_t*>(&h);
    bool repaired = false;
    if (!secded_repair_body(raw, 36, 40, 352, body, sizeof(body), h.secded_words, SQUFS_WAL_SECDED_WORDS,
                            h.secded, repaired))
        return false;
    if (corrected) *corrected = repaired;

    if (std::memcmp(h.magic, SQUFS_WAL_MAGIC, 8) != 0) return false;
    if (h.version != SQUFS_VERSION) return false;
    if (h.state < WAL_ST_PREPARED || h.state > WAL_ST_APPLIED) return false;
    if (h.type > WAL_TYPE_SNAPSHOT) return false;
    if (h.type == WAL_TYPE_DATA) {
        if ((h.extent_offset % SQUFS_EXTENT_BYTES) != 0 || h.extent_offset < SQUFS_DATA_OFFSET) return false;
    } else {
        // META: quanta[i].offset_in_extent carry absolute target quantum indices;
        // extent_offset must be zero (no single extent target).
        if (h.extent_offset != 0) return false;
    }
    if ((h.valid_mask & ~0xffu) != 0 || h.valid_mask == 0) return false;
    uint8_t secded = 0;
    uint32_t crc = 0;
    wal_header_checksums(h, secded, crc);
    return secded == h.secded && crc == h.header_crc32c;
}

bool wal_header_all_zero(const WalTxnHeaderV1& h) {
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&h);
    for (size_t i = 0; i < sizeof(h); ++i) if (p[i] != 0) return false;
    return true;
}

Image::~Image() { close(); }

void Image::reset_info() {
    info_ = OpenInfo{};
}

void Image::close() {
    if (qfd_ >= 0) {
        if (owner_id_ != 0) {
            qnex_owner_req own{};
            qnex_ioctl_release(qfd_, epoch_, owner_id_, own);
            owner_id_ = 0;
            epoch_ = 0;
        }
        if (blk_fd_ >= 0) {
            qnex_stats_resp st{};
            qnex_ioctl_detach(qfd_, st);
        }
        if (blk_fd_ >= 0) { ::close(blk_fd_); blk_fd_ = -1; }
        ::close(qfd_);
        qfd_ = -1;
    }
    if (fd_ >= 0) { ::close(fd_); fd_ = -1; }
    writable_ = false;
}

int Image::create(const std::string& path, uint64_t total_bytes, const std::string& label,
                  std::string& err, uint32_t inodes) {
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0) {
        if (S_ISBLK(st.st_mode)) { err = "refused: block device is forbidden (use kvolinit via /dev/qnex in disposable VM)"; return -EPERM; }
        if (!S_ISREG(st.st_mode)) { err = "refused: target exists and is not a regular file"; return -EINVAL; }
        err = "refused: image already exists (use a new synthetic path)";
        return -EEXIST;
    }
    if (total_bytes < SQUFS_DATA_OFFSET + SQUFS_MIN_EXTENTS * SQUFS_EXTENT_BYTES ||
        (total_bytes % SQUFS_EXTENT_BYTES) != 0) {
        err = "invalid total_bytes: must be a multiple of 65536 (>= 1179648)";
        return -EINVAL;
    }
    MetaLayoutV1 layout{};
    if (!meta_compute_layout(total_bytes, inodes, layout)) {
        err = "invalid inode count or volume too small for metadata revision 1";
        return -EINVAL;
    }
    int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) { err = std::string("open failed: ") + std::strerror(errno); return -errno; }

    SuperblockV1 sb{};
    std::memcpy(sb.magic, SQUFS_MAGIC, 8);
    sb.version = SQUFS_VERSION;
    sb.quantum_bytes = SQUFS_QUANTUM_BYTES;
    sb.extent_bytes = SQUFS_EXTENT_BYTES;
    if (getrandom(sb.uuid, sizeof(sb.uuid), 0) != (ssize_t)sizeof(sb.uuid)) {
        for (size_t i = 0; i < sizeof(sb.uuid); ++i) sb.uuid[i] = static_cast<uint8_t>(0x51 + i);
    }
    sb.total_bytes = total_bytes;
    sb.wal_offset = SQUFS_WAL_OFFSET;
    sb.wal_quanta = SQUFS_WAL_QUANTA;
    sb.meta = layout;
    sb.data_offset = meta_data_offset(layout);
    sb.extent_count = meta_extent_count(total_bytes, layout);
    std::snprintf(sb.label, sizeof(sb.label), "%s", label.c_str());
    sb.seq = 1;
    seal_sb(sb);

    bool ok = ::ftruncate(fd, static_cast<off_t>(total_bytes)) == 0;

    uint8_t q[SQUFS_QUANTUM_BYTES]{};
    std::memcpy(q, &sb, sizeof(sb));
    ok = ok && ::pwrite(fd, q, sizeof(q), SQUFS_SB_OFFSET_PRIM) == (ssize_t)sizeof(q);
    ok = ok && ::pwrite(fd, q, sizeof(q), SQUFS_SB_OFFSET_BAK) == (ssize_t)sizeof(q);
    std::memset(q, 0, sizeof(q));
    uint64_t wal_bytes = static_cast<uint64_t>(SQUFS_WAL_QUANTA) * SQUFS_QUANTUM_BYTES;
    for (uint64_t off = 0; ok && off < wal_bytes; off += SQUFS_QUANTUM_BYTES)
        ok = ::pwrite(fd, q, sizeof(q), SQUFS_WAL_OFFSET + off) == (ssize_t)sizeof(q);

    // Metadata revision 1: sealed bitmap quanta, inode table with the root
    // directory (slot 1), and the root directory's first quantum at the first
    // data extent (extent index 0 is marked allocated in the bitmap).
    if (ok) {
        const uint64_t now = static_cast<uint64_t>(::time(nullptr));
        for (uint32_t bq = 0; ok && bq < layout.bitmap_quanta; ++bq) {
            BitmapQuantumV1 bmq{};
            std::memcpy(bmq.magic, SQUFS_BM_MAGIC, 8);
            bmq.version = SQUFS_VERSION;
            bmq.quantum_index = bq;
            bmq.base_extent = static_cast<uint64_t>(bq) * SQUFS_BM_CAPACITY;
            bmq.capacity_bits = SQUFS_BM_CAPACITY;
            if (bq == 0) {
                bmq.bits[0] = 0x01; // data extent 0 = root directory
                bmq.used_bits = 1;
            }
            seal_bitmap_quantum(bmq);
            ok = ::pwrite(fd, &bmq, sizeof(bmq), meta_bitmap_base() +
                          static_cast<uint64_t>(bq) * SQUFS_QUANTUM_BYTES) == (ssize_t)sizeof(bmq);
        }
        for (uint32_t iq = 0; ok && iq < layout.inode_quanta; ++iq) {
            InodeV1 table[SQUFS_INODES_PER_QUANT]{};
            if (iq == 0) {
                InodeV1& root = table[SQUFS_INO_ROOT];
                root.state = 1;
                root.mode = S_IFDIR | 0755;
                root.size = 0;
                root.atime = root.mtime = root.ctime = now;
                root.nlink = 1;
                root.extent_count = 1;
                root.extents[0] = 0;
                seal_inode(root);
            }
            ok = ::pwrite(fd, table, sizeof(table), meta_inode_base(layout) +
                          static_cast<uint64_t>(iq) * SQUFS_QUANTUM_BYTES) == (ssize_t)sizeof(table);
        }
        for (uint32_t dq = 0; ok && dq < SQUFS_QUANTA_PER_EXT; ++dq) {
            DirQuantumV1 rootq{};
            std::memcpy(rootq.magic, SQUFS_DIR_MAGIC, 8);
            rootq.version = SQUFS_VERSION;
            rootq.ino = SQUFS_INO_ROOT;
            seal_dir_quantum(rootq);
            ok = ::pwrite(fd, &rootq, sizeof(rootq),
                          sb.data_offset + static_cast<uint64_t>(dq) * SQUFS_QUANTUM_BYTES) == (ssize_t)sizeof(rootq);
        }
    }
    if (ok && ::fdatasync(fd) != 0) ok = false;
    int saved = errno;
    ::close(fd);
    if (!ok) { err = std::string("write failed: ") + std::strerror(saved); return -EIO; }
    return 0;
}

static SbStatus load_sb(Image& img, uint64_t offset, uint64_t file_bytes, SuperblockV1& out) {
    uint8_t q[SQUFS_QUANTUM_BYTES];
    if (img.read_at(offset, q, sizeof(q)) != 0) return SbStatus::Corrupt;
    std::memcpy(&out, q, sizeof(out));
    bool corrected = false;
    SbStatus st = validate_sb(out, file_bytes, &corrected);
    if (st == SbStatus::Ok && corrected && img.writable()) {
        // self-heal: persist the repaired superblock quantum
        uint8_t fixed_q[SQUFS_QUANTUM_BYTES];
        std::memcpy(fixed_q, q, sizeof(fixed_q));
        std::memcpy(fixed_q, &out, sizeof(out));
        if (img.write_at(offset, fixed_q, sizeof(fixed_q)) == 0) {
            std::fprintf(stderr, "squfs: secded: repaired single-bit error in superblock at offset %llu\n",
                         static_cast<unsigned long long>(offset));
        }
    }
    return st;
}

int Image::open_common(const std::string& path, bool rw, std::string& err) {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) { err = "image not found"; return -ENOENT; }
    if (S_ISBLK(st.st_mode)) { err = "refused: block device requires --via-qnex inside disposable VM"; return -EPERM; }
    if (!S_ISREG(st.st_mode)) { err = "refused: not a regular file"; return -EINVAL; }
    int fd = ::open(path.c_str(), (rw ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    if (fd < 0) { err = std::strerror(errno); return -errno; }
    close();
    reset_info();
    fd_ = fd;
    writable_ = rw;
    uint64_t file_bytes = static_cast<uint64_t>(st.st_size);
    if (file_bytes < SQUFS_DATA_OFFSET + SQUFS_MIN_EXTENTS * SQUFS_EXTENT_BYTES ||
        (file_bytes % SQUFS_EXTENT_BYTES) != 0) {
        err = "bad image size: must be a 64 KiB multiple >= 1179648";
        close();
        return -EINVAL;
    }
    SuperblockV1 prim{}, bak{};
    info_.primary_status = load_sb(*this, SQUFS_SB_OFFSET_PRIM, file_bytes, prim);
    info_.backup_status = load_sb(*this, SQUFS_SB_OFFSET_BAK, file_bytes, bak);
    info_.used_backup = false;
    if (info_.primary_status == SbStatus::Ok) {
        info_.sb = prim;
    } else if (info_.backup_status == SbStatus::Ok) {
        info_.sb = bak;
        info_.used_backup = true;
    } else {
        err = "no valid superblock (primary and backup failed validation)";
        SbStatus ps = info_.primary_status, bs = info_.backup_status;
        close();
        return (ps == SbStatus::BadGeometry || bs == SbStatus::BadGeometry) ? -EINVAL : -EIO;
    }
    info_.next_seq = static_cast<uint64_t>(info_.sb.seq);
    return 0;
}

int Image::open_rw(const std::string& path, std::string& err) {
    return open_common(path, true, err);
}

int Image::open_ro(const std::string& path, std::string& err) {
    return open_common(path, false, err);
}

int Image::open_qnex_block(const std::string& blk_path, bool rw, bool allow_blank, std::string& err) {
    struct stat st{};
    if (::stat(blk_path.c_str(), &st) != 0) { err = "block device not found"; return -ENOENT; }
    if (!S_ISBLK(st.st_mode)) { err = "open_qnex_block requires a block device"; return -EINVAL; }

    close();
    reset_info();
    qfd_ = ::open(QNEX_DEV_PATH, O_RDWR | O_CLOEXEC);
    if (qfd_ < 0) { err = std::string("open /dev/qnex failed: ") + std::strerror(errno); qfd_ = -1; return -errno; }

    qnex_abi_hello hello{};
    uint64_t req_feats = QNEX_FEAT_KERNEL_BLOCK_IO | QNEX_FEAT_EPOCH_OWNERSHIP | QNEX_FEAT_SQUFS01;
    int rc = abi_negotiate_fd(qfd_, req_feats, hello);
    if (rc != 0 || hello.active_data_path != QNEX_DATA_PATH_KERNEL ||
        (hello.accepted_features & req_feats) != req_feats) {
        err = "qnex-uapi v1.0 negotiation failed or KERNEL_BLOCK_IO unsupported";
        close();
        return rc != 0 ? rc : -EOPNOTSUPP;
    }

    blk_fd_ = ::open(blk_path.c_str(), (rw ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    if (blk_fd_ < 0) { err = std::strerror(errno); close(); return -errno; }

    qnex_attach_req att{};
    rc = qnex_ioctl_attach(qfd_, blk_fd_, att);
    if (rc != 0) {
        err = "QNEX_IOC_ATTACH refused device (only synthetic loop/ram/virtio allowed)";
        close();
        return rc;
    }

    uint64_t file_bytes = att.total_bytes;
    if (file_bytes < SQUFS_DATA_OFFSET + SQUFS_MIN_EXTENTS * SQUFS_EXTENT_BYTES ||
        (file_bytes % SQUFS_EXTENT_BYTES) != 0) {
        err = "synthetic device size invalid for SQUFS01";
        close();
        return -EINVAL;
    }

    writable_ = rw;
    if (rw) {
        qnex_owner_req own{};
        rc = qnex_ioctl_acquire(qfd_, 0xffffffffu, own);
        if (rc != 0) {
            err = "QNEX_IOC_ACQUIRE failed";
            close();
            return rc;
        }
        epoch_ = own.new_epoch;
        owner_id_ = own.owner_id;
    }

    SuperblockV1 prim{}, bak{};
    info_.primary_status = load_sb(*this, SQUFS_SB_OFFSET_PRIM, file_bytes, prim);
    info_.backup_status = load_sb(*this, SQUFS_SB_OFFSET_BAK, file_bytes, bak);
    info_.used_backup = false;
    if (info_.primary_status == SbStatus::Ok) {
        info_.sb = prim;
    } else if (info_.backup_status == SbStatus::Ok) {
        info_.sb = bak;
        info_.used_backup = true;
    } else if (!allow_blank) {
        err = "no valid SQUFS01 superblock on synthetic block device";
        close();
        return -EIO;
    }
    info_.sb.total_bytes = info_.sb.total_bytes ? info_.sb.total_bytes : file_bytes;
    info_.next_seq = static_cast<uint64_t>(info_.sb.seq ? info_.sb.seq : 1);
    return 0;
}

int Image::init_superblocks(uint64_t total_bytes, const std::string& label, std::string& err) {
    if (!writable_) { err = "not writable"; return -EPERM; }
    if (total_bytes < SQUFS_DATA_OFFSET + SQUFS_MIN_EXTENTS * SQUFS_EXTENT_BYTES ||
        (total_bytes % SQUFS_EXTENT_BYTES) != 0) {
        err = "invalid total_bytes";
        return -EINVAL;
    }
    SuperblockV1 sb{};
    std::memcpy(sb.magic, SQUFS_MAGIC, 8);
    sb.version = SQUFS_VERSION;
    sb.quantum_bytes = SQUFS_QUANTUM_BYTES;
    sb.extent_bytes = SQUFS_EXTENT_BYTES;
    if (getrandom(sb.uuid, sizeof(sb.uuid), 0) != (ssize_t)sizeof(sb.uuid)) {
        for (size_t i = 0; i < sizeof(sb.uuid); ++i) sb.uuid[i] = static_cast<uint8_t>(0x51 + i);
    }
    sb.total_bytes = total_bytes;
    sb.wal_offset = SQUFS_WAL_OFFSET;
    sb.wal_quanta = SQUFS_WAL_QUANTA;
    sb.data_offset = SQUFS_DATA_OFFSET;
    sb.extent_count = (total_bytes - SQUFS_DATA_OFFSET) / SQUFS_EXTENT_BYTES;
    std::snprintf(sb.label, sizeof(sb.label), "%s", label.c_str());
    sb.seq = 1;
    seal_sb(sb);

    uint8_t q[SQUFS_QUANTUM_BYTES]{};
    std::memcpy(q, &sb, sizeof(sb));
    if (write_at(SQUFS_SB_OFFSET_PRIM, q, sizeof(q)) != 0 ||
        write_at(SQUFS_SB_OFFSET_BAK, q, sizeof(q)) != 0) {
        err = "failed writing superblocks";
        return -EIO;
    }
    std::memset(q, 0, sizeof(q));
    uint64_t wal_bytes = static_cast<uint64_t>(SQUFS_WAL_QUANTA) * SQUFS_QUANTUM_BYTES;
    for (uint64_t off = 0; off < wal_bytes; off += SQUFS_QUANTUM_BYTES) {
        if (write_at(SQUFS_WAL_OFFSET + off, q, sizeof(q)) != 0) {
            err = "failed zeroing WAL";
            return -EIO;
        }
    }
    if (sync() != 0) { err = "failed flush"; return -EIO; }
    info_.sb = sb;
    info_.primary_status = SbStatus::Ok;
    info_.backup_status = SbStatus::Ok;
    return 0;
}

int Image::read_at(uint64_t offset, void* buf, size_t len) {
    if (len == 0) return 0;
    if (!buf) return -EINVAL;
    if (qfd_ >= 0) {
        if ((offset % SQUFS_QUANTUM_BYTES) != 0 || (len % SQUFS_QUANTUM_BYTES) != 0) return -EINVAL;
        uint8_t* p = static_cast<uint8_t*>(buf);
        size_t done = 0;
        while (done < len) {
            uint32_t chunk = static_cast<uint32_t>(std::min<uint64_t>(len - done, SQUFS_EXTENT_BYTES));
            uint64_t ack = 0;
            int rc = qnex_ioctl_io(qfd_, false, epoch_, owner_id_, offset + done, chunk, p + done, ack);
            if (rc != 0) return rc;
            done += chunk;
        }
        return 0;
    }
    if (fd_ < 0) return -EBADF;
    ssize_t r = ::pread(fd_, buf, len, static_cast<off_t>(offset));
    return r == static_cast<ssize_t>(len) ? 0 : -EIO;
}

int Image::write_at(uint64_t offset, const void* buf, size_t len) {
    if (!writable_) return -EPERM;
    if (len == 0) return 0;
    if (!buf) return -EINVAL;
    if (qfd_ >= 0) {
        if ((offset % SQUFS_QUANTUM_BYTES) != 0 || (len % SQUFS_QUANTUM_BYTES) != 0) return -EINVAL;
        const uint8_t* p = static_cast<const uint8_t*>(buf);
        size_t done = 0;
        while (done < len) {
            uint32_t chunk = static_cast<uint32_t>(std::min<uint64_t>(len - done, SQUFS_EXTENT_BYTES));
            uint64_t ack = 0;
            int rc = qnex_ioctl_io(qfd_, true, epoch_, owner_id_, offset + done, chunk,
                                   const_cast<uint8_t*>(p + done), ack);
            if (rc != 0) return rc;
            done += chunk;
        }
        return 0;
    }
    ssize_t w = ::pwrite(fd_, buf, len, static_cast<off_t>(offset));
    return w == static_cast<ssize_t>(len) ? 0 : -EIO;
}

int Image::sync() {
    if (!writable_) return 0;
    if (qfd_ >= 0) {
        qnex_stats_resp st{};
        return qnex_ioctl_sync(qfd_, st);
    }
    return ::fdatasync(fd_) == 0 ? 0 : -EIO;
}

} // namespace squfs
