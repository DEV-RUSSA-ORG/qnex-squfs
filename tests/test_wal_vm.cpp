// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-03: 8x3 WAL hard-reset crash/recovery matrix driven through /dev/qnex.
// Control block, results table, boot marker and crash target live on /dev/vda and survive SysRq 'b'.
#include "squfs01.h"
#include "squfs_crypto.h"
#include "squfs_image.h"
#include "squfs_verify.h"
#include "squfs_wal.h"
#include "qnex_abi.h"
#include "test_util.h"
#include <gcrypt.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <string>
#include <unistd.h>

using namespace squfs;

static constexpr uint64_t VM_DISK_BYTES   = 64ULL * 1024 * 1024;
static constexpr uint64_t CTRL_OFFSET     = SQUFS_DATA_OFFSET + 1 * SQUFS_EXTENT_BYTES;
static constexpr uint64_t RESULT_OFFSET   = SQUFS_DATA_OFFSET + 2 * SQUFS_EXTENT_BYTES;
static constexpr uint64_t MARK_OFFSET     = SQUFS_DATA_OFFSET + 3 * SQUFS_EXTENT_BYTES;
static constexpr uint64_t TARGET_EXT      = SQUFS_DATA_OFFSET + 4 * SQUFS_EXTENT_BYTES;
static constexpr uint64_t TARGET_QUANT    = TARGET_EXT + 3 * SQUFS_QUANTUM_BYTES;
static constexpr uint64_t SENTINEL_EXT    = SQUFS_DATA_OFFSET + 5 * SQUFS_EXTENT_BYTES;
static constexpr uint64_t RO_HASH_BYTES   = 1048576ULL;
static constexpr uint32_t CTRL_STAGE_ARM  = 0;
static constexpr uint32_t CTRL_STAGE_CRASHED = 1;
static constexpr uint32_t CTRL_STAGE_DONE = 2;

struct __attribute__((packed)) CtrlBlock {
    uint8_t  magic[8];
    uint32_t version;
    uint32_t stage;
    uint32_t fp;
    uint32_t rep;
    uint32_t commit_durable;
    uint32_t reserved0;
    uint64_t seed_base;
    uint64_t seed_old;
    uint64_t seed_new;
    uint64_t ack_seq_before;
    uint8_t  region_hash_pre[64];
    uint32_t crc32c;
    uint8_t  secded;                            // XOR fold of secded_words
    uint8_t  secded_words[32];                  // Hamming(39,32) per 32-bit word over [0..128)
    uint8_t  pad[8192 - 133 - 32];
};
static_assert(sizeof(CtrlBlock) == 8192, "CtrlBlock must be exactly one 8 KiB quantum");

struct __attribute__((packed)) ResultRecord {
    uint32_t fp;
    uint32_t rep;
    uint32_t commit_durable;
    uint32_t pre_empty;
    uint32_t pre_prepared;
    uint32_t pre_committed_pending;
    uint32_t pre_applied;
    uint32_t pre_invalid_headers;
    uint32_t pre_state;
    uint32_t sync1_committed_found;
    uint32_t sync1_applied_now;
    uint32_t sync2_applied_now;
    uint32_t post_committed_pending;
    uint32_t post_applied;
    uint32_t ro_verify_unchanged;
    uint8_t  extent_hash_r1[32];
    uint8_t  extent_hash_r2[32];
    uint8_t  region_hash_pre[64];
    uint8_t  region_hash_post[64];
    uint32_t crc32c;
};
static_assert(sizeof(ResultRecord) == 256, "ResultRecord must be 256 bytes");
static_assert(24 * sizeof(ResultRecord) <= SQUFS_QUANTUM_BYTES, "24 records fit in one quantum");

static void make_seeds(uint32_t fp, uint32_t rep, uint64_t& base, uint64_t& old_s, uint64_t& new_s) {
    base  = 100000 + fp * 100 + rep;
    old_s = 200000 + fp * 100 + rep;
    new_s = 300000 + fp * 100 + rep;
}

static void seal_ctrl(CtrlBlock& c) {
    c.crc32c = 0;
    c.secded = 0;
    secded_block_encode(reinterpret_cast<const uint8_t*>(&c), offsetof(CtrlBlock, crc32c),
                        c.secded_words, sizeof(c.secded_words));
    c.secded = secded_block_fold(c.secded_words, sizeof(c.secded_words));
    c.crc32c = crc32c(reinterpret_cast<const uint8_t*>(&c), offsetof(CtrlBlock, crc32c));
}

static bool valid_ctrl(const CtrlBlock& c) {
    if (std::memcmp(c.magic, "SQ03VM01", 8) != 0 || c.version != 1) return false;
    uint8_t codes[32];
    secded_block_encode(reinterpret_cast<const uint8_t*>(&c), offsetof(CtrlBlock, crc32c),
                        codes, sizeof(codes));
    uint32_t crc = crc32c(reinterpret_cast<const uint8_t*>(&c), offsetof(CtrlBlock, crc32c));
    return std::memcmp(codes, c.secded_words, sizeof(codes)) == 0 && secded_block_fold(codes, sizeof(codes)) == c.secded &&
           crc == c.crc32c;
}

static void seal_rec(ResultRecord& r) {
    r.crc32c = crc32c(reinterpret_cast<const uint8_t*>(&r), offsetof(ResultRecord, crc32c));
}

static bool valid_rec(const ResultRecord& r) {
    return r.crc32c == crc32c(reinterpret_cast<const uint8_t*>(&r), offsetof(ResultRecord, crc32c));
}

static void hash_region_raw(Image& img, uint64_t off, uint64_t len, uint8_t out[64]) {
    CHECK((len % SQUFS_EXTENT_BYTES) == 0);
    gcry_md_hd_t hd;
    CHECK(gcry_md_open(&hd, GCRY_MD_STRIBOG512, 0) == 0);
    uint8_t buf[SQUFS_EXTENT_BYTES];
    for (uint64_t o = 0; o < len; o += SQUFS_EXTENT_BYTES) {
        CHECK(img.read_at(off + o, buf, sizeof(buf)) == 0);
        gcry_md_write(hd, buf, sizeof(buf));
    }
    std::memcpy(out, gcry_md_read(hd, GCRY_MD_STRIBOG512), 64);
    gcry_md_close(hd);
}

static void hash_region_ro_raw(const char* blk, uint64_t off, uint64_t len, uint8_t out[64]) {
    Image img;
    std::string err;
    CHECK(img.open_qnex_block(blk, false, false, err) == 0);
    hash_region_raw(img, off, len, out);
    img.close();
}

static std::string hash_bytes32(const void* p, size_t n) {
    uint8_t h[32];
    streebog256(p, n, h);
    return hex_encode(h, 32);
}

static void read_block(const char* blk, uint64_t off, void* buf, uint32_t len = SQUFS_QUANTUM_BYTES) {
    Image img;
    std::string err;
    CHECK(img.open_qnex_block(blk, false, false, err) == 0);
    CHECK(img.read_at(off, buf, len) == 0);
    img.close();
}

static uint64_t kernel_ack_seq() {
    int fd = ::open(QNEX_DEV_PATH, O_RDWR | O_CLOEXEC);
    CHECK(fd >= 0);
    qnex_stats_resp st{};
    CHECK(qnex_ioctl_stats(fd, st) == 0);
    ::close(fd);
    return st.writes;
}

static int cmd_init(const char* blk) {
    Image img;
    std::string err;
    CHECK(img.open_qnex_block(blk, true, true, err) == 0);
    CHECK(img.init_superblocks(VM_DISK_BYTES, "qnex-vm03", err) == 0);

    uint8_t ext[SQUFS_EXTENT_BYTES];
    fill_pattern(ext, sizeof(ext), 0xB50000);
    CHECK(img.write_at(SENTINEL_EXT, ext, sizeof(ext)) == 0);
    CHECK(img.sync() == 0);

    uint8_t q[SQUFS_QUANTUM_BYTES]{};
    std::memcpy(q, "PHASE3", 6);
    CHECK(img.write_at(MARK_OFFSET, q, sizeof(q)) == 0);
    CHECK(img.sync() == 0);

    std::memset(q, 0, sizeof(q));
    CHECK(img.write_at(RESULT_OFFSET, q, sizeof(q)) == 0);
    CHECK(img.sync() == 0);

    CtrlBlock c{};
    std::memcpy(c.magic, "SQ03VM01", 8);
    c.version = 1;
    c.stage = CTRL_STAGE_ARM;
    c.fp = 1;
    c.rep = 1;
    seal_ctrl(c);
    std::memset(q, 0, sizeof(q));
    std::memcpy(q, &c, sizeof(c));
    CHECK(img.write_at(CTRL_OFFSET, q, sizeof(q)) == 0);
    CHECK(img.sync() == 0);
    img.close();
    std::cout << "VM03-INIT-OK disk_bytes=" << VM_DISK_BYTES << " ctrl_offset=" << CTRL_OFFSET
              << " target_extent=" << TARGET_EXT << " target_quantum=" << TARGET_QUANT << std::endl;
    return 0;
}

static int cmd_arm_next(const char* blk) {
    Image img;
    std::string err;
    CHECK(img.open_qnex_block(blk, true, false, err) == 0);

    uint8_t q[SQUFS_QUANTUM_BYTES];
    CHECK(img.read_at(CTRL_OFFSET, q, sizeof(q)) == 0);
    CtrlBlock c{};
    std::memcpy(&c, q, sizeof(c));
    CHECK(valid_ctrl(c));
    if (c.stage == CTRL_STAGE_DONE) {
        img.close();
        std::cout << "VM03-ALL-ARMED-DONE" << std::endl;
        return 0;
    }
    CHECK(c.stage == CTRL_STAGE_ARM);
    uint32_t fp = c.fp, rep = c.rep;
    CHECK(fp >= 1 && fp <= 8 && rep >= 1 && rep <= 3);

    uint64_t base, old_s, new_s;
    make_seeds(fp, rep, base, old_s, new_s);
    uint8_t ext_old[SQUFS_EXTENT_BYTES], q_old[SQUFS_QUANTUM_BYTES], q_new[SQUFS_QUANTUM_BYTES];
    fill_pattern(ext_old, sizeof(ext_old), static_cast<uint32_t>(base));
    fill_pattern(q_old, sizeof(q_old), static_cast<uint32_t>(old_s));
    fill_pattern(q_new, sizeof(q_new), static_cast<uint32_t>(new_s));
    std::memcpy(ext_old + 3 * SQUFS_QUANTUM_BYTES, q_old, sizeof(q_old));

    WalEngine wal(img);
    CHECK(wal.write_extent(TARGET_EXT, ext_old, 0xff) == 0);
    CHECK(wal.sync() == 0);

    uint64_t ack_before = kernel_ack_seq();
    uint8_t reg_hash[64];
    hash_region_raw(img, 0, RO_HASH_BYTES, reg_hash);

    std::memset(&c, 0, sizeof(c));
    std::memcpy(c.magic, "SQ03VM01", 8);
    c.version = 1;
    c.stage = CTRL_STAGE_CRASHED;
    c.fp = fp;
    c.rep = rep;
    c.commit_durable = (fp >= 4) ? 1u : 0u;
    c.seed_base = base;
    c.seed_old = old_s;
    c.seed_new = new_s;
    c.ack_seq_before = ack_before;
    std::memcpy(c.region_hash_pre, reg_hash, sizeof(c.region_hash_pre));
    seal_ctrl(c);
    std::memset(q, 0, sizeof(q));
    std::memcpy(q, &c, sizeof(c));
    CHECK(img.write_at(CTRL_OFFSET, q, sizeof(q)) == 0);
    CHECK(wal.sync() == 0);

    std::cout << "CRASH_ARMED fp=" << fp << " rep=" << rep
              << " next_wal_seq=" << (wal.next_seq() - 1)
              << " ack_seq_before=" << ack_before
              << " commit_durable=" << c.commit_durable
              << " region_streebog512=" << hex_encode(reg_hash, 64) << std::endl;

    wal.set_fault_hook([fp, rep](FaultPoint p) -> bool {
        if (static_cast<int>(p) != static_cast<int>(fp)) return false;
        char msg[128];
        int n = std::snprintf(msg, sizeof(msg), "CRASH_RESET_NOW fp=%u rep=%u commit_durable=%u\n",
                              fp, rep, fp >= 4 ? 1u : 0u);
        ssize_t w1 = ::write(STDOUT_FILENO, msg, static_cast<size_t>(n));
        (void)w1;
        int sfd = ::open("/proc/sysrq-trigger", O_WRONLY | O_CLOEXEC);
        if (sfd >= 0) {
            ssize_t w2 = ::write(sfd, "b", 1);
            (void)w2;
        }
        std::_Exit(1);
    });

    int rc = wal.write_quantum(TARGET_QUANT, q_new);
    img.close();
    if (rc == -EINTR) {
        std::cerr << "SysRq inside hook unavailable; requesting shell fallback reset\n";
        return 42;
    }
    std::cerr << "FATAL: crash hook did not fire/reset at fp=" << fp << " rc=" << rc << "\n";
    return 1;
}

static int cmd_recover(const char* blk) {
    uint8_t reg_before[64], reg_after[64];
    hash_region_ro_raw(blk, 0, RO_HASH_BYTES, reg_before);
    VerifyReport pre;
    int pre_rc = verify_image_ro(blk, pre, true);
    std::cout << "PRE-REPLAY-VERIFY rc=" << pre_rc << " " << pre.to_json();
    CHECK(pre_rc == 0);
    CHECK(pre.ok && pre.wal_payload_errors == 0 && pre.wal_invalid_headers == 0);
    hash_region_ro_raw(blk, 0, RO_HASH_BYTES, reg_after);
    CHECK(std::memcmp(reg_before, reg_after, 64) == 0);

    CtrlBlock c{};
    read_block(blk, CTRL_OFFSET, &c);
    CHECK(valid_ctrl(c));
    CHECK(c.stage == CTRL_STAGE_CRASHED);
    uint32_t fp = c.fp, rep = c.rep;
    {
        Image dimg;
        std::string derr;
        CHECK(dimg.open_qnex_block(blk, false, false, derr) == 0);
        for (uint32_t s = 0; s < SQUFS_WAL_MAX_TXN; ++s) {
            uint8_t hq[SQUFS_QUANTUM_BYTES];
            CHECK(dimg.read_at(wal_slot_offset(s), hq, sizeof(hq)) == 0);
            WalTxnHeaderV1 h{};
            std::memcpy(&h, hq, sizeof(h));
            if (!wal_header_all_zero(h)) {
                std::cout << "WAL_SLOT_DUMP slot=" << s << " state=" << h.state << " seq=" << h.seq
                          << " extent=" << h.extent_offset << " mask=" << h.valid_mask
                          << " valid=" << validate_wal_header(h)
                          << " head64=" << hex_encode(hq, 64) << std::endl;
            }
        }
        dimg.close();
    }
    uint64_t base, old_s, new_s;
    make_seeds(fp, rep, base, old_s, new_s);
    CHECK(c.seed_base == base && c.seed_old == old_s && c.seed_new == new_s);
    CHECK(c.commit_durable == (fp >= 4 ? 1u : 0u));

    uint8_t ext_old[SQUFS_EXTENT_BYTES], ext_new[SQUFS_EXTENT_BYTES];
    uint8_t q_old[SQUFS_QUANTUM_BYTES], q_new[SQUFS_QUANTUM_BYTES];
    fill_pattern(ext_old, sizeof(ext_old), static_cast<uint32_t>(base));
    fill_pattern(q_old, sizeof(q_old), static_cast<uint32_t>(old_s));
    fill_pattern(q_new, sizeof(q_new), static_cast<uint32_t>(new_s));
    std::memcpy(ext_old + 3 * SQUFS_QUANTUM_BYTES, q_old, sizeof(q_old));
    std::memcpy(ext_new, ext_old, sizeof(ext_new));
    std::memcpy(ext_new + 3 * SQUFS_QUANTUM_BYTES, q_new, sizeof(q_new));

    uint8_t got_pre[SQUFS_EXTENT_BYTES];
    read_block(blk, TARGET_EXT, got_pre, SQUFS_EXTENT_BYTES);
    for (uint32_t i = 0; i < SQUFS_QUANTA_PER_EXT; ++i) {
        if (i == 3) continue;
        CHECK(std::memcmp(got_pre + i * SQUFS_QUANTUM_BYTES, ext_old + i * SQUFS_QUANTUM_BYTES, SQUFS_QUANTUM_BYTES) == 0);
    }
    bool pre_is_new = std::memcmp(got_pre + 3 * SQUFS_QUANTUM_BYTES, q_new, SQUFS_QUANTUM_BYTES) == 0;
    bool pre_is_old = std::memcmp(got_pre + 3 * SQUFS_QUANTUM_BYTES, q_old, SQUFS_QUANTUM_BYTES) == 0;
    CHECK(pre_is_new || pre_is_old);

    if (fp <= 2) CHECK(pre_is_old);
    if (fp <= 2) CHECK(pre.wal_prepared >= 1 && pre.wal_committed_pending == 0);
    if (fp == 4) CHECK(pre.wal_committed_pending == 1 && pre_is_old);
    if (fp >= 7) CHECK(pre.wal_committed_pending == 0 && pre_is_new);

    ReplayStats st1{}, st2{};
    uint8_t got1[SQUFS_EXTENT_BYTES], got2[SQUFS_EXTENT_BYTES], sent[SQUFS_EXTENT_BYTES];
    uint8_t reg_post_replay[64];
    {
        Image img;
        std::string err;
        CHECK(img.open_qnex_block(blk, true, false, err) == 0);
        WalEngine wal(img);
        CHECK(wal.replay(&st1) == 0);
        CHECK(wal.sync() == 0);
        CHECK(img.read_at(TARGET_EXT, got1, sizeof(got1)) == 0);

        if (fp <= 2) {
            CHECK(st1.applied_now == 0);
            CHECK(std::memcmp(got1, ext_old, sizeof(got1)) == 0);
        } else if (fp == 3) {
            CHECK(std::memcmp(got1, ext_old, sizeof(got1)) == 0 || std::memcmp(got1, ext_new, sizeof(got1)) == 0);
        } else {
            CHECK(std::memcmp(got1, ext_new, sizeof(got1)) == 0);
        }

        CHECK(wal.replay(&st2) == 0);
        CHECK(st2.applied_now == 0 && st2.committed_found == 0);
        CHECK(wal.sync() == 0);
        CHECK(img.read_at(TARGET_EXT, got2, sizeof(got2)) == 0);
        CHECK(std::memcmp(got1, got2, sizeof(got1)) == 0);

        fill_pattern(sent, sizeof(sent), 0xB50000);
        uint8_t sent_got[SQUFS_EXTENT_BYTES];
        CHECK(img.read_at(SENTINEL_EXT, sent_got, sizeof(sent_got)) == 0);
        CHECK(std::memcmp(sent, sent_got, sizeof(sent)) == 0);
        hash_region_raw(img, 0, RO_HASH_BYTES, reg_post_replay);
        img.close();
    }

    uint8_t reg_v2_pre[64], reg_v2_post[64];
    hash_region_ro_raw(blk, 0, RO_HASH_BYTES, reg_v2_pre);
    VerifyReport post;
    int post_rc = verify_image_ro(blk, post, true);
    std::cout << "POST-REPLAY-VERIFY rc=" << post_rc << " " << post.to_json();
    CHECK(post_rc == 0);
    CHECK(post.ok && post.wal_committed_pending == 0 && post.wal_payload_errors == 0 && post.wal_invalid_headers == 0);
    hash_region_ro_raw(blk, 0, RO_HASH_BYTES, reg_v2_post);
    CHECK(std::memcmp(reg_v2_pre, reg_v2_post, 64) == 0);
    CHECK(std::memcmp(reg_post_replay, reg_v2_pre, 64) == 0);

    ResultRecord r{};
    r.fp = fp;
    r.rep = rep;
    r.commit_durable = c.commit_durable;
    r.pre_empty = pre.wal_empty;
    r.pre_prepared = pre.wal_prepared;
    r.pre_committed_pending = pre.wal_committed_pending;
    r.pre_applied = pre.wal_applied;
    r.pre_invalid_headers = pre.wal_invalid_headers;
    r.pre_state = pre_is_new ? 1u : 0u;
    r.sync1_committed_found = st1.committed_found;
    r.sync1_applied_now = st1.applied_now;
    r.sync2_applied_now = st2.applied_now;
    r.post_committed_pending = post.wal_committed_pending;
    r.post_applied = post.wal_applied;
    r.ro_verify_unchanged = 1;
    std::string eh1 = hash_bytes32(got1, sizeof(got1));
    std::string eh2 = hash_bytes32(got2, sizeof(got2));
    CHECK(eh1 == eh2);
    std::memcpy(r.extent_hash_r1, eh1.data(), 32);
    std::memcpy(r.extent_hash_r2, eh2.data(), 32);
    std::memcpy(r.region_hash_pre, reg_before, 64);
    std::memcpy(r.region_hash_post, reg_v2_post, 64);
    seal_rec(r);

    {
        Image img;
        std::string err;
        CHECK(img.open_qnex_block(blk, true, false, err) == 0);
        uint8_t rbuf[SQUFS_QUANTUM_BYTES];
        CHECK(img.read_at(RESULT_OFFSET, rbuf, sizeof(rbuf)) == 0);
        std::memcpy(rbuf + ((fp - 1) * 3 + (rep - 1)) * sizeof(ResultRecord), &r, sizeof(r));
        CHECK(img.write_at(RESULT_OFFSET, rbuf, sizeof(rbuf)) == 0);

        CtrlBlock next{};
        std::memcpy(next.magic, "SQ03VM01", 8);
        next.version = 1;
        if (fp == 8 && rep == 3) {
            next.stage = CTRL_STAGE_DONE;
            next.fp = 8;
            next.rep = 3;
        } else {
            next.stage = CTRL_STAGE_ARM;
            next.fp = (rep == 3) ? fp + 1 : fp;
            next.rep = (rep == 3) ? 1 : rep + 1;
        }
        seal_ctrl(next);
        uint8_t q[SQUFS_QUANTUM_BYTES]{};
        std::memcpy(q, &next, sizeof(next));
        CHECK(img.write_at(CTRL_OFFSET, q, sizeof(q)) == 0);
        CHECK(img.sync() == 0);
        img.close();
    }

    std::cout << "CRASH_CASE_RESULT fp=" << fp << " rep=" << rep
              << " commit_durable=" << r.commit_durable
              << " pre{empty=" << r.pre_empty << ",prepared=" << r.pre_prepared
              << ",committed_pending=" << r.pre_committed_pending << ",applied=" << r.pre_applied << "}"
              << " pre_state=" << (pre_is_new ? "new" : "old")
              << " replay1{committed_found=" << r.sync1_committed_found << ",applied_now=" << r.sync1_applied_now << "}"
              << " replay2{applied_now=" << r.sync2_applied_now << "}"
              << " post{committed_pending=" << r.post_committed_pending << ",applied=" << r.post_applied << "}"
              << " extent_streebog256=" << eh1
              << " ro_verify_unchanged=1" << std::endl;
    return 0;
}

static int cmd_summary(const char* blk) {
    CtrlBlock c{};
    read_block(blk, CTRL_OFFSET, &c);
    CHECK(valid_ctrl(c) && c.stage == CTRL_STAGE_DONE);
    uint8_t rbuf[SQUFS_QUANTUM_BYTES];
    read_block(blk, RESULT_OFFSET, rbuf);

    uint32_t pass = 0;
    std::cout << "=== 8x3 WAL CRASH/RECOVERY MATRIX (through /dev/qnex + SysRq hard reset) ===\n";
    for (uint32_t fp = 1; fp <= 8; ++fp) {
        for (uint32_t rep = 1; rep <= 3; ++rep) {
            ResultRecord r{};
            std::memcpy(&r, rbuf + ((fp - 1) * 3 + (rep - 1)) * sizeof(ResultRecord), sizeof(r));
            CHECK(valid_rec(r) && r.fp == fp && r.rep == rep);
            CHECK(r.ro_verify_unchanged == 1 && r.sync2_applied_now == 0 && r.post_committed_pending == 0);
            CHECK(std::memcmp(r.extent_hash_r1, r.extent_hash_r2, 32) == 0);
            ++pass;
            std::cout << "MATRIX fp=" << fp << " rep=" << rep
                      << " acked=" << r.commit_durable
                      << " pre_pending=" << r.pre_committed_pending
                      << " pre_prepared=" << r.pre_prepared
                      << " pre_state=" << (r.pre_state ? "new" : "old")
                      << " applied_now=" << r.sync1_applied_now
                      << " replay2_applied=" << r.sync2_applied_now
                      << " ro_unchanged=" << r.ro_verify_unchanged
                      << " PASS\n";
        }
    }
    CHECK(pass == 24);
    std::cout << "CRASH_MATRIX_8x3_ALL_PASS count=" << pass << std::endl;
    return 0;
}

int main(int argc, char** argv) {
    if (argc != 3) {
        std::cerr << "usage: test_wal_vm <--init|--arm-next|--recover|--summary> <blkdev>\n";
        return 64;
    }
    std::string mode = argv[1];
    if (mode == "--init") return cmd_init(argv[2]);
    if (mode == "--arm-next") return cmd_arm_next(argv[2]);
    if (mode == "--recover") return cmd_recover(argv[2]);
    if (mode == "--summary") return cmd_summary(argv[2]);
    return 64;
}
