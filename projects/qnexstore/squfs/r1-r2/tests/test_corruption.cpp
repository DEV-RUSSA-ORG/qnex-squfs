// SPDX-License-Identifier: GPL-3.0
#include "squfs_wal.h"
#include "squfs_verify.h"
#include "squfs_probe.h"
#include "test_util.h"
#include <cstring>
#include <iostream>
#include <sys/wait.h>

using namespace squfs;

// XORs mask into the byte at offset (true bit flip), unlike pwrite_raw which
// overwrites. Bit-granular corruption is what SECDED is graded against.
static void flip_bits_at(const std::string& path, uint64_t off, uint8_t mask) {
    int fd = ::open(path.c_str(), O_RDWR);
    CHECK(fd >= 0);
    uint8_t b = 0;
    CHECK(::pread(fd, &b, 1, static_cast<off_t>(off)) == 1);
    b = static_cast<uint8_t>(b ^ mask);
    CHECK(::pwrite(fd, &b, 1, static_cast<off_t>(off)) == 1);
    ::close(fd);
}

int main() {
    std::string dir = make_temp_dir("corrupt");
    std::string err;

    std::string p1 = dir + "/torn.img";
    CHECK(Image::create(p1, 2 * 1024 * 1024, "torn", err) == 0);
    uint8_t partial[512];
    fill_pattern(partial, sizeof(partial), 77);
    pwrite_raw(p1, SQUFS_WAL_OFFSET, partial, sizeof(partial));
    {
        Image img;
        CHECK(img.open_rw(p1, err) == 0);
        WalEngine wal(img);
        ReplayStats st{};
        CHECK(wal.replay(&st) == 0);
        CHECK(st.invalid_headers == 1 && st.applied_now == 0);
    }
    VerifyReport rep;
    CHECK(verify_image_ro(p1, rep) == 0);
    CHECK(rep.ok && rep.wal_invalid_headers == 1 && rep.wal_payload_errors == 0);
    std::cout << "ok: truncated/torn uncommitted WAL header ignored safely\n";

    std::string p2 = dir + "/badcrc.img";
    CHECK(Image::create(p2, 2 * 1024 * 1024, "badcrc", err) == 0);
    {
        Image img;
        CHECK(img.open_rw(p2, err) == 0);
        WalEngine wal(img);
        uint8_t q[SQUFS_QUANTUM_BYTES];
        fill_pattern(q, sizeof(q), 88);
        CHECK(wal.write_quantum(img.info().sb.data_offset + SQUFS_EXTENT_BYTES, q) == 0);
    }
    WalTxnHeaderV1 hdr{};
    {
        int fd = ::open(p2.c_str(), O_RDONLY);
        CHECK(::pread(fd, &hdr, sizeof(hdr), wal_slot_offset(0)) == (ssize_t)sizeof(hdr));
        ::close(fd);
    }
    hdr.state = WAL_ST_COMMITTED;
    hdr.header_crc32c ^= 0xffffffffu;
    pwrite_raw(p2, wal_slot_offset(0), &hdr, sizeof(hdr));
    {
        Image img;
        CHECK(img.open_rw(p2, err) == 0);
        WalEngine wal(img);
        ReplayStats st{};
        CHECK(wal.replay(&st) == 0);
        CHECK(st.invalid_headers == 1 && st.applied_now == 0);
    }
    std::cout << "ok: header claiming COMMITTED with invalid CRC rejected without losing valid data\n";

    std::string p3 = dir + "/payload.img";
    CHECK(Image::create(p3, 2 * 1024 * 1024, "payload", err) == 0);
    pid_t pid = ::fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        Image img;
        if (img.open_rw(p3, err) != 0) std::_Exit(2);
        WalEngine wal(img);
        wal.set_fault_hook([](FaultPoint fp) {
            if (fp == FaultPoint::AfterCommitFlush) std::_Exit(1);
            return false;
        });
        uint8_t q[SQUFS_QUANTUM_BYTES];
        fill_pattern(q, sizeof(q), 99);
        wal.write_quantum(img.info().sb.data_offset + SQUFS_EXTENT_BYTES, q);
        std::_Exit(3);
    }
    int status = 0;
    CHECK(::waitpid(pid, &status, 0) == pid);
    uint8_t flip = 0x01;
    pwrite_raw(p3, wal_slot_offset(0) + SQUFS_QUANTUM_BYTES + 100, &flip, 1);
    {
        Image img;
        CHECK(img.open_rw(p3, err) == 0);
        WalEngine wal(img);
        ReplayStats st{};
        CHECK(wal.replay(&st) == -EIO);
    }
    CHECK(verify_image_ro(p3, rep) == -EIO);
    CHECK(!rep.ok && rep.wal_payload_errors == 1);
    std::cout << "ok: committed WAL payload corruption detected loudly (-EIO), never silently applied\n";

    std::string p4 = dir + "/ext_h.img";
    CHECK(Image::create(p4, 2 * 1024 * 1024, "exth", err) == 0);
    pid = ::fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        Image img;
        if (img.open_rw(p4, err) != 0) std::_Exit(2);
        WalEngine wal(img);
        wal.set_fault_hook([](FaultPoint fp) {
            if (fp == FaultPoint::AfterCommitFlush) std::_Exit(1);
            return false;
        });
        uint8_t q[SQUFS_QUANTUM_BYTES];
        fill_pattern(q, sizeof(q), 101);
        wal.write_quantum(img.info().sb.data_offset + SQUFS_EXTENT_BYTES, q);
        std::_Exit(3);
    }
    CHECK(::waitpid(pid, &status, 0) == pid);
    {
        int fd = ::open(p4.c_str(), O_RDWR);
        CHECK(::pread(fd, &hdr, sizeof(hdr), wal_slot_offset(0)) == (ssize_t)sizeof(hdr));
        hdr.extent_streebog[0] ^= 0xff;
        seal_wal_header(hdr);
        CHECK(::pwrite(fd, &hdr, sizeof(hdr), static_cast<off_t>(wal_slot_offset(0))) == (ssize_t)sizeof(hdr));
        ::close(fd);
    }
    {
        Image img;
        CHECK(img.open_rw(p4, err) == 0);
        WalEngine wal(img);
        CHECK(wal.replay() == -EIO);
    }
    CHECK(verify_image_ro(p4, rep) == -EIO);
    std::cout << "ok: extent Streebog mismatch in committed WAL rejected\n";

    std::string p5 = dir + "/ro.img";
    CHECK(Image::create(p5, 2 * 1024 * 1024, "ro", err) == 0);
    {
        Image img;
        CHECK(img.open_rw(p5, err) == 0);
        WalEngine wal(img);
        uint8_t ext[SQUFS_EXTENT_BYTES];
        fill_pattern(ext, sizeof(ext), 202);
        CHECK(wal.write_extent(img.info().sb.data_offset + SQUFS_EXTENT_BYTES, ext, 0xff) == 0);
    }
    std::string before = file_streebog512(p5);
    CHECK(verify_image_ro(p5, rep) == 0);
    ProbeOptions po;
    po.image_path = p5;
    std::string pj = probe_json(po);
    Image ro;
    CHECK(ro.open_ro(p5, err) == 0);
    std::string after = file_streebog512(p5);
    CHECK(before == after);
    std::cout << "ok: read-only verify + probe + open_ro leave image byte-identical (Streebog-512 match)\n";

    // SECDED correction profile (НХ-106): a single-bit error in a protected
    // metadata body is repaired in memory and self-healed on disk; a double-bit
    // error is rejected as an integrity failure (-EILSEQ equivalent), never
    // silently "fixed".
    const SecdedStats stats_before = secded_stats();

    std::string p6 = dir + "/secded1.img";
    CHECK(Image::create(p6, 2 * 1024 * 1024, "secded1", err) == 0);
    flip_bits_at(p6, SQUFS_SB_OFFSET_PRIM + 85, 0x02); // single bit in label[5] (SECDED body word)
    {
        Image img;
        CHECK(img.open_rw(p6, err) == 0);
        CHECK(img.info().primary_status == SbStatus::Ok);
        CHECK(!img.info().used_backup);
        CHECK(std::string(img.info().sb.label) == "secded1");
    }
    {
        uint8_t healed = 0;
        int fd = ::open(p6.c_str(), O_RDONLY);
        CHECK(fd >= 0);
        CHECK(::pread(fd, &healed, 1, static_cast<off_t>(SQUFS_SB_OFFSET_PRIM + 85)) == 1);
        ::close(fd);
        CHECK(healed == 'd'); // "secded1"[5] repaired and persisted (self-heal)
    }
    {
        const SecdedStats st = secded_stats();
        CHECK(st.corrected_single > stats_before.corrected_single);
    }
    VerifyReport rep6;
    CHECK(verify_image_ro(p6, rep6) == 0);
    CHECK(rep6.ok && rep6.primary_status == SbStatus::Ok);
    std::cout << "ok: single-bit error in superblock SECDED area recovered with correction (+counter, self-healed)\n";

    std::string p7 = dir + "/secded2.img";
    CHECK(Image::create(p7, 2 * 1024 * 1024, "secded2", err) == 0);
    flip_bits_at(p7, SQUFS_SB_OFFSET_PRIM + 85, 0x03); // double bit in one SECDED word
    flip_bits_at(p7, SQUFS_SB_OFFSET_BAK + 85, 0x03);
    {
        Image img;
        CHECK(img.open_rw(p7, err) != 0); // -EILSEQ-class integrity failure on both copies
        const SecdedStats st = secded_stats();
        CHECK(st.double_detected > stats_before.double_detected);
    }
    std::cout << "ok: double-bit error in superblock SECDED area rejected (integrity error, no mis-fix)\n";

    const SecdedStats stats_before_wal = secded_stats();
    for (int scenario = 0; scenario < 2; ++scenario) {
        std::string p8 = dir + (scenario == 0 ? "/secded_wal1.img" : "/secded_wal2.img");
        CHECK(Image::create(p8, 2 * 1024 * 1024, "wal", err) == 0);
        pid = ::fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            Image img;
            if (img.open_rw(p8, err) != 0) std::_Exit(2);
            // rev1 layout: raw data I/O uses extent 1 (extent 0 holds the root dir quantum).
            const uint64_t data_off = img.info().sb.data_offset + SQUFS_EXTENT_BYTES;
            WalEngine wal(img);
            wal.set_fault_hook([](FaultPoint fp) {
                if (fp == FaultPoint::AfterCommitFlush) std::_Exit(1);
                return false;
            });
            uint8_t q[SQUFS_QUANTUM_BYTES];
            fill_pattern(q, sizeof(q), 111);
            wal.write_quantum(data_off, q);
            std::_Exit(3);
        }
        CHECK(::waitpid(pid, &status, 0) == pid);
        flip_bits_at(p8, wal_slot_offset(0) + 16, scenario == 0 ? 0x01 : 0x03); // single vs double bit in hdr.seq
        {
            Image img;
            CHECK(img.open_rw(p8, err) == 0);
            const uint64_t data_off = img.info().sb.data_offset + SQUFS_EXTENT_BYTES;
            WalEngine wal(img);
            ReplayStats st{};
            CHECK(wal.replay(&st) == 0);
            if (scenario == 0) {
                CHECK(st.applied_now == 1 && st.invalid_headers == 0);
                uint8_t q[SQUFS_QUANTUM_BYTES];
                CHECK(wal.read_quantum(data_off, q) == 0);
                uint8_t expect[SQUFS_QUANTUM_BYTES];
                fill_pattern(expect, sizeof(expect), 111);
                CHECK(std::memcmp(q, expect, sizeof(q)) == 0);
                const SecdedStats sst = secded_stats();
                CHECK(sst.corrected_single > stats_before_wal.corrected_single);
            } else {
                CHECK(st.applied_now == 0 && st.invalid_headers == 1); // rejected like -EILSEQ
                const SecdedStats sst = secded_stats();
                CHECK(sst.double_detected > stats_before_wal.double_detected);
            }
        }
    }
    std::cout << "ok: WAL header single-bit repaired and applied; double-bit rejected (invalid header)\n";

    remove_tree(dir);
    return 0;
}
