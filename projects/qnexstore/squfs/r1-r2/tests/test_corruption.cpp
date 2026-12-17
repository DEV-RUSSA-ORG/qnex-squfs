// SPDX-License-Identifier: GPL-3.0
#include "squfs_wal.h"
#include "squfs_verify.h"
#include "squfs_probe.h"
#include "test_util.h"
#include <cstring>
#include <iostream>
#include <sys/wait.h>

using namespace squfs;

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

    remove_tree(dir);
    return 0;
}
