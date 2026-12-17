// SPDX-License-Identifier: GPL-3.0
#include "squfs_wal.h"
#include "squfs_verify.h"
#include "test_util.h"
#include <cstring>
#include <iostream>
#include <sys/wait.h>

using namespace squfs;

static void run_crash_case(FaultPoint fp) {
    std::string dir = make_temp_dir("crash");
    std::string path = dir + "/wal.img";
    std::string err;
    CHECK(Image::create(path, 2 * 1024 * 1024, "crash", err) == 0);

    uint8_t ext_a[SQUFS_EXTENT_BYTES], ext_b[SQUFS_EXTENT_BYTES];
    uint8_t q_old[SQUFS_QUANTUM_BYTES], q_new[SQUFS_QUANTUM_BYTES];
    fill_pattern(ext_a, sizeof(ext_a), 1001);
    fill_pattern(ext_b, sizeof(ext_b), 2002);
    fill_pattern(q_old, sizeof(q_old), 3003);
    fill_pattern(q_new, sizeof(q_new), 4004);
    // Increment 04: file data starts at the dynamic data_offset; data extent 0
    // belongs to the rev1 root directory, so raw I/O tests use extent 1.
    uint64_t base = 0;
    {
        Image img;
        std::string e2;
        CHECK(img.open_ro(path, e2) == 0);
        base = img.info().sb.data_offset + SQUFS_EXTENT_BYTES;
    }
    uint64_t target = base + 3 * SQUFS_QUANTUM_BYTES;

    {
        Image img;
        CHECK(img.open_rw(path, err) == 0);
        WalEngine wal(img);
        CHECK(wal.write_extent(base, ext_a, 0xff) == 0);
        CHECK(wal.write_quantum(target, q_old) == 0);
    }

    uint8_t expected[SQUFS_EXTENT_BYTES];
    std::memcpy(expected, ext_a, sizeof(expected));
    std::memcpy(expected + 3 * SQUFS_QUANTUM_BYTES, q_new, SQUFS_QUANTUM_BYTES);

    pid_t pid = ::fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        Image child;
        std::string cerr;
        if (child.open_rw(path, cerr) != 0) std::_Exit(2);
        WalEngine wal(child);
        wal.set_fault_hook([fp](FaultPoint p) {
            if (p == fp) std::_Exit(1);
            return false;
        });
        wal.write_quantum(target, q_new);
        std::_Exit(3);
    }
    int status = 0;
    CHECK(::waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 1);

    {
        Image img;
        CHECK(img.open_rw(path, err) == 0);
        WalEngine wal(img);
        ReplayStats st1{};
        CHECK(wal.replay(&st1) == 0);
        uint8_t got[SQUFS_EXTENT_BYTES];
        CHECK(img.read_at(base, got, sizeof(got)) == 0);

        if (fp == FaultPoint::AfterWalData || fp == FaultPoint::AfterWalFlush) {
            CHECK(st1.applied_now == 0);
            CHECK(std::memcmp(got, ext_a, sizeof(got)) == 0 ||
                  std::memcmp(got + 3 * SQUFS_QUANTUM_BYTES, q_old, SQUFS_QUANTUM_BYTES) == 0);
            CHECK(std::memcmp(got + 3 * SQUFS_QUANTUM_BYTES, q_old, SQUFS_QUANTUM_BYTES) == 0);
        } else if (fp == FaultPoint::AfterCommitMarker) {
            CHECK(std::memcmp(got + 3 * SQUFS_QUANTUM_BYTES, q_old, SQUFS_QUANTUM_BYTES) == 0 ||
                  std::memcmp(got + 3 * SQUFS_QUANTUM_BYTES, q_new, SQUFS_QUANTUM_BYTES) == 0);
        } else {
            CHECK(std::memcmp(got, expected, sizeof(got)) == 0);
        }
        for (uint32_t i = 0; i < SQUFS_QUANTA_PER_EXT; ++i) {
            if (i == 3) continue;
            CHECK(std::memcmp(got + i * SQUFS_QUANTUM_BYTES, ext_a + i * SQUFS_QUANTUM_BYTES, SQUFS_QUANTUM_BYTES) == 0);
        }

        std::string hash_after_first = file_streebog512(path);
        ReplayStats st2{};
        CHECK(wal.replay(&st2) == 0);
        CHECK(st2.applied_now == 0);
        CHECK(st2.committed_found == 0);
        std::string hash_after_second = file_streebog512(path);
        CHECK(hash_after_first == hash_after_second);

        uint8_t q_another[SQUFS_QUANTUM_BYTES];
        fill_pattern(q_another, sizeof(q_another), 5005);
        CHECK(wal.write_quantum(base + 5 * SQUFS_QUANTUM_BYTES, q_another) == 0);
        CHECK(wal.next_seq() >= 4);
    }

    VerifyReport rep;
    int vrc = verify_image_ro(path, rep);
    CHECK(vrc == 0);
    CHECK(rep.ok && rep.wal_payload_errors == 0);
    std::cout << "ok: crash at FaultPoint " << static_cast<int>(fp)
              << " -> replay consistent, second replay idempotent, payload_errors=0\n";
    remove_tree(dir);
}

int main() {
    for (int fp = 1; fp <= 8; ++fp) run_crash_case(static_cast<FaultPoint>(fp));

    std::string dir2 = make_temp_dir("ring");
    std::string path = dir2 + "/ring.img";
    std::string err2;
    CHECK(Image::create(path, 2 * 1024 * 1024, "ring", err2) == 0);
    uint8_t q[SQUFS_QUANTUM_BYTES];
    {
        Image img;
        CHECK(img.open_rw(path, err2) == 0);
        const uint64_t dbase = img.info().sb.data_offset + SQUFS_EXTENT_BYTES;
        WalEngine wal(img);
        uint32_t last_seed[8] = {0};
        for (uint32_t i = 0; i < 20; ++i) {
            last_seed[i % 8] = 9000 + i;
            fill_pattern(q, sizeof(q), last_seed[i % 8]);
            // one quantum (quantum 0) in each of the 8 data extents starting at extent 1
            CHECK(wal.write_quantum(dbase + (i % 8) * SQUFS_EXTENT_BYTES, q) == 0);
        }
        for (uint32_t i = 0; i < 8; ++i) {
            uint8_t got[SQUFS_QUANTUM_BYTES];
            CHECK(wal.read_quantum(dbase + i * SQUFS_EXTENT_BYTES, got) == 0);
            uint8_t exp[SQUFS_QUANTUM_BYTES];
            fill_pattern(exp, sizeof(exp), last_seed[i]);
            CHECK(std::memcmp(got, exp, sizeof(got)) == 0);
        }
    }
    std::cout << "ok: WAL ring wrap-around (20 txns across 7 slots) preserves latest quanta\n";

    CHECK(Image::create(path + ".mask", 2 * 1024 * 1024, "mask", err2) == 0);
    {
        Image img;
        CHECK(img.open_rw(path + ".mask", err2) == 0);
        const uint64_t dbase = img.info().sb.data_offset + SQUFS_EXTENT_BYTES;
        WalEngine wal(img);
        uint8_t old_ext[SQUFS_EXTENT_BYTES], new_ext[SQUFS_EXTENT_BYTES], exp[SQUFS_EXTENT_BYTES];
        fill_pattern(old_ext, sizeof(old_ext), 111);
        fill_pattern(new_ext, sizeof(new_ext), 222);
        CHECK(wal.write_extent(dbase, old_ext, 0xff) == 0);
        uint32_t mask = (1u << 0) | (1u << 2);
        CHECK(wal.write_extent(dbase, new_ext, mask) == 0);
        std::memcpy(exp, old_ext, sizeof(exp));
        std::memcpy(exp + 0 * SQUFS_QUANTUM_BYTES, new_ext + 0 * SQUFS_QUANTUM_BYTES, SQUFS_QUANTUM_BYTES);
        std::memcpy(exp + 2 * SQUFS_QUANTUM_BYTES, new_ext + 2 * SQUFS_QUANTUM_BYTES, SQUFS_QUANTUM_BYTES);
        uint8_t got[SQUFS_EXTENT_BYTES];
        CHECK(img.read_at(dbase, got, sizeof(got)) == 0);
        CHECK(std::memcmp(got, exp, sizeof(got)) == 0);
    }
    std::cout << "ok: partial valid_mask extent update merges only selected 8 KiB quanta\n";

    remove_tree(dir2);
    return 0;
}
