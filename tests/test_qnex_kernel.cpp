// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-02: in-VM contract, ownership, geometry, error-path and block-I/O tests for /dev/qnex.
#include "squfs01.h"
#include "squfs_crypto.h"
#include "squfs_image.h"
#include "squfs_verify.h"
#include "qnex_abi.h"
#include "test_util.h"
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <thread>
#include <vector>

using namespace squfs;

static int open_qnex() {
    int fd = ::open(QNEX_DEV_PATH, O_RDWR | O_CLOEXEC);
    CHECK(fd >= 0);
    return fd;
}

static void test_abi_and_negative_ioctl() {
    int fd1 = open_qnex();
    int fd2 = open_qnex();

    qnex_abi_hello h{};
    uint64_t want = QNEX_FEAT_KERNEL_BLOCK_IO | QNEX_FEAT_EPOCH_OWNERSHIP | QNEX_FEAT_SQUFS01;
    CHECK(abi_negotiate_fd(fd1, want, h) == 0);
    CHECK((h.accepted_features & want) == want);
    CHECK(h.active_data_path == QNEX_DATA_PATH_KERNEL);
    std::cout << "ok: /dev/qnex ABI v1.0 negotiation -> KERNEL_BLOCK_IO | EPOCH_OWNERSHIP | SQUFS01, path=KERNEL\n";

    qnex_abi_hello bad = h;
    bad.abi_major = 2;
    CHECK(::ioctl(fd1, QNEX_IOC_NEGOTIATE, &bad) == -1 && errno == EPROTONOSUPPORT);
    bad = h; bad.magic = 0x12345678;
    CHECK(::ioctl(fd1, QNEX_IOC_NEGOTIATE, &bad) == -1 && errno == EINVAL);
    bad = h; bad.struct_size = 16;
    CHECK(::ioctl(fd1, QNEX_IOC_NEGOTIATE, &bad) == -1 && errno == EINVAL);
    bad = h; bad.flags = 1;
    CHECK(::ioctl(fd1, QNEX_IOC_NEGOTIATE, &bad) == -1 && errno == EINVAL);
    CHECK(::ioctl(fd1, QNEX_IOC_WRITE, nullptr) == -1 && errno == EFAULT);
    CHECK(::ioctl(fd1, _IO(QNEX_IOC_MAGIC, 0x7f), nullptr) == -1 && errno == ENOTTY);
    std::cout << "ok: negative ioctl (major=2, bad magic/size/flags, NULL ptr, unknown cmd) rejected\n";

    int regfd = ::open("/etc/kernel-config", O_RDONLY);
    CHECK(regfd >= 0);
    qnex_attach_req att{};
    CHECK(qnex_ioctl_attach(fd1, regfd, att) == -EINVAL);
    ::close(regfd);
    int nullfd = ::open("/dev/null", O_RDONLY);
    CHECK(nullfd >= 0);
    CHECK(qnex_ioctl_attach(fd1, nullfd, att) == -EINVAL);
    ::close(nullfd);
    CHECK(qnex_ioctl_attach(fd1, -1, att) == -EINVAL);
    std::cout << "ok: attach refuses regular file, /dev/null and invalid fd\n";

    ::close(fd2);
    ::close(fd1);
}

static void test_block_device(const char* blk, const char* tag) {
    int bfd = ::open(blk, O_RDWR | O_CLOEXEC);
    CHECK(bfd >= 0);
    int fd1 = open_qnex();
    int fd2 = open_qnex();
    qnex_abi_hello h{};
    CHECK(abi_negotiate_fd(fd1, QNEX_FEAT_KERNEL_BLOCK_IO | QNEX_FEAT_EPOCH_OWNERSHIP, h) == 0);

    qnex_attach_req att{};
    CHECK(qnex_ioctl_attach(fd1, bfd, att) == 0);
    CHECK(att.total_bytes >= SQUFS_DATA_OFFSET + 8 * SQUFS_EXTENT_BYTES);
    qnex_attach_req att2{};
    CHECK(qnex_ioctl_attach(fd2, bfd, att2) == -EBUSY);
    std::cout << "ok: [" << tag << "] exclusive attach ok (" << att.total_bytes << " B, maj=" << att.dev_major << "), second attach -EBUSY\n";

    // Geometry negatives
    std::vector<uint8_t> buf(SQUFS_EXTENT_BYTES, 0x5a);
    uint64_t ack = 0;
    qnex_owner_req own{};
    CHECK(qnex_ioctl_io(fd1, true, 0, 0, SQUFS_DATA_OFFSET, SQUFS_EXTENT_BYTES, buf.data(), ack) == -EACCES);
    CHECK(qnex_ioctl_acquire(fd1, 0xffffffffu, own) == 0);
    uint32_t ep = own.new_epoch, oid = own.owner_id;
    CHECK(qnex_ioctl_io(fd1, true, ep, oid, SQUFS_DATA_OFFSET + 512, SQUFS_EXTENT_BYTES, buf.data(), ack) == -EINVAL);
    CHECK(qnex_ioctl_io(fd1, true, ep, oid, SQUFS_DATA_OFFSET + 8192, SQUFS_EXTENT_BYTES, buf.data(), ack) == -EINVAL);
    CHECK(qnex_ioctl_io(fd1, true, ep, oid, SQUFS_DATA_OFFSET, 4096, buf.data(), ack) == -EINVAL);
    CHECK(qnex_ioctl_io(fd1, true, ep, oid, SQUFS_DATA_OFFSET, 16384, buf.data(), ack) == -EINVAL);
    CHECK(qnex_ioctl_io(fd1, true, ep, oid, att.total_bytes - 4096, SQUFS_EXTENT_BYTES, buf.data(), ack) == -EINVAL);
    CHECK(qnex_ioctl_io(fd1, true, ep, oid, SQUFS_DATA_OFFSET, SQUFS_EXTENT_BYTES, nullptr, ack) == -EFAULT);
    CHECK(qnex_ioctl_io(fd1, true, ep, oid, SQUFS_DATA_OFFSET, SQUFS_EXTENT_BYTES, reinterpret_cast<void*>(1), ack) == -EFAULT);
    std::cout << "ok: [" << tag << "] geometry/alignment/bounds/NULL/invalid user pointer rejected\n";

    // Ownership transfer & stale epoch rejection
    int fd3 = open_qnex();
    qnex_abi_hello h3{};
    CHECK(abi_negotiate_fd(fd3, QNEX_FEAT_KERNEL_BLOCK_IO | QNEX_FEAT_EPOCH_OWNERSHIP, h3) == 0);
    qnex_owner_req own2{};
    CHECK(qnex_ioctl_acquire(fd2, 0xffffffffu, own2) == -EBUSY);
    CHECK(qnex_ioctl_io(fd2, true, ep, oid, SQUFS_DATA_OFFSET, SQUFS_EXTENT_BYTES, buf.data(), ack) == -EACCES);

    fill_pattern(buf.data(), SQUFS_EXTENT_BYTES, 111);
    CHECK(qnex_ioctl_io(fd1, true, ep, oid, SQUFS_DATA_OFFSET, SQUFS_EXTENT_BYTES, buf.data(), ack) == 0);
    CHECK(ack >= 1);

    qnex_owner_req tr{};
    CHECK(qnex_ioctl_transfer(fd1, ep, oid, QNEX_OWNER_NEW_TOKEN, tr) == 0);
    uint32_t ep2 = tr.new_epoch, oid2 = tr.owner_id;
    CHECK(ep2 == ep + 1 && oid2 != oid);

    // Old owner (fd1) can no longer write; fd2 with stolen new credentials also cannot write
    qnex_stats_resp st_before{};
    CHECK(qnex_ioctl_stats(fd1, st_before) == 0);
    fill_pattern(buf.data(), SQUFS_EXTENT_BYTES, 222);
    CHECK(qnex_ioctl_io(fd1, true, ep, oid, SQUFS_DATA_OFFSET, SQUFS_EXTENT_BYTES, buf.data(), ack) == -EACCES);
    CHECK(qnex_ioctl_io(fd2, true, ep2, oid2, SQUFS_DATA_OFFSET, SQUFS_EXTENT_BYTES, buf.data(), ack) == -EACCES);
    qnex_owner_req rel_stale{};
    CHECK(qnex_ioctl_release(fd1, ep, oid, rel_stale) == -EACCES);
    qnex_stats_resp st_after{};
    CHECK(qnex_ioctl_stats(fd1, st_after) == 0);
    CHECK(st_after.rejected_stale >= st_before.rejected_stale + 3);

    // Bind transferred capability (ep2, oid2) to fd2 and write new data
    qnex_owner_req claim{};
    claim.struct_size = sizeof(claim);
    claim.epoch = ep2;
    claim.target_owner = oid2;
    CHECK(::ioctl(fd2, QNEX_IOC_ACQUIRE, &claim) == 0);
    CHECK(qnex_ioctl_io(fd2, true, ep2, oid2, SQUFS_DATA_OFFSET, SQUFS_EXTENT_BYTES, buf.data(), ack) == 0);

    std::vector<uint8_t> rd(SQUFS_EXTENT_BYTES, 0);
    CHECK(qnex_ioctl_io(fd3, false, 0, 0, SQUFS_DATA_OFFSET, SQUFS_EXTENT_BYTES, rd.data(), ack) == 0);
    std::vector<uint8_t> expect(SQUFS_EXTENT_BYTES);
    fill_pattern(expect.data(), SQUFS_EXTENT_BYTES, 222);
    CHECK(std::memcmp(rd.data(), expect.data(), SQUFS_EXTENT_BYTES) == 0);

    // Auto-release on fd close: close fd2 while owning, then fd3 can acquire with incremented epoch
    ::close(fd1);
    ::close(fd2);
    qnex_stats_resp st_free{};
    CHECK(qnex_ioctl_stats(fd3, st_free) == 0);
    CHECK(st_free.state == (((uint64_t)(ep2 + 1) << 32) | 0));
    qnex_owner_req own3{};
    CHECK(qnex_ioctl_acquire(fd3, 0xffffffffu, own3) == 0);
    CHECK(own3.new_epoch == ep2 + 2);
    qnex_owner_req rel3{};
    CHECK(qnex_ioctl_release(fd3, own3.new_epoch, own3.owner_id, rel3) == 0);
    qnex_stats_resp det{};
    CHECK(qnex_ioctl_detach(fd3, det) == 0);
    ::close(fd3);
    ::close(bfd);
    std::cout << "ok: [" << tag << "] CMPXCHG transfer + capability bind; stale write/release rejected; close auto-releases (epoch+1)\n";
}

static void test_fault_and_roundtrip(const char* blk) {
    int bfd = ::open(blk, O_RDWR | O_CLOEXEC);
    CHECK(bfd >= 0);
    int fd = open_qnex();
    qnex_abi_hello h{};
    CHECK(abi_negotiate_fd(fd, QNEX_FEAT_KERNEL_BLOCK_IO | QNEX_FEAT_EPOCH_OWNERSHIP | QNEX_FEAT_GOST_STREEBOG, h) == 0);
    qnex_attach_req att{};
    CHECK(qnex_ioctl_attach(fd, bfd, att) == 0);
    qnex_owner_req own{};
    CHECK(qnex_ioctl_acquire(fd, 0xffffffffu, own) == 0);

    uint64_t base = SQUFS_DATA_OFFSET + 4 * SQUFS_EXTENT_BYTES;
    std::vector<uint8_t> a(SQUFS_EXTENT_BYTES), b(SQUFS_EXTENT_BYTES), rd(SQUFS_EXTENT_BYTES);
    fill_pattern(a.data(), a.size(), 777);
    fill_pattern(b.data(), b.size(), 888);
    uint64_t ack = 0, rd_ack = 0;

    // Injected write error -> -EIO before bio, no false ACK, old data untouched
    CHECK(qnex_ioctl_io(fd, true, own.new_epoch, own.owner_id, base, SQUFS_EXTENT_BYTES, a.data(), ack) == 0);
    uint64_t ack_ok = ack;
    CHECK(qnex_ioctl_set_fault(fd, QNEX_FAULT_WRITE_EIO) == 0);
    CHECK(qnex_ioctl_io(fd, true, own.new_epoch, own.owner_id, base, SQUFS_EXTENT_BYTES, b.data(), ack) == -EIO);
    CHECK(ack == ack_ok);
    CHECK(qnex_ioctl_io(fd, false, 0, 0, base, SQUFS_EXTENT_BYTES, rd.data(), rd_ack) == 0);
    CHECK(std::memcmp(rd.data(), a.data(), SQUFS_EXTENT_BYTES) == 0);

    // Injected flush error -> write reached device, flush failed -> -EIO, NO ACK (either old or new intact)
    CHECK(qnex_ioctl_set_fault(fd, QNEX_FAULT_FLUSH_EIO) == 0);
    CHECK(qnex_ioctl_io(fd, true, own.new_epoch, own.owner_id, base, SQUFS_EXTENT_BYTES, b.data(), ack) == -EIO);
    CHECK(ack == ack_ok);
    CHECK(qnex_ioctl_io(fd, false, 0, 0, base, SQUFS_EXTENT_BYTES, rd.data(), rd_ack) == 0);
    CHECK(std::memcmp(rd.data(), a.data(), SQUFS_EXTENT_BYTES) == 0 ||
          std::memcmp(rd.data(), b.data(), SQUFS_EXTENT_BYTES) == 0);
    a = rd;

    // 8K read-modify-write merge into 64K extent
    std::vector<uint8_t> q(SQUFS_QUANTUM_BYTES);
    fill_pattern(q.data(), q.size(), 999);
    CHECK(qnex_ioctl_io(fd, true, own.new_epoch, own.owner_id, base + 3 * SQUFS_QUANTUM_BYTES, SQUFS_QUANTUM_BYTES, q.data(), ack) == 0);
    CHECK(qnex_ioctl_io(fd, false, 0, 0, base, SQUFS_EXTENT_BYTES, rd.data(), rd_ack) == 0);
    std::vector<uint8_t> exp = a;
    std::memcpy(exp.data() + 3 * SQUFS_QUANTUM_BYTES, q.data(), SQUFS_QUANTUM_BYTES);
    CHECK(std::memcmp(rd.data(), exp.data(), SQUFS_EXTENT_BYTES) == 0);

    // Kernel Streebog-256 vs user-space libgcrypt (canonical RFC 6986 order)
    uint8_t kh[32], uh[32];
    CHECK(qnex_ioctl_hash(fd, rd.data(), SQUFS_EXTENT_BYTES, kh) == 0);
    streebog256(rd.data(), SQUFS_EXTENT_BYTES, uh);
    CHECK(std::memcmp(kh, uh, 32) == 0);
    const char* m1 = "012345678901234567890123456789012345678901234567890123456789012";
    CHECK(qnex_ioctl_hash(fd, m1, 63, kh) == 0);
    CHECK(hex_encode(kh, 32) == "00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d");

    qnex_owner_req rel{};
    CHECK(qnex_ioctl_release(fd, own.new_epoch, own.owner_id, rel) == 0);
    qnex_stats_resp st{};
    CHECK(qnex_ioctl_detach(fd, st) == 0);
    ::close(fd);
    ::close(bfd);
    std::cout << "ok: [" << blk << "] injected write/flush -EIO (no false ACK), 8K merge, kernel Streebog == libgcrypt\n";
}

static void test_acquire_race() {
    const int nthreads = 4;
    const int iters = 2000;
    std::atomic<int> wins{0};
    std::atomic<int> busy{0};
    std::vector<std::thread> ths;
    for (int t = 0; t < nthreads; ++t) {
        ths.emplace_back([&] {
            int fd = open_qnex();
            for (int i = 0; i < iters; ++i) {
                qnex_owner_req o{};
                int rc = qnex_ioctl_acquire(fd, 0xffffffffu, o);
                if (rc == 0) {
                    wins.fetch_add(1);
                    qnex_owner_req r{};
                    CHECK(qnex_ioctl_release(fd, o.new_epoch, o.owner_id, r) == 0);
                } else if (rc == -EBUSY || rc == -EAGAIN) {
                    busy.fetch_add(1);
                } else {
                    CHECK(false);
                }
            }
            ::close(fd);
        });
    }
    for (auto& th : ths) th.join();
    CHECK(wins.load() + busy.load() == nthreads * iters);
    CHECK(wins.load() > 0);
    std::cout << "ok: 4-thread CMPXCHG acquire/release race (" << (nthreads * iters) << " ops): wins="
              << wins.load() << " busy=" << busy.load() << "\n";
}

static void test_concurrent_io_race(const char* blk) {
    const int nthreads = 4;
    const int iters = 250;
    int bfd = ::open(blk, O_RDWR | O_CLOEXEC);
    CHECK(bfd >= 0);
    int main_fd = open_qnex();
    qnex_abi_hello h{};
    CHECK(abi_negotiate_fd(main_fd, QNEX_FEAT_KERNEL_BLOCK_IO | QNEX_FEAT_EPOCH_OWNERSHIP, h) == 0);
    qnex_attach_req att{};
    CHECK(qnex_ioctl_attach(main_fd, bfd, att) == 0);
    qnex_stats_resp st_before{};
    CHECK(qnex_ioctl_stats(main_fd, st_before) == 0);

    std::vector<std::thread> ths;
    for (int t = 0; t < nthreads; ++t) {
        ths.emplace_back([&, t] {
            int fd = open_qnex();
            uint64_t off = SQUFS_DATA_OFFSET + static_cast<uint64_t>(1 + t) * SQUFS_EXTENT_BYTES + 2 * SQUFS_QUANTUM_BYTES;
            uint8_t q[SQUFS_QUANTUM_BYTES], rd[SQUFS_QUANTUM_BYTES];
            for (int i = 0; i < iters; ++i) {
                qnex_owner_req o{};
                while (true) {
                    int rc = qnex_ioctl_acquire(fd, 0xffffffffu, o);
                    if (rc == 0) break;
                    CHECK(rc == -EBUSY || rc == -EAGAIN);
                }
                uint32_t seed = 500000 + static_cast<uint32_t>(t) * 10000 + static_cast<uint32_t>(i);
                fill_pattern(q, sizeof(q), seed);
                uint64_t ack = 0;
                CHECK(qnex_ioctl_io(fd, true, o.new_epoch, o.owner_id, off, SQUFS_QUANTUM_BYTES, q, ack) == 0);
                CHECK(qnex_ioctl_io(fd, false, 0, 0, off, SQUFS_QUANTUM_BYTES, rd, ack) == 0);
                CHECK(std::memcmp(q, rd, sizeof(q)) == 0);
                qnex_owner_req rel{};
                CHECK(qnex_ioctl_release(fd, o.new_epoch, o.owner_id, rel) == 0);
            }
            ::close(fd);
        });
    }
    for (auto& th : ths) th.join();

    for (int t = 0; t < nthreads; ++t) {
        uint64_t off = SQUFS_DATA_OFFSET + static_cast<uint64_t>(1 + t) * SQUFS_EXTENT_BYTES + 2 * SQUFS_QUANTUM_BYTES;
        uint8_t rd[SQUFS_QUANTUM_BYTES], exp[SQUFS_QUANTUM_BYTES];
        uint64_t ack = 0;
        CHECK(qnex_ioctl_io(main_fd, false, 0, 0, off, SQUFS_QUANTUM_BYTES, rd, ack) == 0);
        fill_pattern(exp, sizeof(exp), 500000 + static_cast<uint32_t>(t) * 10000 + static_cast<uint32_t>(iters - 1));
        CHECK(std::memcmp(rd, exp, sizeof(rd)) == 0);
    }
    qnex_stats_resp st{};
    CHECK(qnex_ioctl_stats(main_fd, st) == 0);
    CHECK(st.writes - st_before.writes >= static_cast<uint64_t>(nthreads * iters));
    CHECK(st.rejected_stale == st_before.rejected_stale);
    CHECK(st.io_errors == st_before.io_errors);
    CHECK(qnex_ioctl_detach(main_fd, st) == 0);
    ::close(main_fd);
    ::close(bfd);
    std::cout << "ok: 4-thread concurrent acquire + 8K write/read + release race (" << (nthreads * iters)
              << " txns, 0 stale, 0 io_errors)\n";
}

static void test_squfs01_over_qnex(const char* blk, uint64_t bytes) {
    std::string err;
    Image img;
    CHECK(img.open_qnex_block(blk, true, true, err) == 0);
    CHECK(img.init_superblocks(bytes, "qnex-vm", err) == 0);
    img.close();
    VerifyReport rep;
    CHECK(verify_image_ro(blk, rep, true) == 0);
    CHECK(rep.ok && rep.primary_status == SbStatus::Ok && rep.backup_status == SbStatus::Ok);
    std::cout << "ok: SQUFS01 superblocks initialized and read-only verified over /dev/qnex on " << blk << "\n";
}

int main(int argc, char** argv) {
    bool do_init = argc > 1 && std::string(argv[1]) == "--init-only";
    if (do_init) {
        test_squfs01_over_qnex("/dev/vda", 64ULL * 1024 * 1024);
        return 0;
    }
    test_abi_and_negative_ioctl();
    test_block_device("/dev/vda", "virtio-blk");
    test_fault_and_roundtrip("/dev/vda");
    test_fault_and_roundtrip("/dev/ram0");
    test_acquire_race();
    test_concurrent_io_race("/dev/vda");
    test_squfs01_over_qnex("/dev/vda", 64ULL * 1024 * 1024);
    std::cout << "ALL-QNEX-KERNEL-TESTS-PASS\n";
    return 0;
}
