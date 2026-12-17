// SPDX-License-Identifier: GPL-3.0
// Integration test: squfs IscsiTarget on 127.0.0.1 with a real image file
// backend, driven by a minimal in-process RFC 3720 initiator (login ->
// READ CAPACITY -> WRITE10 -> READ10 -> byte-compare -> SYNCHRONIZE -> logout).
// Deterministic qtafs bench pattern: w[k] = ((s+b)<<40) ^ ((lba+b)<<16) ^ k.
// Loopback only; no root, no external iSCSI utilities.

#include "squfs_target_iscsi.h"
#include "squfs_net.h"
#include "test_util.h"
#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>
#include <fcntl.h>
#include <unistd.h>

using namespace squfs;

namespace {

constexpr uint64_t IMG_BLOCKS = 16384; // 8 MiB image

void fill_qtafs_pattern(std::vector<uint8_t>& w, uint64_t base_lba, uint32_t nblk, uint64_t s) {
    for (uint32_t b = 0; b < nblk; ++b) {
        uint64_t* words = (uint64_t*)(w.data() + (size_t)b * SQUFS_SCSI_BLOCK);
        for (size_t k = 0; k < SQUFS_SCSI_BLOCK / 8; ++k)
            words[k] = ((s + b) << 40) ^ ((base_lba + b) << 16) ^ k;
    }
}

class MiniInitiator {
public:
    int connect_to(const std::string& ip, uint16_t port) {
        fd_ = tcp_connect(ip.c_str(), (int)port, 3000);
        return fd_ >= 0 ? 0 : -1;
    }
    ~MiniInitiator() { if (fd_ >= 0) ::close(fd_); }

    int login() {
        uint8_t bhs[48] = { 0 };
        bhs[0] = 0x43;
        bhs[1] = 0x07;
        bhs[16] = 0x01; // ISID-ish tag, echoed back
        const char* keys = "AuthMethod=None\0HeaderDigest=None\0DataDigest=None\0";
        const uint32_t kl = (uint32_t)std::strlen(keys) + 1;
        bhs[4] = (uint8_t)(kl >> 16);
        bhs[5] = (uint8_t)(kl >> 8);
        bhs[6] = (uint8_t)kl;
        if (write_full_to(fd_, bhs, 48, 3000) != 0 || write_full_to(fd_, keys, kl, 3000) != 0) {
            std::fprintf(stderr, "login: request write failed\n");
            return -1;
        }
        uint8_t rbhs[48];
        if (read_full_to(fd_, rbhs, 48, 3000) != 0) {
            std::fprintf(stderr, "login: no response from target\n");
            return -1;
        }
        if (rbhs[0] != 0x23 || rbhs[36] != 0 || rbhs[37] != 0) {
            std::fprintf(stderr, "login rejected: op=0x%02x status-class=%u detail=%u\n",
                         rbhs[0], rbhs[36], rbhs[37]);
            return -1;
        }
        const uint32_t al = ((uint32_t)rbhs[4] << 16) | ((uint32_t)rbhs[5] << 8) | rbhs[6];
        std::vector<uint8_t> dump(al);
        if (al && read_full_to(fd_, dump.data(), al, 3000) != 0) {
            std::fprintf(stderr, "login: response keys truncated\n");
            return -1;
        }
        login_keys_.assign((const char*)dump.data(), dump.size());
        if (login_keys_.find("AuthMethod=None") == std::string::npos) {
            std::fprintf(stderr, "login: bad response keys (%u bytes)\n", al);
            return -1;
        }
        return 0;
    }

    // Returns SCSI status byte; fills rdata on success, sense otherwise.
    uint8_t scsi(const uint8_t* cdb, const uint8_t* wdata, size_t wlen, std::vector<uint8_t>& rdata) {
        uint8_t bhs[48] = { 0 };
        bhs[0] = 0x01;
        bhs[1] = 0x80;
        bhs[16] = (uint8_t)(0x02 << 6); // high byte of itt
        bhs[19] = (uint8_t)(++seq_);
        put_be32_at(bhs + 20, (uint32_t)(wlen ? wlen : 262144));
        std::memcpy(bhs + 32, cdb, 16);
        if (wlen) put_be32_at(bhs + 8, (uint32_t)wlen);
        if (write_full_to(fd_, bhs, 48, 5000) != 0) return 0xff;
        if (wlen && write_full_to(fd_, wdata, wlen, 15000) != 0) return 0xff;
        uint8_t rbhs[48];
        if (read_full_to(fd_, rbhs, 48, 15000) != 0) return 0xff;
        const uint32_t rl = ((uint32_t)rbhs[4] << 16) | ((uint32_t)rbhs[5] << 8) | rbhs[6];
        rdata.assign(rl, 0);
        if (rl && read_full_to(fd_, rdata.data(), rl, 15000) != 0) return 0xff;
        return rbhs[2];
    }

    int logout() {
        uint8_t bhs[48] = { 0 };
        bhs[0] = 0x06;
        bhs[19] = (uint8_t)(++seq_);
        if (write_full_to(fd_, bhs, 48, 3000) != 0) return -1;
        uint8_t rbhs[48];
        if (read_full_to(fd_, rbhs, 48, 3000) != 0) return -1;
        return rbhs[0] == 0x26 ? 0 : -1;
    }

    static void put_be32_at(uint8_t* p, uint32_t v) {
        p[0] = (uint8_t)(v >> 24);
        p[1] = (uint8_t)(v >> 16);
        p[2] = (uint8_t)(v >> 8);
        p[3] = (uint8_t)v;
    }
    static void put_be32_cdb(uint8_t* cdb, uint32_t lba) {
        cdb[2] = (uint8_t)(lba >> 24);
        cdb[3] = (uint8_t)(lba >> 16);
        cdb[4] = (uint8_t)(lba >> 8);
        cdb[5] = (uint8_t)lba;
    }

private:
    int fd_ = -1;
    uint64_t seq_ = 0;
    std::string login_keys_;
};

} // namespace

int main() {
    const std::string dir = make_temp_dir("iscsi-target");
    const std::string img = dir + "/target.img";
    const int imgfd = ::open(img.c_str(), O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(imgfd >= 0);
    CHECK(ftruncate(imgfd, (off_t)(IMG_BLOCKS * SQUFS_SCSI_BLOCK)) == 0);
    ::close(imgfd);

    FileBlockDev dev;
    std::string err;
    // Default data path: O_DIRECT (with transparent fallback to buffered).
    CHECK(dev.open(img, /*rw=*/true, /*direct=*/true, err) == 0);
    CHECK(dev.info().total_blocks == IMG_BLOCKS);

    NoFence fence;
    IscsiTarget target(&dev, &fence, "ISCsi-TEST-LUN");
    CHECK(target.init("127.0.0.1", 0, err) == 0);
    CHECK(target.port() > 0);
    std::thread srv([&] { target.run(); });

    constexpr int ITERS = 100;
    for (int iter = 0; iter < ITERS; ++iter) {
        MiniInitiator ini;
        CHECK(ini.connect_to("127.0.0.1", target.port()) == 0);
        CHECK(ini.login() == 0);

        // READ CAPACITY (10): last LBA and block size from the target
        uint8_t cdb[16] = { 0 };
        cdb[0] = SCSI_OP_READ_CAPACITY_10;
        std::vector<uint8_t> r;
        CHECK(ini.scsi(cdb, nullptr, 0, r) == SCSI_ST_GOOD);
        CHECK(r.size() == 8);
        const uint32_t last = ((uint32_t)r[0] << 24) | ((uint32_t)r[1] << 16) | ((uint32_t)r[2] << 8) | r[3];
        CHECK(last == IMG_BLOCKS - 1);
        CHECK((((uint32_t)r[4] << 24) | ((uint32_t)r[5] << 16) | ((uint32_t)r[6] << 8) | r[7]) == SQUFS_SCSI_BLOCK);

        // Deterministic qtafs pattern, rotating window
        const uint32_t nblk = 8;
        const uint64_t lba = ((uint64_t)iter * 37) % (IMG_BLOCKS - 64);
        const uint64_t seed = (uint64_t)iter + 1;
        std::vector<uint8_t> w(nblk * SQUFS_SCSI_BLOCK), rd;
        fill_qtafs_pattern(w, lba, nblk, seed);

        std::memset(cdb, 0, 16);
        cdb[0] = SCSI_OP_WRITE_10;
        MiniInitiator::put_be32_cdb(cdb, (uint32_t)lba);
        cdb[7] = (uint8_t)(nblk >> 8);
        cdb[8] = (uint8_t)nblk;
        CHECK(ini.scsi(cdb, w.data(), w.size(), r) == SCSI_ST_GOOD);

        std::memset(cdb, 0, 16);
        cdb[0] = SCSI_OP_READ_10;
        MiniInitiator::put_be32_cdb(cdb, (uint32_t)lba);
        cdb[7] = (uint8_t)(nblk >> 8);
        cdb[8] = (uint8_t)nblk;
        CHECK(ini.scsi(cdb, nullptr, 0, rd) == SCSI_ST_GOOD);
        CHECK(rd.size() == w.size());
        CHECK(std::memcmp(rd.data(), w.data(), w.size()) == 0);

        std::memset(cdb, 0, 16);
        cdb[0] = SCSI_OP_SYNCHRONIZE_CACHE;
        CHECK(ini.scsi(cdb, nullptr, 0, r) == SCSI_ST_GOOD);

        CHECK(ini.logout() == 0);
    }

    // Read back through a fresh backend view to prove data reached the medium.
    CHECK(dev.flush() == 0);
    FileBlockDev verify_dev;
    CHECK(verify_dev.open(img, /*rw=*/false, /*direct=*/true, err) == 0);
    std::vector<uint8_t> check(8 * SQUFS_SCSI_BLOCK);
    CHECK(verify_dev.read_blocks(0, 8, check.data()) == 0);
    std::vector<uint8_t> expect(8 * SQUFS_SCSI_BLOCK);
    fill_qtafs_pattern(expect, 0, 8, 1); // iter=0 wrote lba=0 with seed 1
    CHECK(std::memcmp(check.data(), expect.data(), check.size()) == 0);

    target.request_stop();
    srv.join();
    remove_tree(dir);
    std::cout << "test_iscsi_target: ALL OK (" << ITERS << " login/RW/sync/logout cycles, byte-exact)\n";
    return 0;
}
