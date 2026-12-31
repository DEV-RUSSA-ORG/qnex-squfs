// SPDX-License-Identifier: GPL-3.0
#include "squfs_target_iscsi.h"
#include "squfs_net.h"
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <linux/fs.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <algorithm>
#include <thread>
#include <utility>
#include <vector>

namespace squfs {

static void put_be16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put_be32(uint8_t* p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint16_t get_be16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t get_be32(const uint8_t* p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static uint64_t get_be64(const uint8_t* p) { return ((uint64_t)get_be32(p) << 32) | get_be32(p + 4); }

// Per-connection PDU data ceiling: the engine serves at most 65536 blocks x 512
// bytes per command, so a larger Data-In/Data-Out segment can never be executed.
constexpr size_t kMaxPduData = 65536u * SQUFS_SCSI_BLOCK; // 32 MiB

// ---------------------------------------------------------------- FileBlockDev

FileBlockDev::~FileBlockDev() {
    if (bounce_) free(bounce_);
    if (fd_ >= 0) ::close(fd_);
}

int FileBlockDev::open(const std::string& path, bool rw, bool direct, std::string& err) {
    int flags = rw ? O_RDWR : O_RDONLY;
    if (direct) flags |= O_DIRECT;
    int fd = ::open(path.c_str(), flags | O_CLOEXEC);
    if (fd < 0 && direct && errno == EINVAL) {
        // Filesystem without O_DIRECT support: fall back to buffered I/O.
        fd = ::open(path.c_str(), (rw ? O_RDWR : O_RDONLY) | O_CLOEXEC);
        direct = false;
    }
    if (fd < 0) { err = path + ": " + std::strerror(errno); return -1; }

    uint64_t bytes = 0;
    struct stat st {};
    if (fstat(fd, &st) != 0) { err = path + ": fstat: " + std::strerror(errno); ::close(fd); return -1; }
    if (S_ISBLK(st.st_mode)) {
        if (ioctl(fd, BLKGETSIZE64, &bytes) != 0) {
            err = path + ": BLKGETSIZE64: " + std::strerror(errno);
            ::close(fd);
            return -1;
        }
    } else {
        bytes = (uint64_t)st.st_size;
    }
    bytes -= bytes % SQUFS_SCSI_BLOCK;

    fd_ = fd;
    direct_ = direct;
    bi_.total_blocks = bytes / SQUFS_SCSI_BLOCK;
    bi_.block_size = SQUFS_SCSI_BLOCK;
    bi_.read_only = !rw;
    return 0;
}

int FileBlockDev::io(bool write, uint64_t lba, uint32_t nblk, uint8_t* buf) {
    const uint64_t off = lba * SQUFS_SCSI_BLOCK;
    const size_t len = (size_t)nblk * SQUFS_SCSI_BLOCK;
    std::lock_guard<std::mutex> lk(mu_);
    while (direct_) {
        // O_DIRECT needs 4096-aligned buffer, offset and length; otherwise go through the bounce page.
        const bool bounce = (((uintptr_t)buf | (uintptr_t)off | len) & 4095) != 0;
        if (bounce && !bounce_ && posix_memalign(&bounce_, 4096, 1 << 20) != 0) return -1;
        size_t done = 0;
        bool einval = false, ioerr = false;
        while (done < len) {
            size_t chunk = bounce ? std::min(len - done, (size_t)1 << 20) : len - done;
            uint8_t* io_buf = buf + done;
            if (bounce) {
                io_buf = (uint8_t*)bounce_;
                if (write) std::memcpy(io_buf, buf + done, chunk);
            }
            ssize_t k = write ? ::pwrite(fd_, io_buf, chunk, (off_t)(off + done))
                              : ::pread(fd_, io_buf, chunk, (off_t)(off + done));
            if (k < 0 && (errno == EINVAL || errno == EOPNOTSUPP)) { einval = true; break; }
            if (k <= 0) { ioerr = true; break; }
            if (bounce && !write) std::memcpy(buf + done, io_buf, (size_t)k);
            done += (size_t)k;
        }
        // Filesystem without O_DIRECT (e.g. overlay/tmpfs): degrade to buffered once and retry.
        if (einval) { direct_ = false; continue; }
        return ioerr ? -1 : 0;
    }
    size_t done = 0;
    while (done < len) {
        ssize_t k = write ? ::pwrite(fd_, buf + done, len - done, (off_t)(off + done))
                          : ::pread(fd_, buf + done, len - done, (off_t)(off + done));
        if (k <= 0) return -1;
        done += (size_t)k;
    }
    return 0;
}

int FileBlockDev::read_blocks(uint64_t lba, uint32_t nblk, uint8_t* out) {
    return io(false, lba, nblk, out);
}

int FileBlockDev::write_blocks(uint64_t lba, uint32_t nblk, const uint8_t* in) {
    return io(true, lba, nblk, const_cast<uint8_t*>(in));
}

int FileBlockDev::flush() {
    std::lock_guard<std::mutex> lk(mu_);
    return fdatasync(fd_) == 0 ? 0 : -1;
}

// ---------------------------------------------------------------- IscsiTarget

IscsiTarget::IscsiTarget(IBlockDev* dev, IFence* fence, std::string product)
    : dev_(dev), fence_(fence), product_(std::move(product)), eng_(dev, fence, product_) {}

IscsiTarget::~IscsiTarget() {
    if (lfd_ >= 0) ::close(lfd_);
}

int IscsiTarget::init(const std::string& ip, uint16_t port, std::string& err) {
    lfd_ = tcp_listen((int)port, ip.c_str());
    if (lfd_ < 0) { err = ip + ":" + std::to_string(port) + ": listen: " + std::strerror(errno); return -1; }
    struct sockaddr_in sa {};
    socklen_t sl = sizeof(sa);
    if (getsockname(lfd_, (struct sockaddr*)&sa, &sl) == 0) port_ = ntohs(sa.sin_port);
    return 0;
}

int IscsiTarget::run() {
    while (!stop_.load()) {
        struct pollfd pfd { lfd_, POLLIN, 0 };
        if (poll(&pfd, 1, 200) <= 0) continue;
        int c = accept(lfd_, nullptr, nullptr);
        if (c >= 0) std::thread(handle_conn, c, this).detach();
    }
    return 0;
}

void IscsiTarget::handle_conn(int c, IscsiTarget* self) {
    int one = 1;
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    uint8_t bhs[48], ahs[2048];
    std::vector<uint8_t> data(262144);
    bool logged_in = false;
    while (!self->stop_.load()) {
        if (read_full_to(c, bhs, 48, 15000) != 0) break;
        const uint8_t op = bhs[0] & 0x3f;
        const uint32_t ahs_len = ((uint32_t)bhs[4] << 16) | ((uint32_t)bhs[5] << 8) | bhs[6];
        const uint32_t dlen = get_be32(bhs + 8);
        if (ahs_len > sizeof(ahs) || dlen > kMaxPduData) break;
        // Grow the per-connection segment buffer to the PDU size; the old fixed
        // 256 KiB vector dropped any client whose single PDU exceeded it
        // (silent connection break, no response — ЭТАП 7 finding: reads of
        // never-written blocks plus connection resets under parallel load).
        if (dlen > data.size()) data.resize(dlen);
        if (ahs_len && read_full_to(c, ahs, ahs_len, 3000) != 0) break;
        if (dlen && read_full_to(c, data.data(), dlen, 3000) != 0) break;

        uint8_t rbhs[48] = { 0 };
        std::vector<uint8_t> rdata;
        if (op == 0x03) { // Login
            rbhs[0] = 0x23;
            rbhs[1] = bhs[1];
            std::memcpy(rbhs + 16, bhs + 16, 8);
            const char* resp = "AuthMethod=None\0HeaderDigest=None\0DataDigest=None\0ErrorRecoveryLevel=0\0";
            rdata.assign((const uint8_t*)resp, (const uint8_t*)resp + std::strlen(resp) + 1);
            put_be16(rbhs + 36, 0); // Status-Class=0, Status-Detail=0 (success)
            logged_in = true;
        } else if (op == 0x00 && logged_in) { // NOP-Out / Text (echo with empty keys)
            rbhs[0] = 0x20;
            rbhs[1] = 0x80;
            std::memcpy(rbhs + 16, bhs + 16, 8);
            std::memcpy(rbhs + 28, bhs + 28, 4);
        } else if (op == 0x01 && logged_in) { // SCSI command
            const uint8_t* cdb = bhs + 32;
            const bool is_write = (cdb[0] == SCSI_OP_WRITE_10 || cdb[0] == SCSI_OP_WRITE_16);
            size_t need = 0;
            if (is_write) {
                need = (cdb[0] == SCSI_OP_WRITE_16) ? (size_t)get_be32(cdb + 10) * SQUFS_SCSI_BLOCK
                                                    : (size_t)get_be16(cdb + 7) * SQUFS_SCSI_BLOCK;
                if (need > data.size() && need <= kMaxPduData) data.resize(need);
                size_t got = dlen;
                while (got < need) { // continuation Data-Out PDUs
                    if (read_full_to(c, bhs, 48, 5000) != 0) { close(c); return; }
                    const uint32_t al = ((uint32_t)bhs[4] << 16) | ((uint32_t)bhs[5] << 8) | bhs[6];
                    const uint32_t dl = get_be32(bhs + 8);
                    if ((bhs[0] & 0x3f) != 0x05 || al > sizeof(ahs) || got + dl > data.size()) { close(c); return; }
                    if (al && read_full_to(c, ahs, al, 3000) != 0) { close(c); return; }
                    if (dl && read_full_to(c, data.data() + got, dl, 5000) != 0) { close(c); return; }
                    got += dl;
                }
            }
            ScsiResult sr;
            {
                // R2 (19.12): striped locks by LBA; SYNC берёт все шарды по возрастанию.
                const uint8_t cop = cdb[0];
                if (cop == SCSI_OP_READ_10 || cop == SCSI_OP_READ_16 ||
                    cop == SCSI_OP_WRITE_10 || cop == SCSI_OP_WRITE_16) {
                    const bool is16 = (cop == SCSI_OP_READ_16 || cop == SCSI_OP_WRITE_16);
                    const uint64_t lba = is16 ? get_be64(cdb + 2) : get_be32(cdb + 2);
                    const uint32_t nblk = is16 ? get_be32(cdb + 10) : get_be16(cdb + 7);
                    size_t s0 = IscsiTarget::eng_shard(lba);
                    size_t s1 = IscsiTarget::eng_shard(lba + (nblk ? nblk - 1 : 0));
                    if (s1 < s0) std::swap(s0, s1);
                    std::lock_guard<std::mutex> l0(self->eng_mu_[s0]);
                    std::unique_lock<std::mutex> l1;
                    if (s1 != s0) l1 = std::unique_lock<std::mutex>(self->eng_mu_[s1]);
                    sr = self->eng_.execute(cdb, data.data(), is_write ? need : 0);
                } else if (cop == SCSI_OP_SYNCHRONIZE_CACHE) {
                    std::vector<std::unique_lock<std::mutex>> lks;
                    lks.reserve(IscsiTarget::kEngShards);
                    for (auto& m : self->eng_mu_) lks.emplace_back(m);
                    sr = self->eng_.execute(cdb, data.data(), 0);
                } else {
                    sr = self->eng_.execute(cdb, data.data(), 0);
                }
            }
            rdata = (sr.status == SCSI_ST_GOOD) ? std::move(sr.data) : make_sense(sr);
            rbhs[0] = 0x21;
            rbhs[1] = (uint8_t)(0x80 | (!is_write && sr.status == SCSI_ST_GOOD ? 0x40 : 0x00));
            rbhs[2] = sr.status;
            rbhs[3] = sr.status == SCSI_ST_GOOD ? 0x00 : 0x01;
            std::memcpy(rbhs + 16, bhs + 16, 8);
        } else if (op == 0x06) { // Logout
            rbhs[0] = 0x26;
            std::memcpy(rbhs + 16, bhs + 16, 8);
            write_full_to(c, rbhs, 48, 2000);
            break;
        } else {
            break; // unknown opcode or SCSI command before login: drop the connection
        }
        if (!rdata.empty()) {
            const uint32_t rl = (uint32_t)rdata.size();
            rbhs[4] = (uint8_t)(rl >> 16);
            rbhs[5] = (uint8_t)(rl >> 8);
            rbhs[6] = (uint8_t)rl;
            put_be32(rbhs + 40, rl);
        }
        if (write_full_to(c, rbhs, 48, 3000) != 0 ||
            (!rdata.empty() && write_full_to(c, rdata.data(), rdata.size(), 10000) != 0))
            break;
    }
    close(c);
}

} // namespace squfs
