// SPDX-License-Identifier: GPL-3.0
#include "qnex_abi.h"
#include "squfs01.h"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace squfs {

int abi_negotiate_fd(int fd, uint64_t requested_features, qnex_abi_hello& out) {
    std::memset(&out, 0, sizeof(out));
    out.magic = QNEX_UAPI_ABI_MAGIC;
    out.abi_major = QNEX_UAPI_VERSION_MAJOR;
    out.abi_minor = QNEX_UAPI_VERSION_MINOR;
    out.struct_size = sizeof(out);
    out.requested_features = requested_features;
    if (::ioctl(fd, QNEX_IOC_NEGOTIATE, &out) != 0) {
        return -errno;
    }
    return out.status;
}

int abi_negotiate_dev(const std::string& dev_path, uint64_t requested_features, qnex_abi_hello& out) {
    struct stat st{};
    if (::stat(dev_path.c_str(), &st) != 0) return -ENOENT;
    if (S_ISBLK(st.st_mode)) return -EPERM;
    int fd = ::open(dev_path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0) return -errno;
    int rc = abi_negotiate_fd(fd, requested_features, out);
    ::close(fd);
    return rc;
}

static int do_ioctl(int fd, unsigned long cmd, void* arg) {
    if (::ioctl(fd, cmd, arg) != 0) return -errno;
    return 0;
}

int qnex_ioctl_attach(int qfd, int blk_fd, qnex_attach_req& out) {
    qnex_attach_req req{};
    req.struct_size = sizeof(req);
    req.blk_fd = blk_fd;
    int rc = do_ioctl(qfd, QNEX_IOC_ATTACH, &req);
    out = req;
    return rc;
}

int qnex_ioctl_detach(int qfd, qnex_stats_resp& out) {
    qnex_stats_resp st{};
    st.struct_size = sizeof(st);
    int rc = do_ioctl(qfd, QNEX_IOC_DETACH, &st);
    out = st;
    return rc;
}

int qnex_ioctl_acquire(int qfd, uint32_t expected_epoch, qnex_owner_req& out) {
    qnex_owner_req req{};
    req.struct_size = sizeof(req);
    req.epoch = expected_epoch;
    int rc = do_ioctl(qfd, QNEX_IOC_ACQUIRE, &req);
    out = req;
    return rc;
}

int qnex_ioctl_transfer(int qfd, uint32_t epoch, uint32_t owner_id, uint32_t target, qnex_owner_req& out) {
    qnex_owner_req req{};
    req.struct_size = sizeof(req);
    req.epoch = epoch;
    req.owner_id = owner_id;
    req.target_owner = target;
    int rc = do_ioctl(qfd, QNEX_IOC_TRANSFER, &req);
    out = req;
    return rc;
}

int qnex_ioctl_release(int qfd, uint32_t epoch, uint32_t owner_id, qnex_owner_req& out) {
    qnex_owner_req req{};
    req.struct_size = sizeof(req);
    req.epoch = epoch;
    req.owner_id = owner_id;
    int rc = do_ioctl(qfd, QNEX_IOC_RELEASE, &req);
    out = req;
    return rc;
}

int qnex_ioctl_io(int qfd, bool write, uint32_t epoch, uint32_t owner_id,
                  uint64_t offset, uint32_t length, void* buf, uint64_t& ack_seq) {
    if (length != SQUFS_QUANTUM_BYTES && length != SQUFS_EXTENT_BYTES) return -EINVAL;
    qnex_io_req req{};
    req.struct_size = sizeof(req);
    req.epoch = epoch;
    req.owner_id = owner_id;
    req.offset = offset;
    req.length = length;
    req.valid_mask = (length == SQUFS_EXTENT_BYTES) ? 0xffu : (1u << ((offset / SQUFS_QUANTUM_BYTES) & 7));
    req.buf = reinterpret_cast<qnex_u64>(buf);
    int rc = do_ioctl(qfd, write ? QNEX_IOC_WRITE : QNEX_IOC_READ, &req);
    if (rc == 0 && write) ack_seq = req.ack_seq;
    return rc;
}

int qnex_ioctl_sync(int qfd, qnex_stats_resp& out) {
    qnex_stats_resp st{};
    st.struct_size = sizeof(st);
    int rc = do_ioctl(qfd, QNEX_IOC_SYNC, &st);
    out = st;
    return rc;
}

int qnex_ioctl_set_fault(int qfd, uint32_t mode) {
    qnex_fault_req req{};
    req.struct_size = sizeof(req);
    req.mode = mode;
    return do_ioctl(qfd, QNEX_IOC_SET_FAULT, &req);
}

int qnex_ioctl_hash(int qfd, const void* data, uint32_t len, uint8_t digest[32]) {
    qnex_hash_req req{};
    req.struct_size = sizeof(req);
    req.length = len;
    req.buf = reinterpret_cast<qnex_u64>(const_cast<void*>(data));
    int rc = do_ioctl(qfd, QNEX_IOC_HASH_STREEBOG, &req);
    if (rc == 0) std::memcpy(digest, req.digest, 32);
    return rc;
}

int qnex_ioctl_stats(int qfd, qnex_stats_resp& out) {
    qnex_stats_resp st{};
    st.struct_size = sizeof(st);
    int rc = do_ioctl(qfd, QNEX_IOC_GET_STATS, &st);
    out = st;
    return rc;
}

} // namespace squfs
