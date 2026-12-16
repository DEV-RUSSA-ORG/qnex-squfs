// SPDX-License-Identifier: GPL-3.0
#include "qnex_abi.h"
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

} // namespace squfs
