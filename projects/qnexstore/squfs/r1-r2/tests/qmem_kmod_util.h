// SPDX-License-Identifier: GPL-3.0
// Shared helpers for the QNEXQMEM kernel-mapping differential tests
// (tests/test_qmem_kmod_*.cpp). Thin typed wrappers over /dev/qnex_qmem
// ioctls; every call returns the negative errno like the squfs ABI layer.
#pragma once
#include "qnex_qmem_uapi.h"
#include "test_util.h"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <unistd.h>

namespace qmemk {

inline int open_dev() {
    int fd = ::open(QNEX_QMEM_DEV_PATH, O_RDWR | O_CLOEXEC);
    CHECK(fd >= 0);
    return fd;
}

inline int xioctl(int fd, unsigned long cmd, void* arg) {
    int rc = ::ioctl(fd, cmd, arg);
    return rc == 0 ? 0 : -errno;
}

inline void negotiate(int fd) {
    qnex_abi_hello h{};
    h.magic = QNEX_UAPI_ABI_MAGIC;
    h.abi_major = QNEX_UAPI_VERSION_MAJOR;
    h.abi_minor = QNEX_UAPI_VERSION_MINOR;
    h.struct_size = sizeof(h);
    h.requested_features = QNEX_FEAT_QMEM_MAP;
    CHECK(xioctl(fd, QMEM_IOC_NEGOTIATE, &h) == 0);
    CHECK(h.status == 0);
    CHECK((h.accepted_features & QNEX_FEAT_QMEM_MAP) != 0);
    CHECK(h.active_data_path == QNEX_DATA_PATH_KERNEL);
}

inline uint64_t ctx_create(int fd, uint32_t domain) {
    qmem_ioc_ctx_create k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.domain = domain;
    CHECK(xioctl(fd, QMEM_IOC_CTX_CREATE, &k) == 0);
    return k.ctx_id;
}

inline int ctx_destroy(int fd, uint64_t ctx) {
    qmem_ioc_ctx_destroy k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    return xioctl(fd, QMEM_IOC_CTX_DESTROY, &k);
}

inline int alloc(int fd, uint64_t ctx, uint32_t domain, uint16_t rights, qmem_handle& out) {
    qmem_ioc_alloc k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    k.domain = domain;
    k.rights = rights;
    int rc = xioctl(fd, QMEM_IOC_ALLOC, &k);
    if (rc == 0) out = k.handle;
    return rc;
}

inline int free_obj(int fd, uint64_t ctx, const qmem_handle& h) {
    qmem_ioc_free k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    k.handle = h;
    return xioctl(fd, QMEM_IOC_FREE, &k);
}

inline int describe(int fd, uint64_t ctx, const qmem_handle& h, qmem_ioc_describe& out) {
    out = qmem_ioc_describe{};
    out.abi_version = QNEX_QMEM_ABI_VERSION;
    out.struct_size = sizeof(out);
    out.ctx_id = ctx;
    out.handle = h;
    return xioctl(fd, QMEM_IOC_DESCRIBE, &out);
}

inline int page_write(int fd, uint64_t ctx, const qmem_handle& h,
                      uint32_t offset, const void* data, uint32_t len) {
    qmem_ioc_page_io k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    k.handle = h;
    k.offset = offset;
    k.length = len;
    std::memcpy(k.data, data, len);
    return xioctl(fd, QMEM_IOC_PAGE_WRITE, &k);
}

inline int page_read(int fd, uint64_t ctx, const qmem_handle& h,
                     uint32_t offset, void* data, uint32_t len) {
    qmem_ioc_page_io k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    k.handle = h;
    k.offset = offset;
    k.length = len;
    int rc = xioctl(fd, QMEM_IOC_PAGE_READ, &k);
    if (rc == 0) std::memcpy(data, k.data, len);
    return rc;
}

inline int corrupt(int fd, uint64_t ctx, uint32_t plane, uint32_t lane) {
    qmem_ioc_corrupt k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    k.plane = plane;
    k.lane = lane;
    return xioctl(fd, QMEM_IOC_CORRUPT, &k);
}

// Test fixture: damage the twin half of one plane (plane 0..8), driving
// a lane below the 5-of-9 twin quorum (paired with corrupt/corrupt_both).
inline int corrupt_twin(int fd, uint64_t ctx, uint32_t plane, uint32_t lane) {
    return corrupt(fd, ctx, plane + QMEM_BANK_PLANES, lane);
}

inline int corrupt_both(int fd, uint64_t ctx, uint32_t lane) {
    qmem_ioc_corrupt k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    k.lane = lane;
    return xioctl(fd, QMEM_IOC_CORRUPT_BOTH, &k);
}

inline int verify(int fd, uint64_t ctx, uint32_t& bad) {
    qmem_ioc_verify k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    int rc = xioctl(fd, QMEM_IOC_VERIFY, &k);
    bad = k.bad;
    return rc;
}

inline int heal(int fd, uint64_t ctx, uint32_t& healed) {
    qmem_ioc_heal k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    int rc = xioctl(fd, QMEM_IOC_HEAL, &k);
    healed = k.healed;
    return rc;
}

inline int obj_heal(int fd, uint64_t ctx, const qmem_handle& h) {
    qmem_ioc_obj_heal k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    k.handle = h;
    return xioctl(fd, QMEM_IOC_OBJ_HEAL, &k);
}

inline int teleport(int fd, uint64_t ctx, const qmem_handle& h,
                    uint64_t new_owner, uint32_t src_plane, qmem_handle& out) {
    qmem_ioc_teleport k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    k.handle = h;
    k.new_owner = new_owner;
    k.src_plane = src_plane;
    int rc = xioctl(fd, QMEM_IOC_TELEPORT, &k);
    if (rc == 0) out = k.new_handle;
    return rc;
}

inline int handoff(int fd, uint64_t ctx, const qmem_handle& h, uint32_t new_owner,
                   uint32_t expected_generation, qmem_handle& out) {
    qmem_ioc_handoff k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    k.handle = h;
    k.new_owner = new_owner;
    k.expected_generation = expected_generation;
    int rc = xioctl(fd, QMEM_IOC_HANDOFF, &k);
    if (rc == 0) out = k.new_handle;
    return rc;
}

inline int cancel(int fd, uint64_t ctx, const qmem_handle& h) {
    qmem_ioc_cancel k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    k.handle = h;
    return xioctl(fd, QMEM_IOC_CANCEL, &k);
}

inline int wipe(int fd, uint64_t ctx, const qmem_handle& h) {
    qmem_ioc_wipe k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    k.handle = h;
    return xioctl(fd, QMEM_IOC_WIPE, &k);
}

inline int reap(int fd, uint64_t ctx, uint32_t& reaped) {
    qmem_ioc_heal k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    int rc = xioctl(fd, QMEM_IOC_REAP, &k);
    reaped = k.healed;
    return rc;
}

inline int debug_age(int fd, uint64_t ctx) {
    qmem_ioc_debug k{};
    k.abi_version = QNEX_QMEM_ABI_VERSION;
    k.struct_size = sizeof(k);
    k.ctx_id = ctx;
    k.op = 1;
    return xioctl(fd, QMEM_IOC_DEBUG, &k);
}

inline int stats(int fd, uint64_t ctx, qmem_ioc_stats& out) {
    out = qmem_ioc_stats{};
    out.abi_version = QNEX_QMEM_ABI_VERSION;
    out.struct_size = sizeof(out);
    out.ctx_id = ctx;
    return xioctl(fd, QMEM_IOC_STATS, &out);
}

} // namespace qmemk
