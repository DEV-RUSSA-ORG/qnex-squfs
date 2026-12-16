/* SPDX-License-Identifier: GPL-3.0 WITH Linux-syscall-note */
/* QNEX-UAPI v1: versioned kernel/user ABI for /dev/qnex (Increment R1-R2-01 skeleton). */
#ifndef QNEX_UAPI_V1_H
#define QNEX_UAPI_V1_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
typedef u64 qnex_u64;
typedef u32 qnex_u32;
typedef u16 qnex_u16;
typedef s32 qnex_s32;
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint64_t qnex_u64;
typedef uint32_t qnex_u32;
typedef uint16_t qnex_u16;
typedef int32_t qnex_s32;
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define QNEX_UAPI_VERSION_MAJOR 1u
#define QNEX_UAPI_VERSION_MINOR 0u
#define QNEX_UAPI_ABI_MAGIC     0x514e4558u /* "QNEX" */

#define QNEX_DEV_PATH           "/dev/qnex"
#define QNEX_SKEL_DEV_PATH      "/dev/qnex_skel"

#define QNEX_FEAT_QMEM_MAP       (1ULL << 0)
#define QNEX_FEAT_WAL_DMA        (1ULL << 1)
#define QNEX_FEAT_SQUFS01        (1ULL << 2)
#define QNEX_FEAT_GOST_STREEBOG  (1ULL << 3)
#define QNEX_FEAT_PQC_LINK       (1ULL << 4)
#define QNEX_FEAT_KNOWN_MASK     (QNEX_FEAT_QMEM_MAP | QNEX_FEAT_WAL_DMA | QNEX_FEAT_SQUFS01 | \
                                  QNEX_FEAT_GOST_STREEBOG | QNEX_FEAT_PQC_LINK)

/* Data path ownership: kernel path is mandatory for mounted I/O.
 * User-space libqnexqmem is strictly an offline recovery fallback, never a mounted data path. */
#define QNEX_DATA_PATH_NONE                 0u
#define QNEX_DATA_PATH_KERNEL               1u
#define QNEX_DATA_PATH_USER_RECOVERY_ONLY   2u

struct qnex_abi_hello {
    qnex_u32 magic;
    qnex_u16 abi_major;
    qnex_u16 abi_minor;
    qnex_u32 struct_size;
    qnex_u32 flags;
    qnex_u64 requested_features;
    qnex_u64 kernel_features;
    qnex_u64 accepted_features;
    qnex_u32 active_data_path;
    qnex_s32 status;
    qnex_u64 reserved[4];
};

#define QNEX_IOC_MAGIC      'q'
#define QNEX_IOC_GET_ABI    _IOR(QNEX_IOC_MAGIC, 0x01, struct qnex_abi_hello)
#define QNEX_IOC_NEGOTIATE  _IOWR(QNEX_IOC_MAGIC, 0x02, struct qnex_abi_hello)

#ifdef __cplusplus
}
#endif
#endif /* QNEX_UAPI_V1_H */
