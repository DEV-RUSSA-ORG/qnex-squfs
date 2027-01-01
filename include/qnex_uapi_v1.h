/* SPDX-License-Identifier: GPL-3.0 WITH Linux-syscall-note */
/* QNEX-UAPI v1: versioned kernel/user ABI for /dev/qnex.
 * Increment R1-R2-01: ABI negotiation skeleton.
 * Increment R1-R2-02: minimal kernel block data path + CMPXCHG epoch ownership (synthetic loop/ram/virtio only).
 */
#ifndef QNEX_UAPI_V1_H
#define QNEX_UAPI_V1_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
typedef u64 qnex_u64;
typedef u32 qnex_u32;
typedef u16 qnex_u16;
typedef u8  qnex_u8;
typedef s32 qnex_s32;
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint64_t qnex_u64;
typedef uint32_t qnex_u32;
typedef uint16_t qnex_u16;
typedef uint8_t  qnex_u8;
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
/* Increment 02: synchronous kernel block I/O on synthetic loop/ram/virtio devices. */
#define QNEX_FEAT_KERNEL_BLOCK_IO   (1ULL << 5)
/* Increment 02: atomic CMPXCHG ownership epoch for test contexts. */
#define QNEX_FEAT_EPOCH_OWNERSHIP   (1ULL << 6)
#define QNEX_FEAT_KNOWN_MASK     (QNEX_FEAT_QMEM_MAP | QNEX_FEAT_WAL_DMA | QNEX_FEAT_SQUFS01 | \
                                  QNEX_FEAT_GOST_STREEBOG | QNEX_FEAT_PQC_LINK | \
                                  QNEX_FEAT_KERNEL_BLOCK_IO | QNEX_FEAT_EPOCH_OWNERSHIP)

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

/* Increment 02: ownership transfer target = assign a fresh kernel owner token. */
#define QNEX_OWNER_NEW_TOKEN    0xffffffffu
#define QNEX_OWNER_FREE         0u

enum qnex_fault_mode {
    QNEX_FAULT_NONE = 0,
    QNEX_FAULT_READ_EIO = 1,
    QNEX_FAULT_WRITE_EIO = 2,
    QNEX_FAULT_FLUSH_EIO = 3
};

struct qnex_attach_req {
    qnex_u32 struct_size;
    qnex_u32 flags;
    qnex_s32 blk_fd;
    qnex_u32 reserved0;
    qnex_u64 total_bytes;   /* out */
    qnex_u32 dev_major;     /* out */
    qnex_u32 dev_minor;     /* out */
};

struct qnex_owner_req {
    qnex_u32 struct_size;
    qnex_u32 flags;
    qnex_u32 epoch;         /* in: expected epoch (for acquire/transfer/release) */
    qnex_u32 owner_id;      /* in: current owner token (0 for acquire); out: resulting owner token */
    qnex_u32 target_owner;  /* in: for transfer: QNEX_OWNER_NEW_TOKEN, QNEX_OWNER_FREE, or explicit token */
    qnex_u32 new_epoch;     /* out: resulting epoch */
    qnex_u64 state;         /* out: raw (epoch << 32) | owner_id */
};

struct qnex_io_req {
    qnex_u32 struct_size;
    qnex_u32 flags;
    qnex_u32 epoch;
    qnex_u32 owner_id;
    qnex_u64 offset;        /* byte offset; 8 KiB aligned; 64 KiB aligned for full extent */
    qnex_u32 length;        /* strictly 8192 or 65536 */
    qnex_u32 valid_mask;    /* bits 0..7 for partial extent merge; 0xff for full extent */
    qnex_u64 buf;           /* user-space buffer pointer */
    qnex_u64 ack_seq;       /* out: monotonic kernel ACK counter after flush */
};

struct qnex_fault_req {
    qnex_u32 struct_size;
    qnex_u32 flags;
    qnex_u32 mode;          /* enum qnex_fault_mode */
    qnex_u32 reserved0;
};

struct qnex_hash_req {
    qnex_u32 struct_size;
    qnex_u32 flags;
    qnex_u32 length;        /* 1..65536 bytes */
    qnex_u32 reserved0;
    qnex_u64 buf;           /* in: user data */
    qnex_u8  digest[32];    /* out: canonical RFC 6986 Streebog-256 */
};

struct qnex_stats_resp {
    qnex_u32 struct_size;
    qnex_u32 flags;
    qnex_u64 state;             /* raw owner_epoch */
    qnex_u64 reads;
    qnex_u64 writes;
    qnex_u64 flushes;
    qnex_u64 rejected_stale;
    qnex_u64 io_errors;
    qnex_u32 attached;
    qnex_u32 reserved0;
};

#define QNEX_IOC_MAGIC      'q'
#define QNEX_IOC_GET_ABI    _IOR(QNEX_IOC_MAGIC, 0x01, struct qnex_abi_hello)
#define QNEX_IOC_NEGOTIATE  _IOWR(QNEX_IOC_MAGIC, 0x02, struct qnex_abi_hello)

/* Increment 02 ioctls (require active_data_path == KERNEL from NEGOTIATE). */
#define QNEX_IOC_ATTACH         _IOWR(QNEX_IOC_MAGIC, 0x10, struct qnex_attach_req)
#define QNEX_IOC_DETACH         _IOWR(QNEX_IOC_MAGIC, 0x11, struct qnex_stats_resp)
#define QNEX_IOC_ACQUIRE        _IOWR(QNEX_IOC_MAGIC, 0x12, struct qnex_owner_req)
#define QNEX_IOC_TRANSFER       _IOWR(QNEX_IOC_MAGIC, 0x13, struct qnex_owner_req)
#define QNEX_IOC_RELEASE        _IOWR(QNEX_IOC_MAGIC, 0x14, struct qnex_owner_req)
#define QNEX_IOC_WRITE          _IOWR(QNEX_IOC_MAGIC, 0x15, struct qnex_io_req)
#define QNEX_IOC_READ           _IOWR(QNEX_IOC_MAGIC, 0x16, struct qnex_io_req)
#define QNEX_IOC_SYNC           _IOWR(QNEX_IOC_MAGIC, 0x17, struct qnex_stats_resp)
#define QNEX_IOC_SET_FAULT      _IOWR(QNEX_IOC_MAGIC, 0x18, struct qnex_fault_req)
#define QNEX_IOC_HASH_STREEBOG  _IOWR(QNEX_IOC_MAGIC, 0x19, struct qnex_hash_req)
#define QNEX_IOC_GET_STATS      _IOR(QNEX_IOC_MAGIC, 0x1a, struct qnex_stats_resp)

#ifdef __cplusplus
}
#endif
#endif /* QNEX_UAPI_V1_H */
