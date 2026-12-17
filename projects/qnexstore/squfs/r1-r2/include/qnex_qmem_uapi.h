/* SPDX-License-Identifier: GPL-3.0 WITH Linux-syscall-note */
/* QNEXQMEM kernel mapping UAPI (НХ-022 port, wave squfs-autonomous-qmemkmod).
 * /dev/qnex_qmem character device: versioned ioctl ABI with opaque 128-bit
 * handles carrying object_id, generation (ABA guard), epoch, owner and rights
 * per kernel/qnex-uapi/uapi.c canon (v2.0 4.3/4.4, НХ-022 lifecycle,
 * НХ-024 descriptor ABI, НХ-108: control words never cross a cache line).
 *
 * Data path: every mapped object owns one lane of a GF(2) QMEM bank
 * (512 lanes x 9 planes, quorum 5-of-9, P permutation seed 20261215 —
 * golden differential vector shared with the user-space etalon
 * squfs::qmem::Qmem, ADR-110). PAGE_WRITE pairs the page payload and
 * commits it to all 9 planes; PAGE_READ returns the quorum reconstruction.
 *
 * State machine (per object): IDLE -> MAPPING -> ACTIVE -> HEAL -> TEARDOWN,
 * QUARANTINED is the error-containment sink left only via the НХ-114 wipe
 * protocol (uapi.c НХ-022 mapping, ADR-118).
 */
#ifndef QNEX_QMEM_UAPI_H
#define QNEX_QMEM_UAPI_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
typedef u64 qmem_u64;
typedef u32 qmem_u32;
typedef u16 qmem_u16;
typedef u8  qmem_u8;
typedef s32 qmem_s32;
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint64_t qmem_u64;
typedef uint32_t qmem_u32;
typedef uint16_t qmem_u16;
typedef uint8_t  qmem_u8;
typedef int32_t  qmem_s32;
#endif

#include "qnex_uapi_v1.h"  /* struct qnex_abi_hello for NEGOTIATE */

#ifdef __cplusplus
extern "C" {
#endif

#define QNEX_QMEM_ABI_VERSION   1u
#define QNEX_QMEM_IOC_MAGIC     'Q'
#define QNEX_QMEM_DEV_PATH      "/dev/qnex_qmem"

/* Bank geometry, byte-exact with squfs_qmem.h (ADR-110). */
#define QMEM_BANK_LANES         512u
#define QMEM_BANK_PLANES        9u
#define QMEM_DUPLET_BYTES       64u
#define QMEM_PAGE_BYTES         128u
#define QMEM_QUORUM             5u

/* Э2 resource control per uapi.c: per-domain quota with backpressure. */
#define QMEM_MAX_DOMAINS        8u
#define QMEM_DOMAIN_QUOTA       512u   /* quanta (objects) per domain */
#define QMEM_BACKPRESSURE_NUM   7u     /* -EAGAIN at >= 7/8 of quota */
#define QMEM_BACKPRESSURE_DEN   8u
#define QMEM_TRANSIT_TIMEOUT_NS (5ULL * 1000ULL * 1000ULL * 1000ULL)

struct qmem_handle {
    qmem_u64 id_gen;     /* object_id(32) | generation(32) */
    qmem_u64 epoch_own;  /* epoch(32) | owner(8) | rights(16) | flags(8) */
};

#define QMEM_H_ID(h)     ((qmem_u32)((h).id_gen & 0xffffffffULL))
#define QMEM_H_GEN(h)    ((qmem_u32)((h).id_gen >> 32))
#define QMEM_H_EPOCH(h)  ((qmem_u32)((h).epoch_own & 0xffffffffULL))
#define QMEM_H_OWNER(h)  ((qmem_u8)(((h).epoch_own >> 32) & 0xff))
#define QMEM_H_RIGHTS(h) ((qmem_u16)(((h).epoch_own >> 40) & 0xffff))
#define QMEM_MK_H(id, gen, ep, ow, rt) \
    ((struct qmem_handle){ ((qmem_u64)(id)) | ((qmem_u64)(gen) << 32), \
        ((qmem_u64)(ep)) | ((qmem_u64)(ow) << 32) | ((qmem_u64)(rt) << 40) })

/* Per-object lifecycle states (НХ-022 mapping, see ADR-118). */
enum qmem_obj_state {
    QMEM_ST_IDLE = 0,
    QMEM_ST_MAPPING,
    QMEM_ST_ACTIVE,
    QMEM_ST_HEAL,
    QMEM_ST_TEARDOWN,
    QMEM_ST_QUARANTINED,
    QMEM_ST_MAX
};

/* Context (superblock instance) creation/destruction. */
struct qmem_ioc_ctx_create {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u32 domain;        /* owning domain for the context itself */
    qmem_u32 reserved;
    qmem_u64 ctx_id;        /* out: context handle (lookup key) */
};

struct qmem_ioc_ctx_destroy {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
};

/* uapi.c descriptor ABI: alloc/describe/handoff/free/cancel/wipe. */
struct qmem_ioc_alloc {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
    qmem_u32 domain;
    qmem_u16 rights;
    qmem_u16 reserved;
    struct qmem_handle handle;  /* out */
};

struct qmem_ioc_describe {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
    struct qmem_handle handle;
    qmem_u32 state;            /* out */
    qmem_u32 epoch;            /* out */
    qmem_u32 generation;       /* out */
    qmem_u8  owner;            /* out */
    qmem_u8  rights;           /* out */
    qmem_u16 layout_version;   /* out */
    qmem_u32 length;           /* out: QMEM_PAGE_BYTES */
};

struct qmem_ioc_handoff {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
    struct qmem_handle handle;
    qmem_u32 new_owner;
    qmem_u32 expected_generation;
    struct qmem_handle new_handle;  /* out */
};

struct qmem_ioc_free {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
    struct qmem_handle handle;
};

struct qmem_ioc_cancel {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
    struct qmem_handle handle;
    qmem_u32 reason;
    qmem_u32 pad;
};

struct qmem_ioc_wipe {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
    struct qmem_handle handle;
    qmem_u32 wipe_flags;
    qmem_u32 pad;
};

/* Page ioctls per uapi.c canon: offset/length within the 128-byte page.
 * bytes [0,64) are the duplet payload h1 (GF(2)-paired to all 9 planes),
 * bytes [64,128) are the object metadata tail stored per slot. */
struct qmem_ioc_page_io {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
    struct qmem_handle handle;
    qmem_u32 offset;
    qmem_u32 length;
    qmem_u8  data[QMEM_PAGE_BYTES];
};

/* GF(2) QMEM data-path ioctls (etalon squfs_qmem.h API). */
struct qmem_ioc_corrupt {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
    qmem_u32 plane;   /* 0..8: h1 corrupt; 9..17: twin corrupt of plane-9 */
    qmem_u32 lane;
};

struct qmem_ioc_heal {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
    qmem_u32 healed;  /* out */
    qmem_u32 pad;
};

struct qmem_ioc_obj_heal {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
    struct qmem_handle handle;
};

struct qmem_ioc_verify {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
    qmem_u32 bad;     /* out: duplets failing the pair check */
    qmem_u32 pad;
};

struct qmem_ioc_teleport {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
    struct qmem_handle handle;
    qmem_u64 new_owner;
    qmem_u32 src_plane;
    qmem_u32 pad;
    struct qmem_handle new_handle;  /* out: epoch-bumped handle */
};

struct qmem_ioc_stats {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
    qmem_u64 allocs;
    qmem_u64 frees;
    qmem_u64 cancels;
    qmem_u64 reaped;
    qmem_u64 wiped;
    qmem_u64 healed;
    qmem_u64 teleports;
    qmem_u64 rejected_stale;
    qmem_u64 verify_bad;        /* last VERIFY result */
    qmem_u32 slots_used;        /* out */
    qmem_u32 state;             /* out: context aggregate state */
    qmem_u32 quota_used[QMEM_MAX_DOMAINS];  /* out */
    qmem_u32 pad;
};

/* Test/debug fixture (CAP_SYS_ADMIN): age all transitional objects so the
 * next REAP sees them as timed out (mirrors the white-box timestamp
 * fixture of the uapi.c I-26 quota gate). */
struct qmem_ioc_debug {
    qmem_u32 abi_version;
    qmem_u32 struct_size;
    qmem_u64 ctx_id;
    qmem_u32 op;                /* 1 = age transitional objects */
    qmem_u32 pad;
};

#define QMEM_IOC_NEGOTIATE    _IOWR(QNEX_QMEM_IOC_MAGIC, 0, struct qnex_abi_hello)
#define QMEM_IOC_ALLOC        _IOWR(QNEX_QMEM_IOC_MAGIC, 1, struct qmem_ioc_alloc)
#define QMEM_IOC_DESCRIBE     _IOWR(QNEX_QMEM_IOC_MAGIC, 2, struct qmem_ioc_describe)
#define QMEM_IOC_HANDOFF      _IOWR(QNEX_QMEM_IOC_MAGIC, 3, struct qmem_ioc_handoff)
#define QMEM_IOC_FREE         _IOW(QNEX_QMEM_IOC_MAGIC, 4, struct qmem_ioc_free)
#define QMEM_IOC_CANCEL       _IOW(QNEX_QMEM_IOC_MAGIC, 5, struct qmem_ioc_cancel)
#define QMEM_IOC_WIPE         _IOW(QNEX_QMEM_IOC_MAGIC, 6, struct qmem_ioc_wipe)
#define QMEM_IOC_PAGE_WRITE   _IOW(QNEX_QMEM_IOC_MAGIC, 10, struct qmem_ioc_page_io)
#define QMEM_IOC_PAGE_READ    _IOWR(QNEX_QMEM_IOC_MAGIC, 11, struct qmem_ioc_page_io)
#define QMEM_IOC_CTX_CREATE   _IOWR(QNEX_QMEM_IOC_MAGIC, 20, struct qmem_ioc_ctx_create)
#define QMEM_IOC_CTX_DESTROY  _IOW(QNEX_QMEM_IOC_MAGIC, 21, struct qmem_ioc_ctx_destroy)
#define QMEM_IOC_VERIFY       _IOWR(QNEX_QMEM_IOC_MAGIC, 22, struct qmem_ioc_verify)
#define QMEM_IOC_HEAL         _IOWR(QNEX_QMEM_IOC_MAGIC, 23, struct qmem_ioc_heal)
#define QMEM_IOC_CORRUPT      _IOW(QNEX_QMEM_IOC_MAGIC, 24, struct qmem_ioc_corrupt)
#define QMEM_IOC_CORRUPT_BOTH _IOW(QNEX_QMEM_IOC_MAGIC, 25, struct qmem_ioc_corrupt)
#define QMEM_IOC_TELEPORT     _IOW(QNEX_QMEM_IOC_MAGIC, 26, struct qmem_ioc_teleport)
#define QMEM_IOC_REAP         _IOWR(QNEX_QMEM_IOC_MAGIC, 27, struct qmem_ioc_heal)
#define QMEM_IOC_OBJ_HEAL     _IOW(QNEX_QMEM_IOC_MAGIC, 28, struct qmem_ioc_obj_heal)
#define QMEM_IOC_STATS        _IOWR(QNEX_QMEM_IOC_MAGIC, 29, struct qmem_ioc_stats)
#define QMEM_IOC_DEBUG        _IOW(QNEX_QMEM_IOC_MAGIC, 30, struct qmem_ioc_debug)

#ifdef __cplusplus
}
#endif
#endif /* QNEX_QMEM_UAPI_H */
