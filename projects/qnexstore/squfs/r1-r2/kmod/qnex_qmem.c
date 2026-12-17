// SPDX-License-Identifier: GPL-3.0
/*
 * qnex_qmem: QNEXQMEM kernel mapping (НХ-022 port, ADR-118).
 *
 * /dev/qnex_qmem — GF(2) QMEM bank per superblock context: 512 lanes x 9
 * planes, quorum 5-of-9 read, verify/heal, P permutation seed 20261215
 * (golden differential vector, byte-exact with the user-space etalon
 * squfs::qmem::Qmem of ADR-110). Descriptor ABI, per-domain quota 512 with
 * 7/8 backpressure, ABA generation tags, cancel-once accounting, timeout
 * reaper and the НХ-114 wipe protocol are ported from
 * kernel/qnex-uapi/uapi.c (canon v2.0 4.3/4.4, НХ-024, НХ-108).
 *
 * Integration boundary (mandatory): no global mutable device state of the
 * kmod/qnex.c g_ctx kind. Every superblock instance owns an isolated
 * qmem_ctx (bank + slot table + domain quotas + epoch counter), looked up
 * by ctx_id at every ioctl and by handle generation inside the context.
 * The module-level context list is a registry (superblock list analog),
 * the periodic reaper work is infrastructure, not data state.
 *
 * Safety: the device attaches to no block device, performs no DMA and
 * exposes no host state; it is testable only inside the disposable VM.
 */
#include <linux/module.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/jiffies.h>
#include <linux/workqueue.h>
#include <linux/capability.h>
#include <linux/cache.h>
#include <linux/kref.h>
#include "qnex_qmem_uapi.h"
#include "qnex_uapi_v1.h"

#define QMEM_PERM_BITS   (QMEM_DUPLET_BYTES * 8)  /* 512, golden seed */
#define QMEM_PERM_SEED   20261215ULL

/* Plane record: byte-exact with the etalon Duplet (squfs_qmem.h). */
struct qmem_duplet {
    u8     h1[QMEM_DUPLET_BYTES];
    u8     twin[QMEM_DUPLET_BYTES];  /* P*h1 */
    u64    owner;
    u8     alive;                    /* 1 = h1 intact, 0 = healable from twin */
    u8     pad[7];
};
static_assert(sizeof(struct qmem_duplet) == 144);

/* Control word: 64B, never crosses a cache line (НХ-108). */
struct qmem_slot_ctl {
    u64    own_word;   /* owner(8) | epoch(56): epoch << 8 */
    u32    state;      /* enum qmem_obj_state */
    u32    generation; /* ABA tag, bumped on every slot release */
    u8     owner;      /* domain, quota owner */
    u8     rights;
    u16    reserved;
    u32    slot_idx;   /* == lane index */
    u64    since_ns;   /* MAPPING/HEAL entry time, 0 = not transitional */
    u64    pad[4];
};
static_assert(sizeof(struct qmem_slot_ctl) == 64);

struct qmem_slot {
    struct qmem_slot_ctl ctl ____cacheline_aligned;
    u8     tail[QMEM_PAGE_BYTES - QMEM_DUPLET_BYTES]; /* page metadata [64,128) */
};

struct qmem_ctx {
    struct kref  ref;                /* one reference held by the registry */
    struct mutex lock;
    u64          id;                 /* lookup key (superblock instance) */
    u32          domain;             /* creating domain */
    u32          pad;
    atomic64_t   epoch_counter;      /* starts at 1 */
    struct qmem_slot   *slots;       /* QMEM_BANK_LANES */
    struct qmem_duplet *bank;        /* plane-major: plane*LANES + lane */
    atomic_t     domain_used[QMEM_MAX_DOMAINS];
    /* stats */
    u64 allocs, frees, cancels, reaped, wiped, healed, teleports;
    u64 rejected_stale;
    u32 verify_bad;
    struct list_head node;
};

/*
 * Lifecycle state machine (НХ-022 mapping, ADR-118): every pair not listed
 * here is rejected with -EPERM and the state is left unchanged; an
 * out-of-range target is -EINVAL (CBMC boundary from uapi.c T-011).
 */
static const u8 qmem_allowed[][2] = {
    { QMEM_ST_IDLE,         QMEM_ST_MAPPING },
    { QMEM_ST_MAPPING,      QMEM_ST_IDLE },        /* map/alloc abort */
    { QMEM_ST_MAPPING,      QMEM_ST_ACTIVE },      /* map commit (page_write) */
    { QMEM_ST_MAPPING,      QMEM_ST_TEARDOWN },    /* reaper */
    { QMEM_ST_MAPPING,      QMEM_ST_QUARANTINED }, /* map failure */
    { QMEM_ST_ACTIVE,       QMEM_ST_HEAL },
    { QMEM_ST_ACTIVE,       QMEM_ST_TEARDOWN },
    { QMEM_ST_HEAL,         QMEM_ST_ACTIVE },      /* heal commit */
    { QMEM_ST_HEAL,         QMEM_ST_TEARDOWN },    /* reaper */
    { QMEM_ST_HEAL,         QMEM_ST_QUARANTINED }, /* heal failure */
    { QMEM_ST_TEARDOWN,     QMEM_ST_IDLE },        /* release slot */
    { QMEM_ST_TEARDOWN,     QMEM_ST_QUARANTINED }, /* teardown failure */
    { QMEM_ST_QUARANTINED,  QMEM_ST_IDLE },        /* НХ-114 wipe only */
};

static int qmem_transition(struct qmem_slot_ctl *c, int to)
{
    int i;

    if (to < 0 || to >= QMEM_ST_MAX)
        return -EINVAL;
    for (i = 0; i < ARRAY_SIZE(qmem_allowed); i++)
        if (qmem_allowed[i][0] == c->state && qmem_allowed[i][1] == to) {
            c->state = to;
            return 0;
        }
    return -EPERM;
}

/* Golden P permutation (qtafs QubitBackend::perm_init, seed 20261215).
 * Stateless and read-only after init: one shared const table for all
 * contexts, so differential vectors never depend on instance state. */
static u16 qmem_perm[QMEM_PERM_BITS] __read_mostly;
static u16 qmem_inv[QMEM_PERM_BITS] __read_mostly;

static void qmem_perm_init(void)
{
    u64 s = QMEM_PERM_SEED;
    int i;

    for (i = 0; i < QMEM_PERM_BITS; ++i)
        qmem_perm[i] = (u16)i;
    for (i = QMEM_PERM_BITS - 1; i > 0; --i) {
        u64 j;
        u16 t;

        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        j = s % (u64)(i + 1);
        t = qmem_perm[i]; qmem_perm[i] = qmem_perm[j]; qmem_perm[j] = t;
    }
    for (i = 0; i < QMEM_PERM_BITS; ++i)
        qmem_inv[qmem_perm[i]] = (u16)i;
}

static void qmem_pair(const u8 *h1, u8 *twin)
{
    int i;

    memset(twin, 0, QMEM_DUPLET_BYTES);
    for (i = 0; i < QMEM_PERM_BITS; ++i) {
        if ((h1[i >> 3] >> (i & 7)) & 1)
            twin[qmem_perm[i] >> 3] |= (u8)(1u << (qmem_perm[i] & 7));
    }
}

static void qmem_unpair(const u8 *twin, u8 *h1)
{
    int i;

    memset(h1, 0, QMEM_DUPLET_BYTES);
    for (i = 0; i < QMEM_PERM_BITS; ++i) {
        if ((twin[qmem_perm[i] >> 3] >> (qmem_perm[i] & 7)) & 1)
            h1[i >> 3] |= (u8)(1u << (i & 7));
    }
}

static struct qmem_duplet *qmem_at(struct qmem_ctx *ctx, int plane, int lane)
{
    return &ctx->bank[(size_t)plane * QMEM_BANK_LANES + lane];
}

static bool qmem_h1_ok(const struct qmem_duplet *d)
{
    u8 t[QMEM_DUPLET_BYTES];

    qmem_pair(d->h1, t);
    return d->alive == 1 && memcmp(t, d->twin, QMEM_DUPLET_BYTES) == 0;
}

/* Write one lane to all 9 planes with a fresh GF(2) pair. */
static void qmem_write_lane(struct qmem_ctx *ctx, int lane, const u8 *h1, u64 owner)
{
    u8 twin[QMEM_DUPLET_BYTES];
    int p;

    qmem_pair(h1, twin);
    for (p = 0; p < QMEM_BANK_PLANES; ++p) {
        struct qmem_duplet *d = qmem_at(ctx, p, lane);

        memcpy(d->h1, h1, QMEM_DUPLET_BYTES);
        memcpy(d->twin, twin, QMEM_DUPLET_BYTES);
        d->owner = owner;
        d->alive = 1;
    }
}

/* Read h1 from one specific plane (intact pair, else twin unpaired). */
static void qmem_read_lane_from(struct qmem_ctx *ctx, int plane, int lane, u8 *out)
{
    const struct qmem_duplet *d = qmem_at(ctx, plane, lane);

    if (qmem_h1_ok(d))
        memcpy(out, d->h1, QMEM_DUPLET_BYTES);
    else
        qmem_unpair(d->twin, out);
}

/*
 * Quorum lane read (5-of-9), the etalon three-step path:
 *   1. any plane with an intact pair yields h1 directly;
 *   2. twin quorum: >= QUORUM identical twins agree;
 *   3. h1 quorum backed by >= 1 matching recomputed twin.
 * Returns 0 on success, -EIO when no quorum path reconstructs the lane.
 */
static int qmem_read_lane(struct qmem_ctx *ctx, int lane, u8 *out)
{
    int p, q;

    for (p = 0; p < QMEM_BANK_PLANES; ++p)
        if (qmem_h1_ok(qmem_at(ctx, p, lane))) {
            memcpy(out, qmem_at(ctx, p, lane)->h1, QMEM_DUPLET_BYTES);
            return 0;
        }
    for (p = 0; p < QMEM_BANK_PLANES; ++p) {
        int votes = 0;

        for (q = 0; q < QMEM_BANK_PLANES; ++q)
            if (memcmp(qmem_at(ctx, p, lane)->twin, qmem_at(ctx, q, lane)->twin,
                       QMEM_DUPLET_BYTES) == 0)
                ++votes;
        if (votes >= QMEM_QUORUM) {
            qmem_unpair(qmem_at(ctx, p, lane)->twin, out);
            return 0;
        }
    }
    for (p = 0; p < QMEM_BANK_PLANES; ++p) {
        int votes = 0, tvotes = 0;
        u8 t[QMEM_DUPLET_BYTES];

        for (q = 0; q < QMEM_BANK_PLANES; ++q)
            if (memcmp(qmem_at(ctx, p, lane)->h1, qmem_at(ctx, q, lane)->h1,
                       QMEM_DUPLET_BYTES) == 0)
                ++votes;
        if (votes < QMEM_QUORUM)
            continue;
        qmem_pair(qmem_at(ctx, p, lane)->h1, t);
        for (q = 0; q < QMEM_BANK_PLANES; ++q)
            if (memcmp(t, qmem_at(ctx, q, lane)->twin, QMEM_DUPLET_BYTES) == 0)
                ++tvotes;
        if (tvotes >= 1) {
            memcpy(out, qmem_at(ctx, p, lane)->h1, QMEM_DUPLET_BYTES);
            return 0;
        }
    }
    return -EIO;
}

/* Restore one damaged lane from the quorum, preserving plane 0 owner.
 * Returns 0 on success, -EIO when the quorum itself cannot reconstruct. */
static int qmem_heal_lane(struct qmem_ctx *ctx, int lane)
{
    u8 recovered[QMEM_DUPLET_BYTES];
    int p;

    for (p = 0; p < QMEM_BANK_PLANES; ++p)
        if (!qmem_h1_ok(qmem_at(ctx, p, lane)))
            break;
    if (p == QMEM_BANK_PLANES)
        return 0;  /* lane intact */
    if (qmem_read_lane(ctx, lane, recovered) != 0)
        return -EIO;
    qmem_write_lane(ctx, lane, recovered, qmem_at(ctx, 0, lane)->owner);
    return 0;
}

/* Zero a lane's plane records (fresh-bank semantics: alive zero pairs). */
static void qmem_scrub_lane(struct qmem_ctx *ctx, int lane)
{
    int p;

    for (p = 0; p < QMEM_BANK_PLANES; ++p) {
        struct qmem_duplet *d = qmem_at(ctx, p, lane);

        memzero_explicit(d, sizeof(*d));
        d->alive = 1;
    }
    memzero_explicit(ctx->slots[lane].tail, sizeof(ctx->slots[lane].tail));
}

/* ------------------------------------------------------------------ */
/* Context registry (superblock list analog, no mutable device state). */
/* ------------------------------------------------------------------ */

static LIST_HEAD(qmem_ctxs);
static DEFINE_MUTEX(qmem_ctxs_lock);
static u64 qmem_next_ctx_id = 1;
static bool qmem_stopping;

static void qmem_ctx_free(struct qmem_ctx *ctx)
{
    kfree(ctx->bank);
    kfree(ctx->slots);
    kfree(ctx);
}

static void qmem_ctx_release(struct kref *ref)
{
    struct qmem_ctx *ctx = container_of(ref, struct qmem_ctx, ref);

    qmem_ctx_free(ctx);
}

static struct qmem_ctx *qmem_ctx_lookup(u64 id)
{
    struct qmem_ctx *ctx, *found = NULL;

    mutex_lock(&qmem_ctxs_lock);
    list_for_each_entry(ctx, &qmem_ctxs, node)
        if (ctx->id == id) {
            kref_get(&ctx->ref);
            found = ctx;
            break;
        }
    mutex_unlock(&qmem_ctxs_lock);
    return found;
}

/* Reap every live object under ctx->lock; the ctx stays allocated. */
static void qmem_ctx_destroy_slots(struct qmem_ctx *ctx)
{
    int i;

    mutex_lock(&ctx->lock);
    for (i = 0; i < QMEM_BANK_LANES; ++i) {
        struct qmem_slot_ctl *c = &ctx->slots[i].ctl;

        if (c->state == QMEM_ST_IDLE)
            continue;
        if (c->state != QMEM_ST_TEARDOWN &&
            qmem_transition(c, QMEM_ST_TEARDOWN) != 0) {
            /* Reaper of last resort: whole-context teardown forces even
             * QUARANTINED objects out (scrub below is the zeroization);
             * the НХ-114 wipe ordering governs object lifetime, not
             * context destruction. */
            if (c->state != QMEM_ST_QUARANTINED)
                continue;
        }
        if (c->owner < QMEM_MAX_DOMAINS)
            atomic_dec(&ctx->domain_used[c->owner]);
        c->generation++;  /* revoke outstanding handles */
        qmem_scrub_lane(ctx, i);
        qmem_transition(c, QMEM_ST_IDLE);  /* TEARDOWN/QUARANTINED -> IDLE */
        ctx->reaped++;
    }
    mutex_unlock(&ctx->lock);
}

static struct qmem_ctx *qmem_ctx_create(u32 domain)
{
    struct qmem_ctx *ctx;
    int i;

    ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx)
        return NULL;
    ctx->slots = kcalloc(QMEM_BANK_LANES, sizeof(*ctx->slots), GFP_KERNEL);
    if (!ctx->slots)
        goto err;
    ctx->bank = kcalloc((size_t)QMEM_BANK_PLANES * QMEM_BANK_LANES,
                        sizeof(*ctx->bank), GFP_KERNEL);
    if (!ctx->bank)
        goto err;
    mutex_init(&ctx->lock);
    kref_init(&ctx->ref);
    ctx->domain = domain;
    atomic64_set(&ctx->epoch_counter, 1);
    for (i = 0; i < QMEM_BANK_LANES; ++i) {
        ctx->slots[i].ctl.state = QMEM_ST_IDLE;
        ctx->slots[i].ctl.slot_idx = i;
    }
    /* Fresh-bank semantics match the etalon constructor: zero payload with
     * alive pairs verifies clean (pair(0) == 0). */
    for (i = 0; i < QMEM_BANK_LANES * QMEM_BANK_PLANES; ++i)
        ctx->bank[i].alive = 1;
    for (i = 0; i < QMEM_MAX_DOMAINS; ++i)
        atomic_set(&ctx->domain_used[i], 0);
    mutex_lock(&qmem_ctxs_lock);
    ctx->id = qmem_next_ctx_id++;
    list_add(&ctx->node, &qmem_ctxs);
    mutex_unlock(&qmem_ctxs_lock);
    return ctx;
err:
    qmem_ctx_free(ctx);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Slot lookup with the ABA generation guard (uapi.c canon).           */
/* ------------------------------------------------------------------ */

static struct qmem_slot_ctl *qmem_lookup(struct qmem_ctx *ctx,
                                         const struct qmem_handle *h, int *err)
{
    u32 id = QMEM_H_ID(*h);
    u32 gen = QMEM_H_GEN(*h);
    struct qmem_slot_ctl *c;

    if (id >= QMEM_BANK_LANES) {
        *err = -EINVAL;
        return NULL;
    }
    c = &ctx->slots[id].ctl;
    if (c->state != QMEM_ST_MAPPING && c->state != QMEM_ST_ACTIVE &&
        c->state != QMEM_ST_HEAL) {
        *err = -ESTALE;
        return NULL;
    }
    if (c->generation != gen) {
        *err = -ESTALE;  /* stale handle after slot reuse (ABA guard) */
        return NULL;
    }
    *err = 0;
    return c;
}

static bool qmem_epoch_ok(const struct qmem_slot_ctl *c,
                          const struct qmem_handle *h)
{
    return QMEM_H_EPOCH(*h) == (u32)(c->own_word >> 8);
}

/* ------------------------------------------------------------------ */
/* Ioctl handlers (ctx->lock held by the dispatcher unless noted).     */
/* ------------------------------------------------------------------ */

static long qmem_ioc_ctx_create(struct qmem_ioc_ctx_create *k)
{
    struct qmem_ctx *ctx;

    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;
    if (k->domain >= QMEM_MAX_DOMAINS)
        return -EINVAL;
    ctx = qmem_ctx_create(k->domain);
    if (!ctx)
        return -ENOMEM;
    k->ctx_id = ctx->id;
    return 0;
}

static long qmem_ioc_ctx_destroy(u64 ctx_id)
{
    struct qmem_ctx *ctx;

    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;
    ctx = qmem_ctx_lookup(ctx_id);
    if (!ctx)
        return -ENOENT;
    mutex_lock(&qmem_ctxs_lock);
    list_del_init(&ctx->node);
    mutex_unlock(&qmem_ctxs_lock);
    qmem_ctx_destroy_slots(ctx);
    kref_put(&ctx->ref, qmem_ctx_release);  /* drop the lookup reference */
    kref_put(&ctx->ref, qmem_ctx_release);  /* drop the registry reference */
    return 0;
}

static long qmem_ioc_alloc(struct qmem_ctx *ctx, struct qmem_ioc_alloc *k)
{
    struct qmem_slot_ctl *c;
    int i, domain = k->domain;
    u64 epoch;

    if (k->domain >= QMEM_MAX_DOMAINS)
        return -EINVAL;

    /* Hard quota first, then backpressure ahead of exhaustion (Э2). */
    if (atomic_read(&ctx->domain_used[domain]) >= QMEM_DOMAIN_QUOTA)
        return -EDQUOT;
    if (atomic_read(&ctx->domain_used[domain]) >=
        QMEM_DOMAIN_QUOTA * QMEM_BACKPRESSURE_NUM / QMEM_BACKPRESSURE_DEN)
        return -EAGAIN;

    for (i = 0; i < QMEM_BANK_LANES; ++i)
        if (ctx->slots[i].ctl.state == QMEM_ST_IDLE)
            break;
    if (i == QMEM_BANK_LANES)
        return -ENOSPC;

    c = &ctx->slots[i].ctl;
    qmem_transition(c, QMEM_ST_MAPPING);
    c->owner = (u8)domain;
    c->rights = (u8)k->rights;
    c->since_ns = ktime_get_ns();
    epoch = (u64)atomic64_inc_return(&ctx->epoch_counter);
    c->own_word = (u64)domain | (epoch << 8);
    atomic_inc(&ctx->domain_used[domain]);
    ctx->allocs++;

    k->handle = QMEM_MK_H((u32)i, c->generation, (u32)epoch, c->owner, c->rights);
    return 0;
}

static long qmem_ioc_free(struct qmem_ctx *ctx, const struct qmem_handle *h)
{
    struct qmem_slot_ctl *c;
    int err;

    c = qmem_lookup(ctx, h, &err);
    if (!c)
        return err;
    if (!qmem_epoch_ok(c, h)) {
        ctx->rejected_stale++;
        return -ESTALE;
    }
    if (c->state == QMEM_ST_MAPPING) {
        /* Uncommitted mapping: abort straight back to IDLE. */
        if (qmem_transition(c, QMEM_ST_IDLE)) {
            ctx->rejected_stale++;
            return -EPERM;
        }
    } else if (c->state == QMEM_ST_ACTIVE) {
        if (qmem_transition(c, QMEM_ST_TEARDOWN)) {
            ctx->rejected_stale++;
            return -EPERM;
        }
        qmem_transition(c, QMEM_ST_IDLE);
    } else {
        ctx->rejected_stale++;
        return -EPERM;  /* HEAL in flight: cancel the heal first */
    }
    if (c->owner < QMEM_MAX_DOMAINS)
        atomic_dec(&ctx->domain_used[c->owner]);
    c->generation++;  /* invalidate all outstanding handles */
    c->since_ns = 0;
    qmem_scrub_lane(ctx, c->slot_idx);
    ctx->frees++;
    return 0;
}

static long qmem_ioc_cancel(struct qmem_ctx *ctx, struct qmem_ioc_cancel *k)
{
    struct qmem_slot_ctl *c;
    int err;

    c = qmem_lookup(ctx, &k->handle, &err);
    if (!c)
        return err;
    if (!qmem_epoch_ok(c, &k->handle)) {
        ctx->rejected_stale++;
        return -ESTALE;
    }

    if (c->state == QMEM_ST_MAPPING) {
        /* Alloc/map abort: quota refund, slot returns to IDLE. */
        if (qmem_transition(c, QMEM_ST_IDLE))
            return -EPERM;
        if (c->owner < QMEM_MAX_DOMAINS)
            atomic_dec(&ctx->domain_used[c->owner]);
        c->generation++;
        c->since_ns = 0;
        qmem_scrub_lane(ctx, c->slot_idx);
    } else if (c->state == QMEM_ST_HEAL) {
        /* Heal abort: object returns to ACTIVE untouched. */
        if (qmem_transition(c, QMEM_ST_ACTIVE))
            return -EPERM;
        c->since_ns = 0;
    } else {
        return -ENOENT;  /* nothing transitional to cancel */
    }
    ctx->cancels++;
    return 0;
}

/*
 * Timeout reaper (Э2): an object stuck in MAPPING or HEAL longer than
 * QMEM_TRANSIT_TIMEOUT_NS pins quota and lane; force it through TEARDOWN
 * back to IDLE. No owner may hold a transitional state forever.
 */
static int qmem_reaper_scan(struct qmem_ctx *ctx, u64 now_ns)
{
    int i, reaped = 0;

    for (i = 0; i < QMEM_BANK_LANES; ++i) {
        struct qmem_slot_ctl *c = &ctx->slots[i].ctl;

        if (!c->since_ns)
            continue;
        if (c->state != QMEM_ST_MAPPING && c->state != QMEM_ST_HEAL)
            continue;
        if (now_ns - c->since_ns < QMEM_TRANSIT_TIMEOUT_NS)
            continue;
        if (qmem_transition(c, QMEM_ST_TEARDOWN))
            continue;
        if (c->owner < QMEM_MAX_DOMAINS)
            atomic_dec(&ctx->domain_used[c->owner]);
        c->generation++;
        c->since_ns = 0;
        qmem_scrub_lane(ctx, i);
        qmem_transition(c, QMEM_ST_IDLE);
        ++reaped;
    }
    ctx->reaped += reaped;
    return reaped;
}

/* НХ-114 wipe: the only path out of QUARANTINED (uapi.c T-007). */
static long qmem_ioc_wipe(struct qmem_ctx *ctx, struct qmem_handle *h)
{
    u32 id = QMEM_H_ID(*h);
    struct qmem_slot_ctl *c;
    u8 acc = 0;
    int p, i;

    if (id >= QMEM_BANK_LANES)
        return -EINVAL;
    c = &ctx->slots[id].ctl;
    if (c->state != QMEM_ST_QUARANTINED)
        return -EPERM;  /* wipe only after access revocation */

    /* 2. revoke capabilities: every outstanding handle dies here */
    c->generation++;

    /* 4. zeroization with anti-optimizer guarantee, 5. confirmation.
     * Fresh-bank semantics: every byte zero except the alive tag, which
     * must read back 1 (pair(0) == 0 verifies clean, etalon parity). */
    qmem_scrub_lane(ctx, id);
    for (p = 0; p < QMEM_BANK_PLANES; ++p) {
        const u8 *bytes = (const u8 *)qmem_at(ctx, p, id);

        for (i = 0; i < (int)sizeof(struct qmem_duplet); ++i) {
            if (i == (int)offsetof(struct qmem_duplet, alive)) {
                if (bytes[i] != 1)
                    return -EIO;
                continue;
            }
            acc |= bytes[i];
        }
    }
    if (acc != 0)
        return -EIO;  /* stays QUARANTINED, reuse forbidden */
    memzero_explicit(ctx->slots[id].tail, sizeof(ctx->slots[id].tail));
    for (i = 0; i < (int)sizeof(ctx->slots[id].tail); ++i)
        acc |= ctx->slots[id].tail[i];
    if (acc != 0)
        return -EIO;

    if (c->owner < QMEM_MAX_DOMAINS)
        atomic_dec(&ctx->domain_used[c->owner]);
    c->since_ns = 0;
    qmem_transition(c, QMEM_ST_IDLE);
    ctx->wiped++;
    return 0;
}

static long qmem_ioc_handoff(struct qmem_ctx *ctx, struct qmem_ioc_handoff *k)
{
    struct qmem_slot_ctl *c;
    u64 epoch;
    int err;

    c = qmem_lookup(ctx, &k->handle, &err);
    if (!c)
        return err;
    if (k->new_owner >= QMEM_MAX_DOMAINS)
        return -EINVAL;
    if (k->expected_generation && k->expected_generation != c->generation)
        return -ESTALE;
    if (!qmem_epoch_ok(c, &k->handle)) {
        ctx->rejected_stale++;
        return -ESTALE;
    }
    if (c->state != QMEM_ST_ACTIVE)
        return -EPERM;  /* handoff requires a stable ACTIVE object */
    if (atomic_read(&ctx->domain_used[k->new_owner]) >= QMEM_DOMAIN_QUOTA)
        return -EDQUOT;

    atomic_dec(&ctx->domain_used[c->owner]);
    c->owner = (u8)k->new_owner;
    atomic_inc(&ctx->domain_used[c->owner]);
    epoch = (u64)atomic64_inc_return(&ctx->epoch_counter);
    c->own_word = (u64)c->owner | (epoch << 8);
    k->new_handle = QMEM_MK_H(c->slot_idx, c->generation, (u32)epoch,
                              c->owner, c->rights);
    return 0;
}

static long qmem_ioc_page_write(struct qmem_ctx *ctx, struct qmem_ioc_page_io *k)
{
    struct qmem_slot_ctl *c;
    u8 page[QMEM_PAGE_BYTES];
    u64 owner;
    int err;

    if (k->length == 0 || k->offset >= QMEM_PAGE_BYTES ||
        k->length > QMEM_PAGE_BYTES - k->offset)
        return -EINVAL;
    c = qmem_lookup(ctx, &k->handle, &err);
    if (!c)
        return err;
    if (!qmem_epoch_ok(c, &k->handle)) {
        ctx->rejected_stale++;
        return -ESTALE;
    }
    if (c->state != QMEM_ST_MAPPING && c->state != QMEM_ST_ACTIVE)
        return -EPERM;

    /* Reconstruct the current page, patch the requested span, re-pair. */
    if (qmem_read_lane(ctx, c->slot_idx, page) != 0)
        return -EIO;
    memcpy(page + QMEM_DUPLET_BYTES, ctx->slots[c->slot_idx].tail,
           sizeof(ctx->slots[c->slot_idx].tail));
    memcpy(page + k->offset, k->data, k->length);
    owner = (u64)QMEM_H_OWNER(k->handle);
    qmem_write_lane(ctx, c->slot_idx, page, owner);
    memcpy(ctx->slots[c->slot_idx].tail, page + QMEM_DUPLET_BYTES,
           sizeof(ctx->slots[c->slot_idx].tail));

    if (c->state == QMEM_ST_MAPPING) {
        qmem_transition(c, QMEM_ST_ACTIVE);  /* map commit */
        c->since_ns = 0;
    }
    return 0;
}

static long qmem_ioc_page_read(struct qmem_ctx *ctx, struct qmem_ioc_page_io *k)
{
    struct qmem_slot_ctl *c;
    int err;

    if (k->length == 0 || k->offset >= QMEM_PAGE_BYTES ||
        k->length > QMEM_PAGE_BYTES - k->offset)
        return -EINVAL;
    c = qmem_lookup(ctx, &k->handle, &err);
    if (!c)
        return err;
    if (!qmem_epoch_ok(c, &k->handle)) {
        ctx->rejected_stale++;
        return -ESTALE;
    }
    if (c->state != QMEM_ST_ACTIVE)
        return -EPERM;
    if (qmem_read_lane(ctx, c->slot_idx, k->data) != 0)
        return -EIO;  /* quorum lost: fewer than 5 valid planes */

    /* Metadata tail: page interval [offset, offset+length) ∩ [64,128). */
    {
        unsigned int s = k->offset, e = k->offset + k->length;

        if (s < QMEM_DUPLET_BYTES)
            s = QMEM_DUPLET_BYTES;
        if (e > QMEM_PAGE_BYTES)
            e = QMEM_PAGE_BYTES;
        if (e > s)
            memcpy(k->data + (s - k->offset),
                   ctx->slots[c->slot_idx].tail + (s - QMEM_DUPLET_BYTES),
                   e - s);
    }
    return 0;
}

static long qmem_ioc_corrupt(struct qmem_ctx *ctx, u32 plane, u32 lane)
{
    struct qmem_duplet *d;

    if (lane >= QMEM_BANK_LANES)
        return -EINVAL;
    if (plane < QMEM_BANK_PLANES) {
        d = qmem_at(ctx, plane, lane);
        d->h1[0] ^= 0xFF;
        d->alive = 0;
        return 0;
    }
    if (plane < 2 * QMEM_BANK_PLANES) {
        /* Test fixture: damage the twin half of plane (plane - 9) so a
         * lane can be driven below the 5-of-9 twin quorum entirely. */
        d = qmem_at(ctx, plane - QMEM_BANK_PLANES, lane);
        d->twin[0] ^= 0xF0;
        return 0;
    }
    return -EINVAL;
}

static long qmem_ioc_corrupt_both(struct qmem_ctx *ctx, u32 lane)
{
    int p;

    if (lane >= QMEM_BANK_LANES)
        return -EINVAL;
    for (p = 0; p < QMEM_BANK_PLANES; ++p) {
        struct qmem_duplet *d = qmem_at(ctx, p, lane);

        d->h1[1] ^= 0x55;
        if (p < 4)
            d->twin[2] ^= 0xAA;
        d->alive = 0;
    }
    return 0;
}

static long qmem_ioc_verify(struct qmem_ctx *ctx)
{
    int bad = 0, lane, p;

    for (lane = 0; lane < QMEM_BANK_LANES; ++lane)
        for (p = 0; p < QMEM_BANK_PLANES; ++p)
            if (!qmem_h1_ok(qmem_at(ctx, p, lane)))
                ++bad;
    ctx->verify_bad = (u32)bad;
    return bad;
}

/* Context-wide heal: ACTIVE objects only, etalon heal() semantics. */
static long qmem_ioc_heal(struct qmem_ctx *ctx)
{
    int healed = 0, i;

    for (i = 0; i < QMEM_BANK_LANES; ++i) {
        struct qmem_slot_ctl *c = &ctx->slots[i].ctl;
        int p, damaged = 0;

        if (c->state != QMEM_ST_ACTIVE)
            continue;
        for (p = 0; p < QMEM_BANK_PLANES; ++p)
            if (!qmem_h1_ok(qmem_at(ctx, p, i))) {
                damaged = 1;
                break;
            }
        if (!damaged)
            continue;
        if (qmem_heal_lane(ctx, i) == 0)
            ++healed;
    }
    ctx->healed += healed;
    return healed;
}

/* Per-object heal through the HEAL state (ACTIVE -> HEAL -> ACTIVE). */
static long qmem_ioc_obj_heal(struct qmem_ctx *ctx, struct qmem_handle *h)
{
    struct qmem_slot_ctl *c;
    int err;

    c = qmem_lookup(ctx, h, &err);
    if (!c)
        return err;
    if (!qmem_epoch_ok(c, h)) {
        ctx->rejected_stale++;
        return -ESTALE;
    }
    if (qmem_transition(c, QMEM_ST_HEAL))
        return -EPERM;
    c->since_ns = ktime_get_ns();
    if (qmem_heal_lane(ctx, c->slot_idx) != 0) {
        c->since_ns = 0;
        qmem_transition(c, QMEM_ST_QUARANTINED);
        return -EIO;
    }
    c->since_ns = 0;
    qmem_transition(c, QMEM_ST_ACTIVE);
    ctx->healed++;
    return 0;
}

/* Teleport ownership handoff: recover from src_plane, re-pair all 9
 * planes under new_owner, bump the handoff epoch (ADR-107 semantics). */
static long qmem_ioc_teleport(struct qmem_ctx *ctx, struct qmem_ioc_teleport *k)
{
    struct qmem_slot_ctl *c;
    u8 h1[QMEM_DUPLET_BYTES];
    u64 epoch;
    int err;

    if (k->src_plane >= QMEM_BANK_PLANES)
        return -EINVAL;
    c = qmem_lookup(ctx, &k->handle, &err);
    if (!c)
        return err;
    if (!qmem_epoch_ok(c, &k->handle)) {
        ctx->rejected_stale++;
        return -ESTALE;
    }
    if (c->state != QMEM_ST_ACTIVE)
        return -EPERM;

    qmem_read_lane_from(ctx, k->src_plane, c->slot_idx, h1);
    qmem_write_lane(ctx, c->slot_idx, h1, k->new_owner);
    epoch = (u64)atomic64_inc_return(&ctx->epoch_counter);
    c->own_word = (u64)c->owner | (epoch << 8);
    k->new_handle = QMEM_MK_H(c->slot_idx, c->generation, (u32)epoch,
                              c->owner, c->rights);
    ctx->teleports++;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Dispatcher.                                                         */
/* ------------------------------------------------------------------ */

static long qmem_do_describe(struct qmem_ctx *ctx, struct qmem_ioc_describe *k)
{
    struct qmem_slot_ctl *c;
    int err;

    c = qmem_lookup(ctx, &k->handle, &err);
    if (!c)
        return err;
    k->state = c->state;
    k->epoch = (u32)(c->own_word >> 8);
    k->generation = c->generation;
    k->owner = c->owner;
    k->rights = c->rights;
    k->layout_version = QNEX_QMEM_ABI_VERSION;
    k->length = QMEM_PAGE_BYTES;
    return 0;
}

static long qmem_do_verify(struct qmem_ctx *ctx, struct qmem_ioc_verify *k)
{
    long bad = qmem_ioc_verify(ctx);

    if (bad < 0)
        return bad;
    k->bad = (u32)bad;
    return 0;
}

static long qmem_do_heal(struct qmem_ctx *ctx, struct qmem_ioc_heal *k)
{
    k->healed = (u32)qmem_ioc_heal(ctx);
    return 0;
}

static long qmem_do_reap(struct qmem_ctx *ctx, struct qmem_ioc_heal *k)
{
    k->healed = (u32)qmem_reaper_scan(ctx, ktime_get_ns());
    return 0;
}

static long qmem_do_stats(struct qmem_ctx *ctx, struct qmem_ioc_stats *k)
{
    int i;

    k->allocs = ctx->allocs;
    k->frees = ctx->frees;
    k->cancels = ctx->cancels;
    k->reaped = ctx->reaped;
    k->wiped = ctx->wiped;
    k->healed = ctx->healed;
    k->teleports = ctx->teleports;
    k->rejected_stale = ctx->rejected_stale;
    k->verify_bad = ctx->verify_bad;
    k->slots_used = 0;
    for (i = 0; i < QMEM_BANK_LANES; ++i)
        if (ctx->slots[i].ctl.state != QMEM_ST_IDLE)
            k->slots_used++;
    k->state = k->slots_used ? QMEM_ST_ACTIVE : QMEM_ST_IDLE;
    for (i = 0; i < QMEM_MAX_DOMAINS; ++i)
        k->quota_used[i] = (u32)atomic_read(&ctx->domain_used[i]);
    return 0;
}

static long qmem_do_debug(struct qmem_ctx *ctx, struct qmem_ioc_debug *k)
{
    int i;
    u64 aged;

    if (k->op != 1)
        return -EINVAL;
    aged = ktime_get_ns() - QMEM_TRANSIT_TIMEOUT_NS - 1;
    for (i = 0; i < QMEM_BANK_LANES; ++i) {
        struct qmem_slot_ctl *c = &ctx->slots[i].ctl;

        if (c->since_ns)
            c->since_ns = aged;
    }
    return 0;
}

static long qmem_negotiate(struct qnex_abi_hello *h)
{
    if (h->magic != QNEX_UAPI_ABI_MAGIC || h->struct_size != sizeof(*h) || h->flags != 0) {
        h->status = -EINVAL;
        h->accepted_features = 0;
        h->active_data_path = QNEX_DATA_PATH_NONE;
        return -EINVAL;
    }
    if (h->abi_major != QNEX_UAPI_VERSION_MAJOR) {
        h->status = -EPROTONOSUPPORT;
        h->accepted_features = 0;
        h->active_data_path = QNEX_DATA_PATH_NONE;
        return -EPROTONOSUPPORT;
    }
    h->kernel_features = QNEX_FEAT_QMEM_MAP;
    h->accepted_features = h->requested_features & h->kernel_features;
    h->active_data_path = (h->accepted_features & QNEX_FEAT_QMEM_MAP)
                              ? QNEX_DATA_PATH_KERNEL : QNEX_DATA_PATH_NONE;
    h->status = 0;
    return 0;
}

/*
 * Common shape of a context-addressed command: validate, look the
 * superblock context up by ctx_id, take its lock, run, copy back.
 */
#define QMEM_CTX_CMD(name, type, body)                                     \
    {                                                                      \
        type k;                                                            \
        long rc;                                                           \
        if (copy_from_user(&k, uarg, sizeof(k)))                           \
            return -EFAULT;                                                \
        if (k.abi_version != QNEX_QMEM_ABI_VERSION || k.struct_size < sizeof(k)) \
            return -EINVAL;                                                \
        ctx = qmem_ctx_lookup(k.ctx_id);                                   \
        if (!ctx)                                                          \
            return -ENOENT;                                                \
        mutex_lock(&ctx->lock);                                            \
        rc = body;                                                         \
        mutex_unlock(&ctx->lock);                                          \
        kref_put(&ctx->ref, qmem_ctx_release);                             \
        if (rc == 0 && copy_to_user(uarg, &k, sizeof(k)))                   \
            return -EFAULT;                                                \
        return rc;                                                         \
    }

#define QMEM_CTX_CMD_NOCOPYBACK(name, type, body)                          \
    {                                                                      \
        type k;                                                            \
        long rc;                                                           \
        if (copy_from_user(&k, uarg, sizeof(k)))                           \
            return -EFAULT;                                                \
        if (k.abi_version != QNEX_QMEM_ABI_VERSION || k.struct_size < sizeof(k)) \
            return -EINVAL;                                                \
        ctx = qmem_ctx_lookup(k.ctx_id);                                   \
        if (!ctx)                                                          \
            return -ENOENT;                                                \
        mutex_lock(&ctx->lock);                                            \
        rc = body;                                                         \
        mutex_unlock(&ctx->lock);                                          \
        kref_put(&ctx->ref, qmem_ctx_release);                             \
        return rc;                                                         \
    }

static long qmem_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    void __user *uarg = (void __user *)arg;
    struct qmem_ctx *ctx;

    switch (cmd) {
    case QMEM_IOC_NEGOTIATE: {
        struct qnex_abi_hello h;
        long rc;

        if (copy_from_user(&h, uarg, sizeof(h)))
            return -EFAULT;
        rc = qmem_negotiate(&h);
        if (copy_to_user(uarg, &h, sizeof(h)))
            return -EFAULT;
        return rc;
    }
    case QMEM_IOC_CTX_CREATE: {
        struct qmem_ioc_ctx_create k;
        long rc;

        if (!capable(CAP_SYS_ADMIN))
            return -EPERM;
        if (copy_from_user(&k, uarg, sizeof(k)))
            return -EFAULT;
        if (k.abi_version != QNEX_QMEM_ABI_VERSION || k.struct_size < sizeof(k) ||
            k.domain >= QMEM_MAX_DOMAINS)
            return -EINVAL;
        rc = qmem_ioc_ctx_create(&k);
        if (rc)
            return rc;
        if (copy_to_user(uarg, &k, sizeof(k)))
            return -EFAULT;
        return 0;
    }
    case QMEM_IOC_CTX_DESTROY: {
        struct qmem_ioc_ctx_destroy k;

        if (copy_from_user(&k, uarg, sizeof(k)))
            return -EFAULT;
        if (k.abi_version != QNEX_QMEM_ABI_VERSION || k.struct_size < sizeof(k))
            return -EINVAL;
        return qmem_ioc_ctx_destroy(k.ctx_id);
    }
    case QMEM_IOC_ALLOC:
        QMEM_CTX_CMD(QMEM_IOC_ALLOC, struct qmem_ioc_alloc,
                     qmem_ioc_alloc(ctx, &k))
    case QMEM_IOC_DESCRIBE:
        QMEM_CTX_CMD(QMEM_IOC_DESCRIBE, struct qmem_ioc_describe,
                     qmem_do_describe(ctx, &k))
    case QMEM_IOC_HANDOFF:
        QMEM_CTX_CMD(QMEM_IOC_HANDOFF, struct qmem_ioc_handoff,
                     qmem_ioc_handoff(ctx, &k))
    case QMEM_IOC_FREE:
        QMEM_CTX_CMD_NOCOPYBACK(QMEM_IOC_FREE, struct qmem_ioc_free,
                                qmem_ioc_free(ctx, &k.handle))
    case QMEM_IOC_CANCEL:
        QMEM_CTX_CMD(QMEM_IOC_CANCEL, struct qmem_ioc_cancel,
                     qmem_ioc_cancel(ctx, &k))
    case QMEM_IOC_WIPE:
        QMEM_CTX_CMD_NOCOPYBACK(QMEM_IOC_WIPE, struct qmem_ioc_wipe,
                                qmem_ioc_wipe(ctx, &k.handle))
    case QMEM_IOC_PAGE_WRITE:
        QMEM_CTX_CMD_NOCOPYBACK(QMEM_IOC_PAGE_WRITE, struct qmem_ioc_page_io,
                                qmem_ioc_page_write(ctx, &k))
    case QMEM_IOC_PAGE_READ:
        QMEM_CTX_CMD(QMEM_IOC_PAGE_READ, struct qmem_ioc_page_io,
                     qmem_ioc_page_read(ctx, &k))
    case QMEM_IOC_VERIFY:
        QMEM_CTX_CMD(QMEM_IOC_VERIFY, struct qmem_ioc_verify,
                     qmem_do_verify(ctx, &k))
    case QMEM_IOC_HEAL:
        QMEM_CTX_CMD(QMEM_IOC_HEAL, struct qmem_ioc_heal,
                     qmem_do_heal(ctx, &k))
    case QMEM_IOC_REAP:
        QMEM_CTX_CMD(QMEM_IOC_REAP, struct qmem_ioc_heal,
                     qmem_do_reap(ctx, &k))
    case QMEM_IOC_CORRUPT:
        if (!capable(CAP_SYS_ADMIN))
            return -EPERM;
        QMEM_CTX_CMD_NOCOPYBACK(QMEM_IOC_CORRUPT, struct qmem_ioc_corrupt,
                                qmem_ioc_corrupt(ctx, k.plane, k.lane))
    case QMEM_IOC_CORRUPT_BOTH:
        if (!capable(CAP_SYS_ADMIN))
            return -EPERM;
        QMEM_CTX_CMD_NOCOPYBACK(QMEM_IOC_CORRUPT_BOTH, struct qmem_ioc_corrupt,
                                qmem_ioc_corrupt_both(ctx, k.lane))
    case QMEM_IOC_TELEPORT:
        QMEM_CTX_CMD(QMEM_IOC_TELEPORT, struct qmem_ioc_teleport,
                     qmem_ioc_teleport(ctx, &k))
    case QMEM_IOC_OBJ_HEAL:
        QMEM_CTX_CMD_NOCOPYBACK(QMEM_IOC_OBJ_HEAL, struct qmem_ioc_obj_heal,
                                qmem_ioc_obj_heal(ctx, &k.handle))
    case QMEM_IOC_STATS:
        QMEM_CTX_CMD(QMEM_IOC_STATS, struct qmem_ioc_stats,
                     qmem_do_stats(ctx, &k))
    case QMEM_IOC_DEBUG:
        if (!capable(CAP_SYS_ADMIN))
            return -EPERM;
        QMEM_CTX_CMD_NOCOPYBACK(QMEM_IOC_DEBUG, struct qmem_ioc_debug,
                                qmem_do_debug(ctx, &k))
    default:
        return -ENOTTY;
    }
}

static const struct file_operations qmem_fops = {
    .owner = THIS_MODULE,
    .unlocked_ioctl = qmem_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = qmem_ioctl,
#endif
};

static struct miscdevice qmem_dev = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = "qnex_qmem",
    .fops = &qmem_fops,
    .mode = 0600,
};

static void qmem_reaper_work(struct work_struct *work);

static DECLARE_DELAYED_WORK(qmem_reaper, qmem_reaper_work);

static void qmem_reaper_work(struct work_struct *work)
{
    struct qmem_ctx *ctx;
    u64 now = ktime_get_ns();

    if (qmem_stopping)
        return;
    mutex_lock(&qmem_ctxs_lock);
    list_for_each_entry(ctx, &qmem_ctxs, node) {
        mutex_lock(&ctx->lock);
        qmem_reaper_scan(ctx, now);
        mutex_unlock(&ctx->lock);
    }
    mutex_unlock(&qmem_ctxs_lock);
    if (!qmem_stopping)
        schedule_delayed_work(&qmem_reaper, msecs_to_jiffies(5000));
}

static int __init qmem_init(void)
{
    int rc;

    qmem_perm_init();
    rc = misc_register(&qmem_dev);
    if (rc)
        return rc;
    schedule_delayed_work(&qmem_reaper, msecs_to_jiffies(5000));
    return 0;
}

static void __exit qmem_exit(void)
{
    struct qmem_ctx *ctx, *tmp;
    LIST_HEAD(dead);

    qmem_stopping = true;
    misc_deregister(&qmem_dev);
    cancel_delayed_work_sync(&qmem_reaper);
    mutex_lock(&qmem_ctxs_lock);
    list_splice_init(&qmem_ctxs, &dead);
    mutex_unlock(&qmem_ctxs_lock);
    /* The registry references keep the contexts alive until here; any
     * in-flight ioctl reference (kref) defers the final free. */
    list_for_each_entry_safe(ctx, tmp, &dead, node) {
        qmem_ctx_destroy_slots(ctx);
        kref_put(&ctx->ref, qmem_ctx_release);
    }
}

module_init(qmem_init);
module_exit(qmem_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("QNEX ROY [KUZNETS]");
MODULE_DESCRIPTION("SQUFS QNEXQMEM kernel mapping: GF(2) bank per superblock context, quorum 5-of-9, НХ-022 lifecycle (per-context state, no g_ctx)");
