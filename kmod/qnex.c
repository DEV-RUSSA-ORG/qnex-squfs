// SPDX-License-Identifier: GPL-3.0
/*
 * qnex: minimal /dev/qnex kernel block data path and CMPXCHG epoch ownership
 * for Increment R1-R2-02.
 *
 * Safety boundary:
 *  - Attaches ONLY to synthetic block devices: brd (/dev/ram*, major 1),
 *    loop (/dev/loop*, major 7), or virtio-blk (/dev/vd*, virtio bus).
 *  - Refuses SCSI/SATA (/dev/sd*), NVMe, device-mapper, md, iSCSI, FC, USB and
 *    any regular file or character device.
 *  - No DMA, no VFS, no host device access outside the disposable VM.
 */
#include <linux/module.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/blkdev.h>
#include <linux/bio.h>
#include <linux/capability.h>
#include <linux/crypto.h>
#include <crypto/hash.h>
#include "qnex_uapi_v1.h"

#define QNEX_QUANTUM_BYTES   8192u
#define QNEX_EXTENT_BYTES    65536u
#define QNEX_DATA_OFFSET     655360ULL
#define QNEX_MIN_TOTAL_BYTES (QNEX_DATA_OFFSET + 8ULL * QNEX_EXTENT_BYTES)

#define QNEX_SUPPORTED_FEATURES (QNEX_FEAT_SQUFS01 | QNEX_FEAT_KERNEL_BLOCK_IO | \
                                 QNEX_FEAT_EPOCH_OWNERSHIP)

struct qnex_file {
    u32 epoch;
    u32 owner_id;
};

struct qnex_ctx {
    struct mutex lock;
    struct block_device *bdev;
    struct file *bdev_f;
    u64 total_bytes;
    atomic64_t owner_epoch;
    atomic_t next_owner_id;
    atomic_t fault_mode;
    u64 reads;
    u64 writes;
    u64 flushes;
    u64 rejected_stale;
    u64 io_errors;
    u64 ack_seq;
};

static struct qnex_ctx g_ctx = {
    .lock = __MUTEX_INITIALIZER(g_ctx.lock),
    .owner_epoch = ATOMIC64_INIT(0),
    .next_owner_id = ATOMIC_INIT(0),
    .fault_mode = ATOMIC_INIT(QNEX_FAULT_NONE),
};

static int qnex_has_streebog(void)
{
    struct crypto_shash *tfm = crypto_alloc_shash("streebog256", 0, 0);
    if (IS_ERR(tfm))
        return 0;
    crypto_free_shash(tfm);
    return 1;
}

static int qnex_open(struct inode *ino, struct file *filp)
{
    struct qnex_file *qf = kzalloc(sizeof(*qf), GFP_KERNEL);
    if (!qf)
        return -ENOMEM;
    filp->private_data = qf;
    return 0;
}

static int qnex_release(struct inode *ino, struct file *filp)
{
    struct qnex_file *qf = filp->private_data;
    if (qf) {
        if (qf->owner_id != 0) {
            s64 cur = (s64)(((u64)qf->epoch << 32) | qf->owner_id);
            s64 want = (s64)(((u64)(qf->epoch + 1) << 32) | QNEX_OWNER_FREE);
            atomic64_cmpxchg(&g_ctx.owner_epoch, cur, want);
        }
        kfree(qf);
        filp->private_data = NULL;
    }
    return 0;
}

static bool qnex_is_synthetic_bdev(struct block_device *bdev)
{
    unsigned int maj = MAJOR(bdev->bd_dev);
    struct gendisk *disk = bdev->bd_disk;
    struct device *pdev = disk ? disk_to_dev(disk)->parent : NULL;

    if (maj == 1 || maj == 7)
        return true;
    if (pdev && pdev->bus && !strcmp(pdev->bus->name, "virtio"))
        return true;
    return false;
}

static int qnex_negotiate(struct qnex_abi_hello *h)
{
    u64 supported = QNEX_SUPPORTED_FEATURES;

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
    if (qnex_has_streebog())
        supported |= QNEX_FEAT_GOST_STREEBOG;
    h->kernel_features = supported & QNEX_FEAT_KNOWN_MASK;
    h->accepted_features = h->requested_features & h->kernel_features;
    h->active_data_path = (h->accepted_features & QNEX_FEAT_KERNEL_BLOCK_IO)
                              ? QNEX_DATA_PATH_KERNEL : QNEX_DATA_PATH_NONE;
    h->status = 0;
    return 0;
}

static int qnex_do_attach(struct qnex_attach_req *req)
{
    struct file *bf;
    struct file *bdev_f;
    struct block_device *bdev;
    dev_t dev;
    u64 bytes;
    blk_mode_t mode = BLK_OPEN_READ | BLK_OPEN_WRITE | BLK_OPEN_EXCL;
    int rc = 0;

    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;
    if (req->struct_size != sizeof(*req) || req->flags != 0 || req->blk_fd < 0)
        return -EINVAL;
    if (g_ctx.bdev)
        return -EBUSY;

    bf = fget(req->blk_fd);
    if (!bf)
        return -EBADF;
    if (!S_ISBLK(file_inode(bf)->i_mode)) {
        fput(bf);
        return -EINVAL;
    }
    dev = file_inode(bf)->i_rdev;
    fput(bf);

    bdev_f = bdev_file_open_by_dev(dev, mode, &g_ctx, NULL);
    if (IS_ERR(bdev_f))
        return PTR_ERR(bdev_f);
    bdev = file_bdev(bdev_f);
    if (!qnex_is_synthetic_bdev(bdev)) {
        fput(bdev_f);
        return -EOPNOTSUPP;
    }
    bytes = bdev_nr_bytes(bdev);
    if (bytes < QNEX_MIN_TOTAL_BYTES || (bytes % QNEX_EXTENT_BYTES) != 0) {
        fput(bdev_f);
        return -EINVAL;
    }

    g_ctx.bdev = bdev;
    g_ctx.bdev_f = bdev_f;
    g_ctx.total_bytes = bytes;
    req->total_bytes = bytes;
    req->dev_major = MAJOR(dev);
    req->dev_minor = MINOR(dev);
    return rc;
}

static void qnex_do_detach_locked(void)
{
    if (g_ctx.bdev) {
        fput(g_ctx.bdev_f);
        g_ctx.bdev = NULL;
        g_ctx.bdev_f = NULL;
        g_ctx.total_bytes = 0;
    }
}

static int qnex_do_detach(struct qnex_file *qf)
{
    u64 cur;
    int rc = 0;

    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;
    mutex_lock(&g_ctx.lock);
    cur = (u64)atomic64_read(&g_ctx.owner_epoch);
    if ((u32)cur != QNEX_OWNER_FREE &&
        (!qf || qf->owner_id != (u32)cur || qf->epoch != (u32)(cur >> 32))) {
        rc = -EBUSY;
    } else {
        qnex_do_detach_locked();
    }
    mutex_unlock(&g_ctx.lock);
    return rc;
}

static int qnex_do_acquire(struct qnex_file *qf, struct qnex_owner_req *req)
{
    s64 cur, prev, want;
    u32 new_id, base_epoch;

    if (req->struct_size != sizeof(*req) || req->flags != 0)
        return -EINVAL;
    if (qf->owner_id != 0)
        return -EBUSY;

    if (req->target_owner != 0) {
        s64 cap = (s64)(((u64)req->epoch << 32) | req->target_owner);
        if ((u64)atomic64_read(&g_ctx.owner_epoch) != (u64)cap)
            return -EACCES;
        qf->epoch = req->epoch;
        qf->owner_id = req->target_owner;
        req->new_epoch = req->epoch;
        req->owner_id = req->target_owner;
        req->state = (u64)cap;
        return 0;
    }

    cur = atomic64_read(&g_ctx.owner_epoch);
    if ((u32)cur != QNEX_OWNER_FREE)
        return -EBUSY;
    base_epoch = (u32)(cur >> 32);
    if (req->epoch != 0xffffffffu && base_epoch != req->epoch)
        return -EAGAIN;

    new_id = (u32)atomic_inc_return(&g_ctx.next_owner_id);
    if (new_id == 0 || new_id == QNEX_OWNER_NEW_TOKEN)
        new_id = (u32)atomic_inc_return(&g_ctx.next_owner_id);

    want = (s64)(((u64)(base_epoch + 1) << 32) | new_id);
    prev = atomic64_cmpxchg(&g_ctx.owner_epoch, cur, want);
    if (prev != cur)
        return (u32)prev == QNEX_OWNER_FREE ? -EAGAIN : -EBUSY;

    qf->epoch = base_epoch + 1;
    qf->owner_id = new_id;
    req->new_epoch = qf->epoch;
    req->owner_id = new_id;
    req->state = (u64)want;
    return 0;
}

static int qnex_do_transfer(struct qnex_file *qf, struct qnex_owner_req *req)
{
    s64 cur, prev, want;
    u32 target = req->target_owner;

    if (req->struct_size != sizeof(*req) || req->flags != 0)
        return -EINVAL;
    if (qf->owner_id == 0 || qf->owner_id != req->owner_id || qf->epoch != req->epoch) {
        g_ctx.rejected_stale++;
        return -EACCES;
    }
    if (target == QNEX_OWNER_FREE)
        return -EINVAL;

    cur = (s64)(((u64)req->epoch << 32) | req->owner_id);
    if (target == QNEX_OWNER_NEW_TOKEN) {
        target = (u32)atomic_inc_return(&g_ctx.next_owner_id);
        if (target == 0 || target == QNEX_OWNER_NEW_TOKEN)
            target = (u32)atomic_inc_return(&g_ctx.next_owner_id);
    }
    want = (s64)(((u64)(req->epoch + 1) << 32) | target);
    prev = atomic64_cmpxchg(&g_ctx.owner_epoch, cur, want);
    if (prev != cur) {
        g_ctx.rejected_stale++;
        return -EACCES;
    }

    qf->owner_id = 0;
    qf->epoch = 0;
    req->new_epoch = req->epoch + 1;
    req->owner_id = target;
    req->state = (u64)want;
    return 0;
}

static int qnex_do_release(struct qnex_file *qf, struct qnex_owner_req *req)
{
    s64 cur, prev, want;

    if (req->struct_size != sizeof(*req) || req->flags != 0)
        return -EINVAL;
    if (qf->owner_id == 0 || qf->owner_id != req->owner_id || qf->epoch != req->epoch) {
        g_ctx.rejected_stale++;
        return -EACCES;
    }

    cur = (s64)(((u64)req->epoch << 32) | req->owner_id);
    want = (s64)(((u64)(req->epoch + 1) << 32) | QNEX_OWNER_FREE);
    prev = atomic64_cmpxchg(&g_ctx.owner_epoch, cur, want);
    if (prev != cur) {
        g_ctx.rejected_stale++;
        return -EACCES;
    }

    qf->owner_id = 0;
    qf->epoch = 0;
    req->new_epoch = req->epoch + 1;
    req->owner_id = QNEX_OWNER_FREE;
    req->state = (u64)want;
    return 0;
}

static int qnex_bio_rw(struct block_device *bdev, u64 offset, void *buf,
                       u32 len, bool write)
{
    struct bio *bio;
    u32 done = 0;
    blk_status_t st;

    if ((offset % 4096) != 0 || (len % 4096) != 0 || len == 0 || len > QNEX_EXTENT_BYTES)
        return -EINVAL;

    while (done < len) {
        u32 chunk = min_t(u32, len - done, 128 * 1024);
        u32 pos = 0;

        bio = bio_alloc(bdev, chunk >> 12, write ? REQ_OP_WRITE : REQ_OP_READ, GFP_KERNEL);
        if (!bio)
            return -ENOMEM;
        bio->bi_iter.bi_sector = (offset + done) >> 9;

        while (pos < chunk) {
            u32 seg = min_t(u32, chunk - pos, 4096);
            struct page *pg = virt_to_page((char *)buf + done + pos);
            if (bio_add_page(bio, pg, seg, 0) != seg) {
                bio_put(bio);
                return -EIO;
            }
            pos += seg;
        }
        st = submit_bio_wait(bio);
        bio_put(bio);
        if (st != BLK_STS_OK)
            return -EIO;
        done += chunk;
    }
    return 0;
}

static int qnex_do_io(struct qnex_file *qf, struct qnex_io_req *req, bool write)
{
    u8 *kbuf = NULL;
    u8 *merged = NULL;
    u64 base, off_in_ext;
    u32 qidx, nq, i;
    int fault, rc;

    if (req->struct_size != sizeof(*req) || req->flags != 0)
        return -EINVAL;
    if (write) {
        if (!qf || qf->owner_id == 0 || qf->owner_id != req->owner_id ||
            qf->epoch != req->epoch ||
            (u64)atomic64_read(&g_ctx.owner_epoch) !=
                (((u64)req->epoch << 32) | req->owner_id)) {
            g_ctx.rejected_stale++;
            return -EACCES;
        }
    }
    if (req->length != QNEX_QUANTUM_BYTES && req->length != QNEX_EXTENT_BYTES)
        return -EINVAL;
    if ((req->offset % QNEX_QUANTUM_BYTES) != 0)
        return -EINVAL;
    if (req->length == QNEX_EXTENT_BYTES && (req->offset % QNEX_EXTENT_BYTES) != 0)
        return -EINVAL;
    if (req->offset + req->length > g_ctx.total_bytes)
        return -EINVAL;
    if (req->valid_mask == 0 || (req->valid_mask & ~0xffu) != 0)
        return -EINVAL;
    if (req->length == QNEX_QUANTUM_BYTES && req->valid_mask != (1u << ((req->offset >> 13) & 7)))
        return -EINVAL;
    if (!req->buf || !access_ok((const void __user *)(uintptr_t)req->buf, req->length))
        return -EFAULT;

    fault = atomic_xchg(&g_ctx.fault_mode, QNEX_FAULT_NONE);
    if (write && fault == QNEX_FAULT_WRITE_EIO) {
        g_ctx.io_errors++;
        return -EIO;
    }
    if (!write && fault == QNEX_FAULT_READ_EIO) {
        g_ctx.io_errors++;
        return -EIO;
    }

    kbuf = alloc_pages_exact(QNEX_EXTENT_BYTES, GFP_KERNEL);
    if (!kbuf)
        return -ENOMEM;
    merged = alloc_pages_exact(QNEX_EXTENT_BYTES, GFP_KERNEL);
    if (!merged) {
        free_pages_exact(kbuf, QNEX_EXTENT_BYTES);
        return -ENOMEM;
    }

    if (copy_from_user(kbuf, (const void __user *)(uintptr_t)req->buf, req->length)) {
        rc = -EFAULT;
        goto out;
    }

    base = req->offset & ~((u64)QNEX_EXTENT_BYTES - 1);
    off_in_ext = req->offset - base;
    qidx = (u32)(off_in_ext / QNEX_QUANTUM_BYTES);
    nq = req->length / QNEX_QUANTUM_BYTES;

    if (write && (req->length == QNEX_EXTENT_BYTES && req->valid_mask == 0xff)) {
        rc = qnex_bio_rw(g_ctx.bdev, base, kbuf, QNEX_EXTENT_BYTES, true);
        if (rc)
            goto io_err;
    } else {
        rc = qnex_bio_rw(g_ctx.bdev, base, merged, QNEX_EXTENT_BYTES, false);
        if (rc)
            goto io_err;
        for (i = 0; i < nq; ++i) {
            if (write) {
                if (req->valid_mask & (1u << (qidx + i)))
                    memcpy(merged + (qidx + i) * QNEX_QUANTUM_BYTES,
                           kbuf + i * QNEX_QUANTUM_BYTES, QNEX_QUANTUM_BYTES);
            } else {
                if (req->valid_mask & (1u << (qidx + i)))
                    memcpy(kbuf + i * QNEX_QUANTUM_BYTES,
                           merged + (qidx + i) * QNEX_QUANTUM_BYTES, QNEX_QUANTUM_BYTES);
            }
        }
        if (write) {
            rc = qnex_bio_rw(g_ctx.bdev, base, merged, QNEX_EXTENT_BYTES, true);
            if (rc)
                goto io_err;
        }
    }

    if (write) {
        if (fault == QNEX_FAULT_FLUSH_EIO) {
            rc = -EIO;
            goto io_err;
        }
        rc = blkdev_issue_flush(g_ctx.bdev);
        if (rc)
            goto io_err;
        g_ctx.flushes++;
        g_ctx.writes++;
        g_ctx.ack_seq++;
        req->ack_seq = g_ctx.ack_seq;
    } else {
        if (copy_to_user((void __user *)(uintptr_t)req->buf, kbuf, req->length)) {
            rc = -EFAULT;
            goto out;
        }
        g_ctx.reads++;
    }
    rc = 0;
    goto out;

io_err:
    g_ctx.io_errors++;
    rc = -EIO;
out:
    free_pages_exact(merged, QNEX_EXTENT_BYTES);
    free_pages_exact(kbuf, QNEX_EXTENT_BYTES);
    return rc;
}

static int qnex_do_sync(void)
{
    int rc;

    if (atomic_xchg(&g_ctx.fault_mode, QNEX_FAULT_NONE) == QNEX_FAULT_FLUSH_EIO) {
        g_ctx.io_errors++;
        return -EIO;
    }
    rc = blkdev_issue_flush(g_ctx.bdev);
    if (rc) {
        g_ctx.io_errors++;
        return -EIO;
    }
    g_ctx.flushes++;
    return 0;
}

static int qnex_do_hash(struct qnex_hash_req *req)
{
    struct crypto_shash *tfm;
    struct shash_desc *desc;
    u8 *kbuf, raw[32];
    u32 i;
    int rc;

    if (req->struct_size != sizeof(*req) || req->flags != 0 ||
        req->length == 0 || req->length > QNEX_EXTENT_BYTES || !req->buf)
        return -EINVAL;
    if (!access_ok((const void __user *)(uintptr_t)req->buf, req->length))
        return -EFAULT;

    kbuf = kmalloc(req->length, GFP_KERNEL);
    if (!kbuf)
        return -ENOMEM;
    if (copy_from_user(kbuf, (const void __user *)(uintptr_t)req->buf, req->length)) {
        kfree(kbuf);
        return -EFAULT;
    }
    tfm = crypto_alloc_shash("streebog256", 0, 0);
    if (IS_ERR(tfm)) {
        kfree(kbuf);
        return -EOPNOTSUPP;
    }
    desc = kzalloc(sizeof(*desc) + crypto_shash_descsize(tfm), GFP_KERNEL);
    if (!desc) {
        crypto_free_shash(tfm);
        kfree(kbuf);
        return -ENOMEM;
    }
    desc->tfm = tfm;
    rc = crypto_shash_digest(desc, kbuf, req->length, raw);
    kfree(desc);
    crypto_free_shash(tfm);
    kfree(kbuf);
    if (rc)
        return rc;
    for (i = 0; i < 32; ++i)
        req->digest[i] = raw[31 - i];
    return 0;
}

static void qnex_fill_stats(struct qnex_stats_resp *st)
{
    memset(st, 0, sizeof(*st));
    st->struct_size = sizeof(*st);
    st->state = (u64)atomic64_read(&g_ctx.owner_epoch);
    st->reads = g_ctx.reads;
    st->writes = g_ctx.writes;
    st->flushes = g_ctx.flushes;
    st->rejected_stale = g_ctx.rejected_stale;
    st->io_errors = g_ctx.io_errors;
    st->attached = g_ctx.bdev ? 1 : 0;
}

static long qnex_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    struct qnex_file *qf = filp->private_data;
    void __user *uarg = (void __user *)arg;
    long rc = -ENOTTY;

    switch (cmd) {
    case QNEX_IOC_GET_ABI:
    case QNEX_IOC_NEGOTIATE:
    case QNEX_IOC_ATTACH:
    case QNEX_IOC_DETACH:
    case QNEX_IOC_ACQUIRE:
    case QNEX_IOC_TRANSFER:
    case QNEX_IOC_RELEASE:
    case QNEX_IOC_WRITE:
    case QNEX_IOC_READ:
    case QNEX_IOC_SYNC:
    case QNEX_IOC_SET_FAULT:
    case QNEX_IOC_HASH_STREEBOG:
    case QNEX_IOC_GET_STATS:
        break;
    default:
        return -ENOTTY;
    }

    if (!uarg)
        return -EFAULT;

    switch (cmd) {
    case QNEX_IOC_GET_ABI:
    case QNEX_IOC_NEGOTIATE: {
        struct qnex_abi_hello h;
        if (copy_from_user(&h, uarg, sizeof(h)))
            return -EFAULT;
        rc = qnex_negotiate(&h);
        if (cmd == QNEX_IOC_GET_ABI && rc == 0)
            h.accepted_features = 0;
        if (copy_to_user(uarg, &h, sizeof(h)))
            return -EFAULT;
        return rc;
    }
    case QNEX_IOC_ATTACH: {
        struct qnex_attach_req req;
        if (copy_from_user(&req, uarg, sizeof(req)))
            return -EFAULT;
        mutex_lock(&g_ctx.lock);
        rc = qnex_do_attach(&req);
        mutex_unlock(&g_ctx.lock);
        if (copy_to_user(uarg, &req, sizeof(req)))
            return -EFAULT;
        return rc;
    }
    case QNEX_IOC_DETACH: {
        struct qnex_stats_resp st;
        rc = qnex_do_detach(qf);
        qnex_fill_stats(&st);
        if (copy_to_user(uarg, &st, sizeof(st)))
            return -EFAULT;
        return rc;
    }
    case QNEX_IOC_ACQUIRE:
    case QNEX_IOC_TRANSFER:
    case QNEX_IOC_RELEASE: {
        struct qnex_owner_req req;
        if (copy_from_user(&req, uarg, sizeof(req)))
            return -EFAULT;
        mutex_lock(&g_ctx.lock);
        if (cmd == QNEX_IOC_ACQUIRE)
            rc = qnex_do_acquire(qf, &req);
        else if (cmd == QNEX_IOC_TRANSFER)
            rc = qnex_do_transfer(qf, &req);
        else
            rc = qnex_do_release(qf, &req);
        mutex_unlock(&g_ctx.lock);
        if (copy_to_user(uarg, &req, sizeof(req)))
            return -EFAULT;
        return rc;
    }
    case QNEX_IOC_WRITE:
    case QNEX_IOC_READ: {
        struct qnex_io_req req;
        if (copy_from_user(&req, uarg, sizeof(req)))
            return -EFAULT;
        mutex_lock(&g_ctx.lock);
        if (!g_ctx.bdev)
            rc = -ENODEV;
        else
            rc = qnex_do_io(qf, &req, cmd == QNEX_IOC_WRITE);
        mutex_unlock(&g_ctx.lock);
        if (copy_to_user(uarg, &req, sizeof(req)))
            return -EFAULT;
        return rc;
    }
    case QNEX_IOC_SYNC: {
        struct qnex_stats_resp st;
        mutex_lock(&g_ctx.lock);
        rc = g_ctx.bdev ? qnex_do_sync() : -ENODEV;
        qnex_fill_stats(&st);
        mutex_unlock(&g_ctx.lock);
        if (copy_to_user(uarg, &st, sizeof(st)))
            return -EFAULT;
        return rc;
    }
    case QNEX_IOC_SET_FAULT: {
        struct qnex_fault_req req;
        if (!capable(CAP_SYS_ADMIN))
            return -EPERM;
        if (copy_from_user(&req, uarg, sizeof(req)))
            return -EFAULT;
        if (req.struct_size != sizeof(req) || req.flags != 0 || req.mode > QNEX_FAULT_FLUSH_EIO)
            return -EINVAL;
        atomic_set(&g_ctx.fault_mode, req.mode);
        return 0;
    }
    case QNEX_IOC_HASH_STREEBOG: {
        struct qnex_hash_req req;
        if (copy_from_user(&req, uarg, sizeof(req)))
            return -EFAULT;
        rc = qnex_do_hash(&req);
        if (copy_to_user(uarg, &req, sizeof(req)))
            return -EFAULT;
        return rc;
    }
    case QNEX_IOC_GET_STATS: {
        struct qnex_stats_resp st;
        qnex_fill_stats(&st);
        if (copy_to_user(uarg, &st, sizeof(st)))
            return -EFAULT;
        return 0;
    }
    default:
        return -ENOTTY;
    }
}

static const struct file_operations qnex_fops = {
    .owner = THIS_MODULE,
    .open = qnex_open,
    .release = qnex_release,
    .unlocked_ioctl = qnex_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = qnex_ioctl,
#endif
};

static struct miscdevice qnex_dev = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = "qnex1",
    .fops = &qnex_fops,
    .mode = 0600,
};

static int __init qnex_init(void)
{
    return misc_register(&qnex_dev);
}

static void __exit qnex_exit(void)
{
    misc_deregister(&qnex_dev);
    mutex_lock(&g_ctx.lock);
    qnex_do_detach_locked();
    mutex_unlock(&g_ctx.lock);
}

module_init(qnex_init);
module_exit(qnex_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("QNEX ROY [KUZNETS]");
MODULE_DESCRIPTION("SQUFS01 /dev/qnex minimal kernel block data path + CMPXCHG epoch ownership (synthetic loop/ram/virtio only)");
