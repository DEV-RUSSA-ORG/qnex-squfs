// SPDX-License-Identifier: GPL-3.0
/*
 * qnex_skel: safe /dev/qnex ABI skeleton for Increment R1-R2-01.
 * Registers ONLY /dev/qnex_skel (misc device). Performs no block I/O,
 * mounts no volumes, and never touches real storage devices.
 */
#include <linux/module.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include "qnex_skel_logic.h"

#define QNEX_SKEL_SUPPORTED (QNEX_FEAT_QMEM_MAP | QNEX_FEAT_SQUFS01 | QNEX_FEAT_GOST_STREEBOG)

static long qnex_skel_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    struct qnex_abi_hello h;
    int rc;

    if (cmd != QNEX_IOC_GET_ABI && cmd != QNEX_IOC_NEGOTIATE)
        return -ENOTTY;
    if (copy_from_user(&h, (void __user *)arg, sizeof(h)))
        return -EFAULT;

    rc = qnex_skel_negotiate(&h, QNEX_SKEL_SUPPORTED);
    if (cmd == QNEX_IOC_GET_ABI && rc == 0)
        h.accepted_features = 0;

    if (copy_to_user((void __user *)arg, &h, sizeof(h)))
        return -EFAULT;
    return rc;
}

static const struct file_operations qnex_skel_fops = {
    .owner = THIS_MODULE,
    .unlocked_ioctl = qnex_skel_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = qnex_skel_ioctl,
#endif
};

static struct miscdevice qnex_skel_dev = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = "qnex_skel",
    .fops = &qnex_skel_fops,
    .mode = 0600,
};

module_misc_device(qnex_skel_dev);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("QNEX ROY [KUZNETS]");
MODULE_DESCRIPTION("SQUFS01 QNEX-UAPI v1 safe skeleton (/dev/qnex_skel, no block I/O)");
