// SPDX-License-Identifier: GPL-3.0
/*
 * qnex_debug_selftest: disposable-VM-only positive control for KASAN, UBSAN and lockdep.
 *
 * NEVER load on a host kernel. Requires explicit arm=1 parameter; otherwise refuses to load.
 * Intentionally triggers one controlled report per sanitizer, prints QNEX_SELFTEST_DONE,
 * and unloads itself by returning -ECANCELED from init.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/errno.h>

static int arm;
module_param(arm, int, 0444);
MODULE_PARM_DESC(arm, "Must be 1 to arm intentional sanitizer self-tests (disposable VM only)");

static int __init qnex_debug_selftest_init(void)
{
    char *buf;
    volatile char sink_c = 0;
    volatile unsigned int one = 1, shift = 40, sink_u = 0;
    volatile int idx = 7, sink_i = 0;
    int arr[4] = {0, 1, 2, 3};
    static DEFINE_MUTEX(selftest_ma);
    static DEFINE_MUTEX(selftest_mb);

    if (arm != 1)
        return -EINVAL;

    if (arm != 1)
        return -EINVAL;

    pr_info("QNEX_SELFTEST_BEGIN\n");

    /*
     * 1. lockdep FIRST: KASAN reports call add_taint(TAINT_BAD_PAGE, LOCKDEP_NOW_UNRELIABLE)
     * (mm/kasan/report.c), which disables lockdep; AB then BA on two free mutexes in one
     * thread triggers the cycle check without ever blocking.
     */
    mutex_lock(&selftest_ma);
    mutex_lock(&selftest_mb);
    mutex_unlock(&selftest_mb);
    mutex_unlock(&selftest_ma);

    mutex_lock(&selftest_mb);
    mutex_lock(&selftest_ma);
    mutex_unlock(&selftest_ma);
    mutex_unlock(&selftest_mb);
    pr_info("QNEX_SELFTEST_LOCKDEP_TRIGGERED\n");

    /* 2. UBSAN: shift exponent >= 32-bit width, then out-of-bounds array index. */
    sink_u = one << shift;
    sink_i = arr[idx];
    pr_info("QNEX_SELFTEST_UBSAN_TRIGGERED sink=%u/%d\n", sink_u, sink_i);

    /* 3. KASAN LAST: 8-byte read past a 32-byte slab allocation (redzone at +32..+63). */
    buf = kmalloc(32, GFP_KERNEL);
    if (!buf)
        return -ENOMEM;
    memset(buf, 0x5a, 32);
    sink_c = buf[40];
    kfree(buf);
    pr_info("QNEX_SELFTEST_KASAN_TRIGGERED sink=%d\n", (int)sink_c);

    pr_info("QNEX_SELFTEST_DONE\n");
    return 0;
}

static void __exit qnex_debug_selftest_exit(void)
{
    pr_info("QNEX_SELFTEST_EXIT\n");
}

module_init(qnex_debug_selftest_init);
module_exit(qnex_debug_selftest_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("QNEX ROY [KUZNETS]");
MODULE_DESCRIPTION("Disposable-VM positive control for KASAN/UBSAN/lockdep (requires arm=1)");
