#!/bin/sh
# Increment R1-R2-03: disposable-VM positive control for KASAN, UBSAN and lockdep.
# Runs in its own boot (qnex.mode=selftest) and never loads qnex.ko.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

echo "=== QNEX DEBUG SELFTEST BOOT (isolated from qnex test results) ==="
uname -a
cat /proc/cmdline
echo "=== COMPILED DEBUG CONFIG ==="
grep -E "^CONFIG_(KASAN|KFENCE|UBSAN|PROVE_LOCKING|LOCKDEP|DEBUG_LOCK_ALLOC|DEBUG_MUTEXES|DEBUG_SPINLOCK|DEBUG_OBJECTS|DEBUG_LIST|FORTIFY_SOURCE|HARDENED_USERCOPY|SLUB_DEBUG|PAGE_POISONING|INIT_ON_ALLOC_DEFAULT_ON|LOCKUP_DETECTOR|DETECT_HUNG_TASK)" /etc/kernel-config || true
echo "=== BOOT SANITIZER MESSAGES ==="
dmesg | grep -E "kasan|KASAN|UBSAN|lockdep|Lockdep|KFENCE|Memory auto-init|SLUB" || true

insmod /qnex_debug_selftest.ko arm=1
rc=$?
echo "qnex_debug_selftest insmod rc=$rc"
[ "$rc" -eq 0 ] || { echo "QNEX_SELFTEST_FAIL insmod"; poweroff -f; }
rmmod qnex_debug_selftest || { echo "QNEX_SELFTEST_FAIL rmmod"; poweroff -f; }

KASAN_HIT=0
UBSAN_SHIFT_HIT=0
UBSAN_BOUNDS_HIT=0
LOCKDEP_HIT=0
dmesg | grep -q "BUG: KASAN: " && KASAN_HIT=1
dmesg | grep -m1 "BUG: KASAN: " || true
dmesg | grep -q "UBSAN: shift-out-of-bounds" && UBSAN_SHIFT_HIT=1
dmesg | grep -q "UBSAN: array-index-out-of-bounds" && UBSAN_BOUNDS_HIT=1
dmesg | grep -q "possible circular locking dependency detected" && LOCKDEP_HIT=1

echo "SELFTEST_KASAN_DETECTED=$KASAN_HIT"
echo "SELFTEST_UBSAN_SHIFT_DETECTED=$UBSAN_SHIFT_HIT"
echo "SELFTEST_UBSAN_BOUNDS_DETECTED=$UBSAN_BOUNDS_HIT"
echo "SELFTEST_LOCKDEP_DETECTED=$LOCKDEP_HIT"

if [ "$KASAN_HIT" -eq 1 ] && [ "$UBSAN_SHIFT_HIT" -eq 1 ] && [ "$UBSAN_BOUNDS_HIT" -eq 1 ] && [ "$LOCKDEP_HIT" -eq 1 ]; then
    echo "QNEX_SELFTEST_ALL_DETECTED"
else
    echo "QNEX_SELFTEST_FAIL"
fi
sync
poweroff -f
