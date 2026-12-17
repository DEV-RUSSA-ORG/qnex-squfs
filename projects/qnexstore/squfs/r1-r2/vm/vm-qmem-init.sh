#!/bin/sh
# QNEXQMEM kernel-mapping disposable VM init (BusyBox PID 1, runs ONLY
# inside QEMU on ai.lan, KASAN/UBSAN/lockdep kernel). Two boots separated
# by a SysRq hard reset:
#   boot 1: PHASE 1 differential tests (CPU etalon <-> kmod), marker, reset
#   boot 2: PHASE 2 lifecycle gate (state machine/ABA/quota/reaper/wipe) +
#           10x rmmod/insmod qnex_qmem cycles, dmesg audit, poweroff
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs -o size=256m tmpfs /tmp

echo "=== QNEX QMEM VM BOOT (squfs-autonomous-qmemkmod, KASAN/UBSAN/lockdep) ==="
uname -a
grep -E "^CONFIG_(KASAN|UBSAN|PROVE_LOCKING|LOCKDEP|DEBUG_MUTEXES|DEBUG_SPINLOCK|SLUB_DEBUG|INIT_ON_ALLOC_DEFAULT_ON)=" /etc/kernel-config || true

for m in virtio virtio_ring virtio_pci_legacy_dev virtio_pci_modern_dev virtio_pci virtio_blk brd loop streebog_generic; do
    insmod "/lib/modules/$m.ko" || { echo "QNEX_QMEM_VM_TESTS_FAIL insmod $m"; dmesg | tail -20; poweroff -f; }
done
insmod /qnex.ko || { echo "QNEX_QMEM_VM_TESTS_FAIL insmod qnex"; dmesg | tail -20; poweroff -f; }
insmod /qnex_skel.ko || { echo "QNEX_QMEM_VM_TESTS_FAIL insmod qnex_skel"; dmesg | tail -20; poweroff -f; }
insmod /qnex_qmem.ko || { echo "QNEX_QMEM_VM_TESTS_FAIL insmod qnex_qmem"; dmesg | tail -20; poweroff -f; }
ls -l /dev/qnex /dev/qnex_skel /dev/qnex_qmem

# After the hard reset, MARK_OFFSET (extent 3, offset 851968) holds "PHASE3".
dd if=/dev/vda of=/tmp/marker.bin bs=1 count=6 skip=851968 2>/dev/null
if head -c 6 /tmp/marker.bin 2>/dev/null | grep -q "PHASE3"; then
    echo "=== PHASE 2 (after hard reset): lifecycle gate + module cycles ==="
    /test_qmem_kmod_lifecycle || { echo "QNEX_QMEM_VM_TESTS_FAIL at test_qmem_kmod_lifecycle"; dmesg | tail -40; poweroff -f; }

    i=1
    while [ "$i" -le 10 ]; do
        rmmod qnex_qmem || { echo "QNEX_QMEM_VM_TESTS_FAIL rmmod cycle $i"; dmesg | tail -20; poweroff -f; }
        insmod /qnex_qmem.ko || { echo "QNEX_QMEM_VM_TESTS_FAIL insmod cycle $i"; dmesg | tail -20; poweroff -f; }
        i=$((i + 1))
    done
    echo "ok: 10x rmmod/insmod qnex_qmem cycles clean"
else
    echo "=== PHASE 1: QNEXQMEM differential tests (CPU etalon <-> kmod) ==="
    /test_qmem_kmod_diff || { echo "QNEX_QMEM_VM_TESTS_FAIL at test_qmem_kmod_diff"; dmesg | tail -40; poweroff -f; }
    printf 'PHASE3' | dd of=/dev/vda bs=1 seek=851968 conv=notrunc 2>/dev/null
    sync
    echo "QMEM_KMOD_DIFF_PASS — SysRq hard reset"
    echo b > /proc/sysrq-trigger
    sleep 5
    echo "QNEX_QMEM_VM_TESTS_FAIL SysRq reset did not reboot"
    poweroff -f
fi

echo "=== KERNEL DMESG SCAN (sanitizers and kernel errors) ==="
if dmesg | grep -E "BUG:|Oops|WARNING:|Call Trace|general protection|BUG:.*use-after-free|BUG: KASAN|KASAN internal error|UBSAN:|possible circular locking|possible recursive locking|lockdep.*(error|BUG)|Kernel panic"; then
    echo "QNEX_DMESG_FAIL"
else
    echo "QNEX_DMESG_CLEAN"
fi
echo "QNEX_QMEM_VM_TESTS_PASS"
sync
poweroff -f
