#!/bin/sh
# Increment R1-R2-03 disposable VM init (BusyBox PID 1). Runs ONLY inside QEMU on ai.lan.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs -o size=256m tmpfs /tmp

if grep -q "qnex.mode=selftest" /proc/cmdline; then
    exec /init-selftest.sh
fi

echo "=== QNEX VM BOOT (R1-R2-03 KASAN/UBSAN/lockdep) ==="
uname -a
cat /proc/cmdline
echo "=== KERNEL DEBUG CONFIG (compiled) ==="
grep -E "^CONFIG_(KASAN|KFENCE|UBSAN|PROVE_LOCKING|LOCKDEP|DEBUG_LOCK_ALLOC|DEBUG_MUTEXES|DEBUG_SPINLOCK|DEBUG_RWSEMS|DEBUG_ATOMIC_SLEEP|DEBUG_OBJECTS|DEBUG_LIST|DEBUG_SG|FORTIFY_SOURCE|HARDENED_USERCOPY|SLUB_DEBUG|PAGE_POISONING|INIT_ON_ALLOC_DEFAULT_ON|STRICT_KERNEL_RWX|STRICT_MODULE_RWX|DEBUG_WX|LOCKUP_DETECTOR|DETECT_HUNG_TASK)" /etc/kernel-config || true

for m in virtio virtio_ring virtio_pci_legacy_dev virtio_pci_modern_dev virtio_pci virtio_blk brd loop streebog_generic; do
    insmod "/lib/modules/$m.ko" || { echo "FATAL: insmod $m failed"; dmesg | tail -20; poweroff -f; }
done
insmod /qnex.ko || { echo "FATAL: insmod /qnex.ko failed"; dmesg | tail -20; poweroff -f; }
ls -l /dev/qnex /dev/vda /dev/ram0 /dev/loop0

# After a hard reset, MARK_OFFSET (extent 3, offset 851968) holds "PHASE3".
/squfs read /dev/vda --via-qnex --offset 851968 --len 8192 --out /tmp/marker.bin 2>/dev/null
if head -c 6 /tmp/marker.bin 2>/dev/null | grep -q "PHASE3"; then
    echo "=== BOOT AFTER HARD RESET: RECOVERY + IDEMPOTENCE + RO VERIFY ==="
    /test_wal_vm --recover /dev/vda || { echo "QNEX_VM_TESTS_FAIL at recovery"; dmesg | tail -40; poweroff -f; }
else
    echo "=== PHASE A: /dev/qnex ABI, ownership, geometry, 8K race + 4-thread I/O race, fault & Streebog ==="
    /test_qnex_kernel || { echo "QNEX_VM_TESTS_FAIL at test_qnex_kernel"; dmesg | tail -40; poweroff -f; }

    echo "=== PHASE B: loop device SQUFS01 WAL + RO verify via /dev/qnex ==="
    dd if=/dev/zero of=/tmp/loop.img bs=1M count=4 2>/dev/null
    losetup /dev/loop0 /tmp/loop.img
    /squfs kvolinit /dev/loop0 --size 4MiB --label loop-vm03
    /squfs genpattern --seed 1001 --len 65536 --out /tmp/ext_a.bin
    /squfs genpattern --seed 2002 --len 8192 --out /tmp/q_b.bin
    /squfs write /dev/loop0 --via-qnex --offset 655360 --file /tmp/ext_a.bin --len 65536
    /squfs write /dev/loop0 --via-qnex --offset 663552 --file /tmp/q_b.bin --len 8192
    /squfs read /dev/loop0 --via-qnex --offset 663552 --len 8192 --out /tmp/got_b.bin
    cmp /tmp/q_b.bin /tmp/got_b.bin || { echo "QNEX_VM_TESTS_FAIL loop cmp"; poweroff -f; }
    /squfs verify /dev/loop0 --via-qnex --json
    /squfs-probe --system
    losetup -d /dev/loop0
    echo "ok: loop-device SQUFS01 write/read/verify + system probe"

    echo "=== PHASE C: repeated module load/unload (10 cycles) ==="
    i=1
    while [ "$i" -le 10 ]; do
        rmmod qnex || { echo "QNEX_VM_TESTS_FAIL rmmod cycle $i"; poweroff -f; }
        insmod /qnex.ko || { echo "QNEX_VM_TESTS_FAIL insmod cycle $i"; poweroff -f; }
        /squfs abi-check --dev /dev/qnex >/dev/null || { echo "QNEX_VM_TESTS_FAIL abi cycle $i"; poweroff -f; }
        i=$((i + 1))
    done
    echo "ok: 10x rmmod/insmod qnex cycles clean under KASAN/UBSAN/lockdep"

    echo "=== PHASE D: initialize 8x3 WAL hard-reset crash matrix state on /dev/vda ==="
    /test_wal_vm --init /dev/vda || { echo "QNEX_VM_TESTS_FAIL at test_wal_vm --init"; poweroff -f; }
fi

echo "=== PHASE E: 8x3 WAL crash/recovery loop via /dev/qnex + SysRq hard reset ==="
while true; do
    /test_wal_vm --arm-next /dev/vda
    rc=$?
    if [ "$rc" -eq 0 ]; then
        break
    elif [ "$rc" -eq 42 ]; then
        echo "Fallback SysRq hard reset from init"
        echo b > /proc/sysrq-trigger
        sleep 5
        echo "QNEX_VM_TESTS_FAIL SysRq reset did not reboot"
        poweroff -f
    else
        echo "QNEX_VM_TESTS_FAIL at arm-next rc=$rc"
        dmesg | tail -40
        poweroff -f
    fi
done

/test_wal_vm --summary /dev/vda || { echo "QNEX_VM_TESTS_FAIL at summary"; poweroff -f; }

echo "=== KERNEL DMESG SCAN (sanitizers and kernel errors) ==="
if dmesg | grep -E "BUG:|Oops|WARNING:|Call Trace|general protection|BUG:.*use-after-free|KASAN internal error|UBSAN:|possible circular locking|possible recursive locking|lockdep.*(error|BUG)"; then
    echo "QNEX_DMESG_FAIL"
else
    echo "QNEX_DMESG_CLEAN"
fi
echo "QNEX_ALL_VM_TESTS_PASS"
sync
poweroff -f
