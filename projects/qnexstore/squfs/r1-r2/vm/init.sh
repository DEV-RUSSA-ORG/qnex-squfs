#!/bin/sh
# Increment R1-R2-02 disposable VM init (BusyBox PID 1). Runs ONLY inside QEMU on ai.lan.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs -o size=256m tmpfs /tmp

echo "=== QNEX VM BOOT ==="
uname -a
cat /proc/cmdline
echo "=== KERNEL DEBUG CONFIG (compiled) ==="
grep -E "CONFIG_(SLUB_DEBUG|PAGE_POISONING|INIT_ON_ALLOC_DEFAULT_ON|FORTIFY_SOURCE|HARDENED_USERCOPY|DEBUG_LIST|LOCKUP_DETECTOR|DETECT_HUNG_TASK|KASAN|UBSAN|PROVE_LOCKING|DEBUG_LOCK_ALLOC)" /etc/kernel-config || true

for m in virtio virtio_ring virtio_pci_legacy_dev virtio_pci_modern_dev virtio_pci virtio_blk brd loop streebog_generic; do
    insmod "/lib/modules/$m.ko" || { echo "FATAL: insmod $m failed"; poweroff -f; }
done
insmod /qnex.ko || { echo "FATAL: insmod /qnex.ko failed"; dmesg | tail -20; poweroff -f; }
ls -l /dev/qnex /dev/vda /dev/ram0 /dev/loop0

# On second boot after hard reset, skip destructive/init phases and go straight to recovery.
/squfs read /dev/vda --via-qnex --offset 1703936 --len 8192 --out /tmp/marker.bin 2>/dev/null
if head -c 6 /tmp/marker.bin 2>/dev/null | grep -q "PHASE1"; then
    echo "=== QNEX_PHASE2_AFTER_RESET (direct recovery path) ==="
    echo "--- verify BEFORE replay (expect committed_pending=1, ok=true) ---"
    /squfs verify /dev/vda --via-qnex --json || { echo "QNEX_VM_TESTS_FAIL pre-replay verify"; poweroff -f; }
    echo "--- sync (WAL replay via /dev/qnex) ---"
    /squfs sync /dev/vda --via-qnex || { echo "QNEX_VM_TESTS_FAIL sync"; poweroff -f; }
    echo "--- verify AFTER replay (expect committed_pending=0, ok=true) ---"
    /squfs verify /dev/vda --via-qnex --json || { echo "QNEX_VM_TESTS_FAIL post-replay verify"; poweroff -f; }
    /squfs genpattern --seed 4004 --len 8192 --out /tmp/q_new.bin
    /squfs read /dev/vda --via-qnex --offset 663552 --len 8192 --out /tmp/q_got.bin
    if ! cmp /tmp/q_new.bin /tmp/q_got.bin; then
        echo "QNEX_VM_TESTS_FAIL acked quantum lost or mismatched after reset"
        poweroff -f
    fi
    echo "ok: ACKed quantum identical after hard VM reset + WAL replay via /dev/qnex"
    /squfs sync /dev/vda --via-qnex
    echo "=== KERNEL DMESG SCAN ==="
    if dmesg | grep -E "BUG:|Oops|WARNING:|Call Trace|general protection|use-after-free|KASAN|UBSAN"; then
        echo "QNEX_DMESG_FAIL"
    else
        echo "QNEX_DMESG_CLEAN"
    fi
    echo "QNEX_ALL_VM_TESTS_PASS"
    sync
    poweroff -f
fi

echo "=== PHASE A: /dev/qnex contract, ownership, geometry, fault & roundtrip tests ==="
if ! /test_qnex_kernel; then
    echo "QNEX_VM_TESTS_FAIL at test_qnex_kernel"
    dmesg
    poweroff -f
fi

echo "=== PHASE B: loop device SQUFS01 WAL + RO verify via /dev/qnex ==="
dd if=/dev/zero of=/tmp/loop.img bs=1M count=4 2>/dev/null
losetup /dev/loop0 /tmp/loop.img
/squfs kvolinit /dev/loop0 --size 4MiB --label loop-vm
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
echo "ok: 10x rmmod/insmod qnex cycles clean"

echo "=== PHASE D: hard VM reset crash/recovery on /dev/vda ==="
/squfs genpattern --seed 1001 --len 65536 --out /tmp/ext_a.bin
/squfs genpattern --seed 3003 --len 8192 --out /tmp/q_old.bin
/squfs genpattern --seed 4004 --len 8192 --out /tmp/q_new.bin
/squfs write /dev/vda --via-qnex --offset 655360 --file /tmp/ext_a.bin --len 65536
/squfs write /dev/vda --via-qnex --offset 663552 --file /tmp/q_old.bin --len 8192
/squfs genpattern --seed 1 --len 8192 --prefix PHASE1 --out /tmp/phase1.bin
/squfs write /dev/vda --via-qnex --offset 1703936 --file /tmp/phase1.bin --len 8192

echo "Triggering write with crash-at 4 (AfterCommitFlush)..."
/squfs write /dev/vda --via-qnex --offset 663552 --file /tmp/q_new.bin --len 8192 --crash-at 4
rc=$?
if [ "$rc" -ne 1 ]; then
    echo "QNEX_VM_TESTS_FAIL expected crash rc=1, got $rc"
    poweroff -f
fi
echo "QNEX_PHASE1_CRASH_DONE rc=$rc -> issuing immediate SysRq hard reset"
echo b > /proc/sysrq-trigger
sleep 5
echo "QNEX_VM_TESTS_FAIL SysRq reset did not reboot"
poweroff -f
