#!/usr/bin/env bash
# Runs on ai.lan as sarm. Executes ONE disposable squfs_rw VFS VM definition:
# a single QEMU boot covering phase 1 (RW scenarios, fsync matrix, ENOSPC,
# EIO, degraded), a SysRq hard reset, and phase 2 (persistence verification,
# repeated mount, squfs_ro cross-check, dmesg audit).
# network=none, 2 vCPU, 2 GiB RAM, 64 MiB qcow2, KASAN/UBSAN/lockdep kernel.
# No -no-reboot: the in-guest SysRq 'b' restart is part of the test.
set -euo pipefail
WORK=${WORK:-/mnt/array/qnex/squfs-auto/work-rw-vm}
VM="$WORK/vm"
LOG="$WORK/logs"
mkdir -p "$LOG"

qemu-system-x86_64 --version | head -1 | tee "$LOG/qemu-version.txt"
uname -r | tee -a "$LOG/qemu-version.txt"

echo "=== STAGE RW: squfs_rw VFS trials (network=none, KASAN/UBSAN/lockdep kernel) ==="
rm -f "$VM/data.qcow2"
qemu-img create -f qcow2 "$VM/data.qcow2" 64M >/dev/null
set +e
timeout --signal=TERM --kill-after=5s 600s qemu-system-x86_64 \
    -name squfs-r1r2-rw-disposable \
    -enable-kvm -cpu host -smp 2 -m 2048 \
    -kernel "$VM/vmlinuz" \
    -initrd "$VM/initramfs.cpio.gz" \
    -append "console=ttyS0,115200 rdinit=/init panic_on_warn=1 panic=-1 oops=panic" \
    -drive file="$VM/data.qcow2",if=virtio,format=qcow2,cache=writeback,discard=unmap \
    -nic none \
    -display none -monitor none \
    -serial file:"$LOG/serial.log" \
    -pidfile "$VM/qemu.pid" 2>&1 | tee "$LOG/qemu-stderr.log"
rc=$?
set -e

echo "QEMU-EXIT-RC=$rc" | tee -a "$LOG/qemu-stderr.log"
if [ -f "$VM/qemu.pid" ]; then
    pid=$(cat "$VM/qemu.pid")
    for _ in 1 2 3 4 5; do
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    if kill -0 "$pid" 2>/dev/null; then
        echo "FATAL: QEMU still running after timeout" | tee -a "$LOG/qemu-stderr.log"
        kill -9 "$pid" || true
        exit 1
    fi
fi

echo "=== FULL SERIAL LOG AUDIT (both boots across the SysRq reset) ==="
boots=$(grep -c "=== QNEX RW VM BOOT (squfs_rw" "$LOG/serial.log" || true)
p1=$(grep -c "QNEX_RW_VM_TESTS_FAIL" "$LOG/serial.log" || true)
echo "VM-BOOT-COUNT=$boots (want 2)"
[ "$boots" -eq 2 ]
[ "$p1" -eq 0 ]
grep -q "ok: PHASE1 write path (create/mkdir/cp/fsync/rename/rmdir/hardlink) + canonical refusals" "$LOG/serial.log"
grep -q "ok: PHASE1 namespace tree exact" "$LOG/serial.log"
grep -q "ok: PHASE1 durable files byte-identical" "$LOG/serial.log"
grep -q "ok: PHASE1 streebog256 manifest identical" "$LOG/serial.log"
grep -q "ok: ENOSPC hit after" "$LOG/serial.log"
grep -q "ok: ENOSPC + free-on-rm + rewrite" "$LOG/serial.log"
grep -q "ok: corrupted directory quantum rejected at mount (-EIO)" "$LOG/serial.log"
grep -q "ok: degraded mount (backup superblock) - read-only, EROFS, reads intact" "$LOG/serial.log"
grep -q "ok: PHASE1 clean umount (loop on /dev/vda keeps only written-back data)" "$LOG/serial.log"
grep -q "ok: PHASE2 user-space verify of the post-reset image" "$LOG/serial.log"
grep -q "ok: PHASE2 mount after hard reset - committed state intact" "$LOG/serial.log"
grep -q "ok: PHASE2 fsync matrix (durable kept, un-fsynced data lost, sizes kept)" "$LOG/serial.log"
grep -q "ok: PHASE2 repeated mount consistent" "$LOG/serial.log"
grep -q "ok: PHASE2 squfs_ro cross-check byte-identical" "$LOG/serial.log"
grep -q "squfs_rw: mounted" "$LOG/serial.log"
grep -q "QNEX_DMESG_CLEAN" "$LOG/serial.log"
grep -q "QNEX_RW_VM_TESTS_PASS" "$LOG/serial.log"
grep -q "QEMU-EXIT-RC=0" "$LOG/qemu-stderr.log"

if grep -E "BUG:|Oops|WARNING:|Call Trace|general protection|Kernel panic|QNEX_RW_VM_TESTS_FAIL" "$LOG/serial.log"; then
    echo "FATAL: kernel error or test failure in the RW VM serial log" >&2
    exit 1
fi
echo "FULL-SERIAL-LOG-CLEAN (0 BUG/Oops/WARNING/panic across both boots)"
echo "RUN-RW-VM-OK"
