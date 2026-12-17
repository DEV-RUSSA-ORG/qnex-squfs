#!/usr/bin/env bash
# Runs on ai.lan as sarm. Executes ONE disposable squfs_ro VFS VM definition:
# a single QEMU boot covering phase 1 (build image + mount + full checks),
# a SysRq hard reset, and phase 2 (persistence re-check + corruption rejection).
# network=none, 2 vCPU, 2 GiB RAM, 64 MiB qcow2. No -no-reboot: the in-guest
# SysRq 'b' restart is part of the test.
set -euo pipefail
WORK=${WORK:-/mnt/array/qnex/squfs-auto/work-vfs}
VM="$WORK/vm"
LOG="$WORK/logs"
mkdir -p "$LOG"

qemu-system-x86_64 --version | head -1 | tee "$LOG/qemu-version.txt"
uname -r | tee -a "$LOG/qemu-version.txt"

echo "=== STAGE V: squfs_ro VFS trials (network=none, DEBUG_INFO kernel, no KASAN) ==="
rm -f "$VM/data.qcow2"
qemu-img create -f qcow2 "$VM/data.qcow2" 64M >/dev/null
set +e
timeout --signal=TERM --kill-after=5s 420s qemu-system-x86_64 \
    -name squfs-r1r2-05-vfs-disposable \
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
boots=$(grep -c "=== QNEX VFS VM BOOT (R1-R2-05 squfs_ro" "$LOG/serial.log" || true)
p1=$(grep -c "QNEX_VFS_VM_TESTS_FAIL" "$LOG/serial.log" || true)
echo "VM-BOOT-COUNT=$boots (want 2)"
[ "$boots" -eq 2 ]
[ "$p1" -eq 0 ]
grep -q "ok: PHASE1 all files byte-identical to the source tree" "$LOG/serial.log"
grep -q "ok: PHASE1 streebog256 manifest identical" "$LOG/serial.log"
grep -q "ok: PHASE1 writes refused with EROFS" "$LOG/serial.log"
grep -q "ok: PHASE2 mount after hard reset — all data intact" "$LOG/serial.log"
grep -q "ok: corrupted directory quantum rejected at mount (-EIO)" "$LOG/serial.log"
grep -q "squfs_ro: mounted" "$LOG/serial.log"
grep -q "QNEX_DMESG_CLEAN" "$LOG/serial.log"
grep -q "QNEX_VFS_VM_TESTS_PASS" "$LOG/serial.log"
grep -q "QEMU-EXIT-RC=0" "$LOG/qemu-stderr.log"

if grep -E "BUG:|Oops|WARNING:|Call Trace|general protection|Kernel panic|QNEX_VFS_VM_TESTS_FAIL" "$LOG/serial.log"; then
    echo "FATAL: kernel error or test failure in the VFS VM serial log" >&2
    exit 1
fi
echo "FULL-SERIAL-LOG-CLEAN (0 BUG/Oops/WARNING/panic across both boots)"
echo "RUN-VFS-VM-OK"
