#!/usr/bin/env bash
# Runs on ai.lan as sarm. Executes ONE disposable VM definition sequentially:
#   Boot S: isolated sanitizer/lockdep positive control (own qcow2, own serial log, no panic_on_warn).
#   Boot M..M+24: main qnex test boot + 24 SysRq hard-reset crash/recovery boots (network=none, 2 vCPU, 2 GiB RAM).
set -euo pipefail
WORK=/mnt/array/qnex/squfs-r1r2-03
VM="$WORK/vm"
LOG="$WORK/logs"
mkdir -p "$LOG"

qemu-system-x86_64 --version | head -1 | tee "$LOG/qemu-version.txt"
uname -r | tee -a "$LOG/qemu-version.txt"

echo "=== STAGE S: isolated KASAN/UBSAN/lockdep positive control (disposable VM, network=none) ==="
rm -f "$VM/selftest.qcow2"
qemu-img create -f qcow2 "$VM/selftest.qcow2" 64M >/dev/null
set +e
timeout --signal=TERM --kill-after=5s 120s qemu-system-x86_64 \
    -name squfs-r1r2-03-selftest \
    -enable-kvm -cpu host -smp 2 -m 2048 \
    -kernel "$VM/vmlinuz" \
    -initrd "$VM/initramfs.cpio.gz" \
    -append "console=ttyS0,115200 rdinit=/init qnex.mode=selftest slub_debug=FZPU page_poison=1 init_on_alloc=1" \
    -drive file="$VM/selftest.qcow2",if=virtio,format=qcow2,cache=writeback,discard=unmap \
    -nic none \
    -display none -monitor none -no-reboot \
    -serial file:"$LOG/selftest-serial.log" \
    -pidfile "$VM/qemu-selftest.pid" 2>&1 | tee "$LOG/qemu-selftest-stderr.log"
src=$?
set -e
echo "QEMU-SELFTEST-EXIT-RC=$src" | tee -a "$LOG/qemu-selftest-stderr.log"
rm -f "$VM/selftest.qcow2"

grep -q "SELFTEST_KASAN_DETECTED=1" "$LOG/selftest-serial.log"
grep -q "SELFTEST_UBSAN_SHIFT_DETECTED=1" "$LOG/selftest-serial.log"
grep -q "SELFTEST_UBSAN_BOUNDS_DETECTED=1" "$LOG/selftest-serial.log"
grep -q "SELFTEST_LOCKDEP_DETECTED=1" "$LOG/selftest-serial.log"
grep -q "QNEX_SELFTEST_ALL_DETECTED" "$LOG/selftest-serial.log"
grep -q "QEMU-SELFTEST-EXIT-RC=0" "$LOG/qemu-selftest-stderr.log"
echo "SELFTEST-STAGE-OK"

echo "=== STAGE M: main qnex regression + 8x3 WAL SysRq hard-reset matrix (network=none) ==="
rm -f "$VM/data.qcow2"
qemu-img create -f qcow2 "$VM/data.qcow2" 64M >/dev/null
set +e
timeout --signal=TERM --kill-after=5s 900s qemu-system-x86_64 \
    -name squfs-r1r2-03-disposable \
    -enable-kvm -cpu host -smp 2 -m 2048 \
    -kernel "$VM/vmlinuz" \
    -initrd "$VM/initramfs.cpio.gz" \
    -append "console=ttyS0,115200 rdinit=/init qnex.mode=main slub_debug=FZPU page_poison=1 init_on_alloc=1 panic_on_warn=1 panic=-1 oops=panic" \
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

echo "=== FULL SERIAL LOG AUDIT (all boots and resets) ==="
boots=$(grep -c "=== QNEX VM BOOT (R1-R2-03 KASAN/UBSAN/lockdep) ===" "$LOG/serial.log" || true)
resets=$(grep -c "CRASH_RESET_NOW fp=" "$LOG/serial.log" || true)
results=$(grep -c "CRASH_CASE_RESULT fp=" "$LOG/serial.log" || true)
echo "VM-BOOT-COUNT=$boots CRASH-RESET-COUNT=$resets RECOVERY-RESULT-COUNT=$results"
[ "$boots" -eq 25 ]
[ "$resets" -eq 24 ]
[ "$results" -eq 24 ]
for fp in 1 2 3 4 5 6 7 8; do
    cnt=$(grep -c "CRASH_CASE_RESULT fp=$fp " "$LOG/serial.log" || true)
    echo "FAULT-POINT-$fp-PASS-COUNT=$cnt"
    [ "$cnt" -eq 3 ]
done

grep -q "ok: 10x rmmod/insmod qnex cycles clean" "$LOG/serial.log"
grep -q "CRASH_MATRIX_8x3_ALL_PASS count=24" "$LOG/serial.log"
grep -q "QNEX_DMESG_CLEAN" "$LOG/serial.log"
grep -q "QNEX_ALL_VM_TESTS_PASS" "$LOG/serial.log"
grep -q "QEMU-EXIT-RC=0" "$LOG/qemu-stderr.log"

if grep -E "BUG:|Oops|WARNING:|Call Trace|general protection|BUG:.*use-after-free|KASAN internal error|UBSAN:|possible circular locking|possible recursive locking|lockdep.*(error|BUG)|QNEX_VM_TESTS_FAIL" "$LOG/serial.log"; then
    echo "FATAL: kernel sanitizer/BUG/Oops/WARNING finding in main VM serial log" >&2
    exit 1
fi
echo "FULL-SERIAL-LOG-CLEAN (0 KASAN/UBSAN/lockdep/BUG/Oops/WARNING across all 25 boots)"
echo "RUN-VM-OK"
