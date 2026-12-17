#!/usr/bin/env bash
# Runs on ai.lan as sarm (QMEM kmod wave). Executes ONE disposable
# /dev/qnex_qmem VM definition: a single QEMU boot covering phase 1
# (differential tests), a SysRq hard reset, and phase 2 (lifecycle gate +
# module cycles). network=none, 2 vCPU, 2 GiB RAM, 64 MiB qcow2, KASAN
# kernel with panic_on_warn. No -no-reboot: the in-guest SysRq 'b' restart
# between phases is part of the test.
set -euo pipefail
WORK=/mnt/array/qnex/squfs-auto/work-qmem-vm
VM="$WORK/vm"
LOG="$WORK/logs"
mkdir -p "$LOG"

qemu-system-x86_64 --version | head -1 | tee "$LOG/qemu-version.txt"
uname -r | tee -a "$LOG/qemu-version.txt"

echo "=== STAGE Q: qnex_qmem trials (network=none, KASAN/UBSAN/lockdep kernel) ==="
rm -f "$VM/data.qcow2"
qemu-img create -f qcow2 "$VM/data.qcow2" 64M >/dev/null
set +e
timeout --signal=TERM --kill-after=5s 600s qemu-system-x86_64 \
    -name squfs-qmem-disposable \
    -enable-kvm -cpu host -smp 2 -m 2048 \
    -kernel "$VM/vmlinuz" \
    -initrd "$VM/initramfs.cpio.gz" \
    -append "console=ttyS0,115200 rdinit=/init slub_debug=FZPU page_poison=1 init_on_alloc=1 panic_on_warn=1 panic=-1 oops=panic" \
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
boots=$(grep -c "=== QNEX QMEM VM BOOT (squfs-autonomous-qmemkmod" "$LOG/serial.log" || true)
fails=$(grep -c "QNEX_QMEM_VM_TESTS_FAIL" "$LOG/serial.log" || true)
echo "VM-BOOT-COUNT=$boots (want 2) TEST-FAIL-MARKERS=$fails (want 0)"
[ "$boots" -eq 2 ]
[ "$fails" -eq 0 ]
grep -q "QMEM_KMOD_DIFF_PASS" "$LOG/serial.log"
grep -q "QMEM_KMOD_LIFECYCLE_PASS" "$LOG/serial.log"
grep -q "ok: 10x rmmod/insmod qnex_qmem cycles clean" "$LOG/serial.log"
grep -q "QNEX_DMESG_CLEAN" "$LOG/serial.log"
grep -q "QNEX_QMEM_VM_TESTS_PASS" "$LOG/serial.log"
grep -q "QEMU-EXIT-RC=0" "$LOG/qemu-stderr.log"

if grep -E "BUG:|Oops|WARNING:|Call Trace|general protection|Kernel panic|BUG: KASAN|KASAN internal error|UBSAN:|possible circular locking|possible recursive locking|lockdep.*(error|BUG)|QNEX_QMEM_VM_TESTS_FAIL" "$LOG/serial.log"; then
    echo "FATAL: kernel sanitizer/BUG/Oops/WARNING finding in the QMEM VM serial log" >&2
    exit 1
fi
echo "FULL-SERIAL-LOG-CLEAN (0 KASAN/UBSAN/lockdep/BUG/Oops/WARNING across both boots)"
echo "RUN-QMEM-VM-OK"
