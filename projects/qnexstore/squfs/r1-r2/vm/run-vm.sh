#!/usr/bin/env bash
# Runs on ai.lan as sarm. Boots ONE disposable isolated VM (<=2 vCPU, <=4 GiB RAM, <=20 GiB disk).
# Network: completely disabled (-nic none). No host dirs, no passthrough, no host block devices.
set -euo pipefail
WORK=/mnt/array/qnex/squfs-r1r2-02
VM="$WORK/vm"
LOG="$WORK/logs"
mkdir -p "$LOG"

qemu-system-x86_64 --version | head -1 | tee "$LOG/qemu-version.txt"
uname -r | tee -a "$LOG/qemu-version.txt"

set +e
timeout --signal=TERM --kill-after=5s 180s qemu-system-x86_64 \
    -name squfs-r1r2-02-disposable \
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
# Wait for any process exit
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

grep -q "QNEX_ALL_VM_TESTS_PASS" "$LOG/serial.log"
grep -q "QNEX_DMESG_CLEAN" "$LOG/serial.log"
grep -q "QEMU-EXIT-RC=0" "$LOG/qemu-stderr.log"
echo "RUN-VM-OK"
