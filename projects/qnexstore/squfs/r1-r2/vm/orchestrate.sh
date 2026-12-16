#!/usr/bin/env bash
# Runs on devpc000. Transfers source to ai.lan, runs the disposable VM, exports logs, deletes VM workspace.
set -euo pipefail
cd "$(dirname "$0")/.."
WORK=/mnt/array/qnex/squfs-r1r2-02
LOCAL_LOG=build/vm-logs
mkdir -p "$LOCAL_LOG"

echo "=== [1/5] Stage source on ai.lan (no host directory sharing with VM) ==="
ssh -o BatchMode=yes ai.lan "mkdir -p '$WORK/src'"
tar --exclude=./build --exclude=./kmod/*.o --exclude=./kmod/*.ko --exclude=./kmod/*.mod* \
    --exclude=./kmod/.*.cmd --exclude=./kmod/Module.symvers --exclude=./kmod/modules.order \
    -cf - . | ssh -o BatchMode=yes ai.lan "tar -xf - -C '$WORK/src'"

echo "=== [2/5] Fetch kernel debs, prepare VM kernel, initramfs, module and qcow2 on ai.lan ==="
ssh -o BatchMode=yes ai.lan "chmod +x '$WORK/src/vm/'*.sh && '$WORK/src/vm/fetch-debs.sh' && '$WORK/src/vm/prepare-vm.sh'" 2>&1 | tee "$LOCAL_LOG/prepare.log"

echo "=== [3/5] Execute ONE disposable isolated QEMU VM (network=none, 2 vCPU, 2 GiB RAM) ==="
set +e
ssh -o BatchMode=yes ai.lan "'$WORK/src/vm/run-vm.sh'" 2>&1 | tee "$LOCAL_LOG/run.log"
RUN_RC=${PIPESTATUS[0]}
set -e

echo "=== [4/5] Export VM logs to devpc000 ==="
scp -q -o BatchMode=yes "ai.lan:$WORK/logs/*" "ai.lan:$WORK/build/versions.txt" "$LOCAL_LOG/"
cp "$LOCAL_LOG/serial.log" build/vm-serial.log

echo "=== [5/5] Cleanup disposable VM and temporary overlay/qcow2 on ai.lan ==="
ssh -o BatchMode=yes ai.lan "
    set -euo pipefail
    if [ -f '$WORK/vm/qemu.pid' ]; then
        pid=\$(cat '$WORK/vm/qemu.pid')
        if kill -0 \"\$pid\" 2>/dev/null; then
            echo 'ERROR: VM still alive, refusing to remove active workspace' >&2
            exit 1
        fi
    fi
    if pgrep -f '^qemu-system-x86_64 .*squfs-r1r2-02-disposable' >/dev/null; then
        echo 'ERROR: disposable QEMU process still running' >&2
        exit 1
    fi
    rm -rf '$WORK'
    test ! -e '$WORK'
    echo 'VM-AND-OVERLAY-DELETED: $WORK removed; host kernel/devices untouched'
" 2>&1 | tee "$LOCAL_LOG/cleanup.log"

if [ "$RUN_RC" -ne 0 ]; then
    echo "VM orchestration failed with rc=$RUN_RC" >&2
    exit "$RUN_RC"
fi
echo "ORCHESTRATE-02-OK"
