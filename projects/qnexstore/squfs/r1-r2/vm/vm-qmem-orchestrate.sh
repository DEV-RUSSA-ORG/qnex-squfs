#!/usr/bin/env bash
# QMEM kmod wave orchestrator. Runs from devpc000. Stages source to ai.lan
# workspace /mnt/array/qnex/squfs-auto/work-qmem-vm, builds the offline
# KASAN/UBSAN/lockdep VM kernel via vm/build-kernel.sh (kernel-debug.config),
# prepares and runs the disposable /dev/qnex_qmem VM (2 boots, SysRq hard
# reset between phases), exports logs, then deletes the workspace, kernel
# cache and temporary container images on ai.lan (host stays untouched).
set -euo pipefail
cd "$(dirname "$0")/.."
WORK=/mnt/array/qnex/squfs-auto/work-qmem-vm
KCACHE=/mnt/array/qnex/squfs-auto/work-qmem-kcache
KEEP_KERNEL_CACHE=${KEEP_KERNEL_CACHE:-0}
LOCAL_LOG=build/vm-logs/qmem
mkdir -p "$LOCAL_LOG"

echo "=== [1/5] Stage source on ai.lan (no host directory sharing with VM) ==="
ssh -o BatchMode=yes ai.lan "mkdir -p '$WORK/src'"
tar --exclude=./build --exclude=./kmod/*.o --exclude=./kmod/*.ko --exclude=./kmod/*.mod* \
    --exclude=./kmod/.*.cmd --exclude=./kmod/Module.symvers --exclude=./kmod/modules.order \
    --exclude=./vm/selftest/*.o --exclude=./vm/selftest/*.ko --exclude=./vm/selftest/*.mod* \
    --exclude=./vm/selftest/.*.cmd --exclude=./vm/selftest/Module.symvers --exclude=./vm/selftest/modules.order \
    -cf - . | ssh -o BatchMode=yes ai.lan "tar -xf - -C '$WORK/src'"

echo "=== [2/5] Fetch verified debs + build offline KASAN/UBSAN/lockdep kernel + prepare initramfs on ai.lan ==="
ssh -o BatchMode=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=40 ai.lan "
    set -euo pipefail
    chmod +x '$WORK/src/vm/'*.sh
    if [ '$KEEP_KERNEL_CACHE' = '1' ] && [ -f '$KCACHE/vm/vmlinuz' ] && [ ! -f '$WORK/vm/vmlinuz' ]; then
        echo 'Restoring kernel build cache (development iteration only)'
        mkdir -p '$WORK/vm' '$WORK/logs'
        cp -a '$KCACHE/ksrc' '$KCACHE/kmods' '$WORK/'
        cp -a '$KCACHE/vm/.' '$WORK/vm/'
        cp -a '$KCACHE/logs/.' '$WORK/logs/'
    fi
    if [ ! -f '$WORK/vm/vmlinuz' ] || [ ! -f '$WORK/debs/extracted/bin/busybox' ]; then
        podman build -t localhost/squfs-qmem-kernel-builder:debian12 -f '$WORK/src/vm/Containerfile.kernel' '$WORK/src/vm'
        if [ ! -f '$WORK/ksrc/pool/linux-source-6.1_6.1.176-1_all.deb' ]; then
            podman run --rm --cpus=4 --memory=8g -v '$WORK:/work:Z' -e WORK=/work \
                localhost/squfs-qmem-kernel-builder:debian12 bash /work/src/vm/fetch-kernel-src.sh
        fi
        if [ ! -f '$WORK/debs/extracted/bin/busybox' ]; then
            podman run --rm --cpus=4 --memory=8g -v '$WORK:/work:Z' -e WORK=/work \
                localhost/squfs-qmem-kernel-builder:debian12 bash /work/src/vm/fetch-debs.sh
        fi
        if [ ! -f '$WORK/vm/vmlinuz' ]; then
            podman run --rm --network=none --cpus=4 --memory=8g -v '$WORK:/work:Z' -e WORK=/work \
                -e KCFG=/work/src/vm/kernel-debug.config -e KJOBS=4 \
                localhost/squfs-qmem-kernel-builder:debian12 bash /work/src/vm/build-kernel.sh
        fi
    fi
    WORK='$WORK' '$WORK/src/vm/vm-qmem-prepare.sh'
" 2>&1 | tee "$LOCAL_LOG/prepare.log"

echo "=== [3/5] Execute disposable isolated QEMU VM (network=none, 2 vCPU, 2 GiB RAM, 64 MiB qcow2) ==="
set +e
ssh -o BatchMode=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=40 ai.lan "WORK='$WORK' '$WORK/src/vm/vm-qmem-run.sh'" 2>&1 | tee "$LOCAL_LOG/run.log"
RUN_RC=${PIPESTATUS[0]}
set -e

echo "=== [4/5] Export VM and kernel build logs to devpc000 ==="
scp -q -o BatchMode=yes "ai.lan:$WORK/logs/*" "$LOCAL_LOG/" || true
scp -q -o BatchMode=yes "ai.lan:$WORK/build/versions.txt" "$LOCAL_LOG/" || true
[ ! -f "$LOCAL_LOG/serial.log" ] || cp "$LOCAL_LOG/serial.log" build/vm-serial-qmem.log

echo "=== [5/5] Cleanup disposable VM, workspace, kernel cache and temp container images on ai.lan ==="
ssh -o BatchMode=yes ai.lan "
    set -euo pipefail
    for pf in '$WORK/vm/qemu.pid'; do
        if [ -f \"\$pf\" ]; then
            pid=\$(cat \"\$pf\")
            if kill -0 \"\$pid\" 2>/dev/null; then
                echo 'ERROR: VM still alive, refusing to remove active workspace' >&2
                exit 1
            fi
        fi
    done
    if pgrep -f '^qemu-system-x86_64 .*squfs-qmem-' >/dev/null; then
        echo 'ERROR: disposable QEMU process still running' >&2
        exit 1
    fi
    if [ '$KEEP_KERNEL_CACHE' = '1' ] && [ -f '$WORK/vm/vmlinuz' ]; then
        rm -rf '$KCACHE'
        mkdir -p '$KCACHE/vm' '$KCACHE/logs'
        cp -a '$WORK/ksrc' '$WORK/kmods' '$KCACHE/'
        cp -a '$WORK/vm/vmlinuz' '$WORK/vm/kernel.config' '$WORK/vm/System.map' '$WORK/vm/Module.symvers' '$WORK/vm/kernelrelease' '$KCACHE/vm/'
        cp -a '$WORK/logs/kernel-'* '$KCACHE/logs/'
    else
        rm -rf '$KCACHE'
        podman rmi -f localhost/squfs-qmem-kernel-builder:debian12 >/dev/null 2>&1 || true
    fi
    rm -rf '$WORK'
    test ! -e '$WORK'
    podman rmi -f localhost/squfs-qmem-vm-builder:debian12 >/dev/null 2>&1 || true
    echo 'HOST-KERNEL:' \$(uname -r)
    if [ -e /dev/qnex ] || [ -e /dev/qnex_qmem ] || lsmod | grep -q '^qnex'; then
        echo 'ERROR: host /dev/qnex* or qnex module present' >&2
        exit 1
    fi
    if [ '$KEEP_KERNEL_CACHE' = '1' ]; then
        echo 'QMEM-VM-OVERLAY-AND-VM-CONTAINER-DELETED: $WORK removed (dev kernel cache kept at $KCACHE); host kernel/devices untouched'
    else
        echo 'QMEM-VM-OVERLAY-KERNEL-TREE-CACHE-AND-CONTAINERS-DELETED: $WORK and $KCACHE removed; host kernel/devices untouched'
    fi
" 2>&1 | tee "$LOCAL_LOG/cleanup.log"

if [ "$RUN_RC" -ne 0 ]; then
    echo "QMEM VM orchestration failed with rc=$RUN_RC" >&2
    exit "$RUN_RC"
fi
echo "ORCHESTRATE-QMEM-OK"
