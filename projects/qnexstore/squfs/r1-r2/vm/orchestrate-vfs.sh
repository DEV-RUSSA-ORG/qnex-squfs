#!/usr/bin/env bash
# Increment R1-R2-05 (ЭТАП 1.Б): runs from devpc000. Stages source to ai.lan
# workspace /mnt/array/qnex/squfs-auto/work-vfs, builds the DEBUG_INFO VM kernel
# (no KASAN — that build belongs to the integrator wave), prepares and runs the
# disposable squfs_ro VFS VM, exports logs, then deletes the workspace.
set -euo pipefail
cd "$(dirname "$0")/.."
WORK=/mnt/array/qnex/squfs-auto/work-vfs
KCACHE=/mnt/array/qnex/squfs-auto/work-vfs-kcache
KEEP_KERNEL_CACHE=${KEEP_KERNEL_CACHE:-0}
LOCAL_LOG=build/vm-logs
mkdir -p "$LOCAL_LOG"

echo "=== [1/5] Stage source on ai.lan (no host directory sharing with VM) ==="
ssh -o BatchMode=yes ai.lan "mkdir -p '$WORK/src'"
tar --exclude=./build --exclude=./kmod/*.o --exclude=./kmod/*.ko --exclude=./kmod/*.mod* \
    --exclude=./kmod/.*.cmd --exclude=./kmod/Module.symvers --exclude=./kmod/modules.order \
    --exclude=./vm/selftest/*.o --exclude=./vm/selftest/*.ko --exclude=./vm/selftest/*.mod* \
    --exclude=./vm/selftest/.*.cmd --exclude=./vm/selftest/Module.symvers --exclude=./vm/selftest/modules.order \
    -cf - . | ssh -o BatchMode=yes ai.lan "tar -xf - -C '$WORK/src'"

echo "=== [2/5] Fetch verified debs + build offline DEBUG_INFO kernel + prepare initramfs on ai.lan ==="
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
        podman build -t localhost/squfs-r1r2-vfs-kernel-builder:debian12 -f '$WORK/src/vm/Containerfile.kernel' '$WORK/src/vm'
        if [ ! -f '$WORK/ksrc/pool/linux-source-6.1_6.1.176-1_all.deb' ]; then
            podman run --rm --cpus=4 --memory=8g -v '$WORK:/work:Z' -e WORK=/work \
                localhost/squfs-r1r2-vfs-kernel-builder:debian12 bash /work/src/vm/fetch-kernel-src.sh
        fi
        if [ ! -f '$WORK/debs/extracted/bin/busybox' ]; then
            podman run --rm --cpus=4 --memory=8g -v '$WORK:/work:Z' -e WORK=/work \
                localhost/squfs-r1r2-vfs-kernel-builder:debian12 bash /work/src/vm/fetch-debs.sh
        fi
        if [ ! -f '$WORK/vm/vmlinuz' ]; then
            podman run --rm --network=none --cpus=4 --memory=8g -v '$WORK:/work:Z' -e WORK=/work \
                -e KCFG=/work/src/vm/kernel-vfs.config -e KJOBS=4 \
                localhost/squfs-r1r2-vfs-kernel-builder:debian12 bash /work/src/vm/build-kernel.sh
        fi
    fi
    WORK='$WORK' '$WORK/src/vm/prepare-vm-vfs.sh'
" 2>&1 | tee "$LOCAL_LOG/prepare.log"

echo "=== [3/5] Execute disposable isolated QEMU VM (network=none, 2 vCPU, 2 GiB RAM, 64 MiB qcow2) ==="
set +e
ssh -o BatchMode=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=40 ai.lan "WORK='$WORK' '$WORK/src/vm/run-vfs-vm.sh'" 2>&1 | tee "$LOCAL_LOG/run.log"
RUN_RC=${PIPESTATUS[0]}
set -e

echo "=== [4/5] Export VM and kernel build logs to devpc000 ==="
scp -q -o BatchMode=yes "ai.lan:$WORK/logs/*" "$LOCAL_LOG/" || true
scp -q -o BatchMode=yes "ai.lan:$WORK/build/versions.txt" "$LOCAL_LOG/" || true
[ ! -f "$LOCAL_LOG/serial.log" ] || cp "$LOCAL_LOG/serial.log" build/vm-serial-vfs.log

echo "=== [5/5] Cleanup disposable VM, workspace and temp container images on ai.lan ==="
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
    if pgrep -f '^qemu-system-x86_64 .*squfs-r1r2-05-vfs-' >/dev/null; then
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
        podman rmi -f localhost/squfs-r1r2-vfs-kernel-builder:debian12 >/dev/null 2>&1 || true
    fi
    rm -rf '$WORK'
    test ! -e '$WORK'
    podman rmi -f localhost/squfs-r1r2-vfs-vm-builder:debian12 >/dev/null 2>&1 || true
    echo 'HOST-KERNEL:' \$(uname -r)
    if [ -e /dev/qnex ] || lsmod | grep -q '^qnex'; then
        echo 'ERROR: host /dev/qnex or qnex module present' >&2
        exit 1
    fi
    if [ '$KEEP_KERNEL_CACHE' = '1' ]; then
        echo 'VM-OVERLAY-AND-VM-CONTAINER-DELETED: $WORK removed (dev kernel cache kept at $KCACHE); host kernel/devices untouched'
    else
        echo 'VM-OVERLAY-KERNEL-TREE-CACHE-AND-CONTAINERS-DELETED: $WORK and $KCACHE removed; host kernel/devices untouched'
    fi
" 2>&1 | tee "$LOCAL_LOG/cleanup.log"

if [ "$RUN_RC" -ne 0 ]; then
    echo "VFS VM orchestration failed with rc=$RUN_RC" >&2
    exit "$RUN_RC"
fi
echo "ORCHESTRATE-VFS-OK"
