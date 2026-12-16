#!/usr/bin/env bash
# Runs on ai.lan as sarm. Prepares an isolated disposable VM using the custom KASAN/UBSAN/lockdep kernel.
set -euo pipefail
WORK=/mnt/array/qnex/squfs-r1r2-03
SRC="$WORK/src"
EX="$WORK/debs/extracted"
BUILD="$WORK/build"
ROOTFS="$WORK/rootfs"
VM="$WORK/vm"
TREE="$WORK/ksrc/linux-6.1.176"
KREL=$(cat "$VM/kernelrelease")

rm -rf "$ROOTFS" "$BUILD"
mkdir -p "$BUILD" "$ROOTFS"/{bin,sbin,proc,sys,dev,tmp,etc,lib/modules} "$VM" "$WORK/logs"
cp "$VM/kernel.config" "$ROOTFS/etc/kernel-config"
cp "$WORK/logs/kernel-config-6.1.176-qnex-kasan" "$WORK/logs/kernel-config.used"

for m in virtio virtio_ring virtio_pci_modern_dev virtio_pci_legacy_dev virtio_pci virtio_blk brd loop streebog_generic; do
    cp "$WORK/kmods/$m.ko" "$ROOTFS/lib/modules/"
done
cp "$EX/bin/busybox" "$ROOTFS/bin/busybox"
chmod +x "$ROOTFS/bin/busybox"
for app in sh mount insmod rmmod lsmod losetup dd head grep cat ls cmp sync poweroff dmesg sleep; do
    ln -sf busybox "$ROOTFS/bin/$app"
done

IMAGE="localhost/squfs-r1r2-vm-builder:debian12"
podman build -t "$IMAGE" -f "$SRC/vm/Containerfile.vm" "$SRC/vm"

podman run --rm --network=none --cpus=4 --memory=8g -v "$WORK:/work:Z" -w /work/src "$IMAGE" bash -c "
    set -euo pipefail
    echo '=== BUILD USER-SPACE (Debian 12 g++ 12.2.0) ==='
    make -j4 all
    echo '=== BUILD KMOD AGAINST CUSTOM VM KERNEL $KREL ==='
    make -C kmod KDIR=/work/ksrc/linux-6.1.176 CC=gcc-12 HOSTCC=gcc-12
    make -C vm/selftest KDIR=/work/ksrc/linux-6.1.176 CC=gcc-12 HOSTCC=gcc-12
    if grep -q 'undefined!' kmod/.qnex.ko.cmd vm/selftest/.*.cmd 2>/dev/null; then
        echo 'FATAL: undefined symbols in module build' >&2
        exit 1
    fi
    cp kmod/qnex.ko kmod/qnex_skel.ko vm/selftest/qnex_debug_selftest.ko /work/build/
    cp build/squfs build/test_qnex_kernel build/test_wal_vm /work/build/
    {
        echo 'QEMU version: recorded on ai.lan host in logs/qemu-version.txt'
        g++ --version | head -1
        dpkg-query -W libgcrypt20-dev gcc-12 make
        echo \"VM kernel: $KREL (Debian linux-source-6.1 6.1.176-1 + vm/kernel-debug.config)\"
        for ko in /work/build/qnex.ko /work/build/qnex_debug_selftest.ko; do
            echo \"--- \$ko ---\"
            strings \"\$ko\" | grep -E '^vermagic=|^description=' || true
        done
        echo '--- modversions check ---'
        modprobe --dump-modversions /work/build/qnex.ko | head -5 || true
    } > /work/build/versions.txt
"

cp "$BUILD/squfs" "$BUILD/test_qnex_kernel" "$BUILD/test_wal_vm" "$BUILD/qnex.ko" "$BUILD/qnex_debug_selftest.ko" "$ROOTFS/"
ln -sf squfs "$ROOTFS/squfs-probe"
ln -sf squfs "$ROOTFS/squfs-verify"
cp "$SRC/vm/init.sh" "$ROOTFS/init"
cp "$SRC/vm/init-selftest.sh" "$ROOTFS/init-selftest.sh"
chmod +x "$ROOTFS/init" "$ROOTFS/init-selftest.sh" "$ROOTFS/squfs" "$ROOTFS/test_qnex_kernel" "$ROOTFS/test_wal_vm"

podman run --rm --network=none --cpus=4 --memory=8g -v "$WORK:/work:Z" "$IMAGE" bash -c '
    set -euo pipefail
    for b in /work/rootfs/squfs /work/rootfs/test_qnex_kernel /work/rootfs/test_wal_vm; do
        for lib in $(ldd "$b" | awk "/=> \// {print \$3}"); do
            dest="/work/rootfs${lib}"
            mkdir -p "$(dirname "$dest")"
            cp -L "$lib" "$dest"
        done
        ldso=$(ldd "$b" | awk "/ld-linux/ {print \$1}")
        mkdir -p "/work/rootfs$(dirname "$ldso")"
        cp -L "$ldso" "/work/rootfs$ldso"
    done
'

(cd "$ROOTFS" && find . | cpio -o -H newc --quiet | gzip -9 > "$VM/initramfs.cpio.gz")

rm -f "$VM/data.qcow2" "$VM/selftest.qcow2"
qemu-img create -f qcow2 "$VM/selftest.qcow2" 64M
qemu-img create -f qcow2 "$VM/data.qcow2" 64M
qemu-img info "$VM/data.qcow2"
echo "PREPARE-VM-OK"
