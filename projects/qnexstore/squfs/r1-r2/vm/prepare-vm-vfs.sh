#!/usr/bin/env bash
# Runs on ai.lan as sarm. Prepares the disposable squfs_ro VFS VM (increment
# R1-R2-05, ЭТАП 1.Б): rootfs with the user-space tools, the squfs_vfs_ro
# module built against the VM kernel (vm/kernel-vfs.config fragment) and the
# VFS init. Requires the prebuilt VM kernel from build-kernel.sh.
set -euo pipefail
WORK=${WORK:-/mnt/array/qnex/squfs-auto/work-vfs}
SRC="$WORK/src"
EX="$WORK/debs/extracted"
BUILD="$WORK/build"
ROOTFS="$WORK/rootfs"
VM="$WORK/vm"
TREE="$WORK/ksrc/linux-6.1.176"
KREL=$(cat "$VM/kernelrelease")
IMAGE="localhost/squfs-r1r2-vfs-vm-builder:debian12"

rm -rf "$ROOTFS" "$BUILD"
mkdir -p "$BUILD" "$ROOTFS"/{bin,sbin,proc,sys,dev,tmp,etc,lib/modules,mnt,mnt2} "$VM" "$WORK/logs"
cp "$VM/kernel.config" "$ROOTFS/etc/kernel-config"

for m in virtio virtio_ring virtio_pci_modern_dev virtio_pci_legacy_dev virtio_pci virtio_blk brd loop streebog_generic; do
    cp "$WORK/kmods/$m.ko" "$ROOTFS/lib/modules/"
done
cp "$EX/bin/busybox" "$ROOTFS/bin/busybox"
chmod +x "$ROOTFS/bin/busybox"
for app in sh mount insmod rmmod lsmod losetup dd head grep cat ls cmp sync poweroff dmesg sleep \
           umount find mkdir od awk sed stat wc cp rm touch tr ln; do
    ln -sf busybox "$ROOTFS/bin/$app"
done

podman build -t "$IMAGE" -f "$SRC/vm/Containerfile.vm" "$SRC/vm"

podman run --rm --network=none --cpus=4 --memory=8g -v "$WORK:/work:Z" -w /work/src "$IMAGE" bash -c "
    set -euo pipefail
    echo '=== BUILD USER-SPACE (Debian 12 g++ 12.2.0) ==='
    make -j4 all
    echo '=== BUILD KMOD AGAINST CUSTOM VM KERNEL $KREL ==='
    make -C kmod KDIR=/work/ksrc/linux-6.1.176 CC=gcc-12 HOSTCC=gcc-12
    if grep -q 'undefined!' kmod/.*.cmd 2>/dev/null; then
        echo 'FATAL: undefined symbols in module build' >&2
        exit 1
    fi
    cp kmod/squfs_vfs_ro.ko /work/build/
    cp build/squfs build/test_vfs_extentmap build/test_vfs_hash build/test_vfs_statfs /work/build/
    {
        echo 'QEMU version: recorded on ai.lan host in logs/qemu-version.txt'
        g++ --version | head -1
        dpkg-query -W libgcrypt20-dev gcc-12 make
        echo \"VM kernel: $KREL (Debian linux-source-6.1 6.1.176-1 + vm/kernel-vfs.config: DEBUG_INFO, no KASAN)\"
        echo '--- /work/build/squfs_vfs_ro.ko ---'
        strings /work/build/squfs_vfs_ro.ko | grep -E '^vermagic=|^description=' || true
        echo '--- modversions check ---'
        modprobe --dump-modversions /work/build/squfs_vfs_ro.ko | head -5 || true
    } > /work/build/versions.txt
"

cp "$BUILD/squfs" "$BUILD/test_vfs_extentmap" "$BUILD/test_vfs_hash" "$BUILD/test_vfs_statfs" \
   "$BUILD/squfs_vfs_ro.ko" "$ROOTFS/"
ln -sf squfs "$ROOTFS/squfs-probe"
ln -sf squfs "$ROOTFS/squfs-verify"
cp "$SRC/vm/init-vfs.sh" "$ROOTFS/init"
chmod +x "$ROOTFS/init"

podman run --rm --network=none --cpus=4 --memory=8g -v "$WORK:/work:Z" "$IMAGE" bash -c '
    set -euo pipefail
    for b in /work/rootfs/squfs /work/rootfs/test_vfs_extentmap /work/rootfs/test_vfs_hash /work/rootfs/test_vfs_statfs; do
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

rm -f "$VM/data.qcow2"
qemu-img create -f qcow2 "$VM/data.qcow2" 64M
qemu-img info "$VM/data.qcow2"
echo "PREPARE-VM-VFS-OK"
