#!/usr/bin/env bash
# Runs on ai.lan as sarm. Prepares an isolated disposable VM without touching host packages or /boot.
set -euo pipefail
WORK=/mnt/array/qnex/squfs-r1r2-02
SRC="$WORK/src"
EX="$WORK/debs/extracted"
BUILD="$WORK/build"
ROOTFS="$WORK/rootfs"
VM="$WORK/vm"

rm -rf "$ROOTFS" "$VM"
mkdir -p "$BUILD" "$ROOTFS"/{bin,sbin,proc,sys,dev,tmp,etc,lib/modules} "$VM"
cp "$EX/boot/vmlinuz-6.1.0-50-amd64" "$VM/vmlinuz"
cp "$EX/boot/config-6.1.0-50-amd64" "$ROOTFS/etc/kernel-config"

for f in virtio/virtio.ko virtio/virtio_ring.ko \
         virtio/virtio_pci_legacy_dev.ko virtio/virtio_pci_modern_dev.ko virtio/virtio_pci.ko \
         block/virtio_blk.ko block/brd.ko block/loop.ko; do
    cp "$EX/lib/modules/6.1.0-50-amd64/kernel/drivers/$f" "$ROOTFS/lib/modules/"
done
cp "$EX/lib/modules/6.1.0-50-amd64/kernel/crypto/streebog_generic.ko" "$ROOTFS/lib/modules/"
cp "$EX/bin/busybox" "$ROOTFS/bin/busybox"
chmod +x "$ROOTFS/bin/busybox"
for app in sh mount insmod rmmod lsmod losetup dd head grep cat ls cmp sync poweroff dmesg sleep; do
    ln -sf busybox "$ROOTFS/bin/$app"
done

IMAGE="localhost/squfs-r1r2-builder:debian12"
podman image exists "$IMAGE" || podman build -t "$IMAGE" -f "$SRC/tests/Containerfile" "$SRC/tests"

podman run --rm --network=none -v "$WORK:/work:Z" -w /work/src "$IMAGE" bash -c '
    set -euo pipefail
    KHDR=/work/debs/extracted/usr/src/linux-headers-6.1.0-50-amd64
    ln -sfn /work/debs/extracted/usr/src/linux-headers-6.1.0-50-common /usr/src/linux-headers-6.1.0-50-common
    ln -sfn "$KHDR" /usr/src/linux-headers-6.1.0-50-amd64
    mkdir -p /lib/modules/6.1.0-50-amd64
    ln -sfn "$KHDR" /lib/modules/6.1.0-50-amd64/build
    echo "=== BUILD USER-SPACE (Debian 12 g++ 12.2.0) ==="
    rm -rf build
    make -j"$(nproc)" all
    echo "=== BUILD KMOD AGAINST VM KERNEL 6.1.0-50-amd64 ==="
    make -C kmod KDIR=/lib/modules/6.1.0-50-amd64/build
    cp kmod/qnex.ko kmod/qnex_skel.ko /work/build/
    cp build/squfs build/test_qnex_kernel /work/build/
    {
        echo "QEMU version: recorded on ai.lan host in logs/qemu-version.txt"
        g++ --version | head -1
        dpkg-query -W libgcrypt20-dev
        echo "VM kernel: 6.1.0-50-amd64 (6.1.176-1)"
        strings /work/build/qnex.ko | grep -E "^vermagic=|^description=" || true
    } > /work/build/versions.txt
'

cp "$BUILD/squfs" "$BUILD/test_qnex_kernel" "$BUILD/qnex.ko" "$ROOTFS/"
ln -sf squfs "$ROOTFS/squfs-probe"
ln -sf squfs "$ROOTFS/squfs-verify"
cp "$SRC/vm/init.sh" "$ROOTFS/init"
chmod +x "$ROOTFS/init" "$ROOTFS/squfs" "$ROOTFS/test_qnex_kernel"

# Copy required shared libraries into initramfs
podman run --rm --network=none -v "$WORK:/work:Z" "$IMAGE" bash -c '
    set -euo pipefail
    for b in /work/rootfs/squfs /work/rootfs/test_qnex_kernel; do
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

# Fresh disposable 64 MiB qcow2 data disk (never a base image)
rm -f "$VM/data.qcow2"
qemu-img create -f qcow2 "$VM/data.qcow2" 64M
qemu-img info "$VM/data.qcow2"
echo "PREPARE-VM-OK"
