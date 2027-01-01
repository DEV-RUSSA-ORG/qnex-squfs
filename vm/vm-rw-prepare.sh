#!/usr/bin/env bash
# Runs on ai.lan as sarm. Prepares the disposable squfs_rw VFS VM (RW wave,
# KASAN/UBSAN/lockdep kernel): rootfs with the user-space tools, the
# squfs_vfs_rw + squfs_vfs_ro modules built against the VM kernel
# (vm/kernel-rw.config fragment) and the RW init. Requires the prebuilt VM
# kernel from build-kernel.sh.
set -euo pipefail
WORK=${WORK:-/mnt/array/qnex/squfs-auto/work-rw-vm}
SRC="$WORK/src"
EX="$WORK/debs/extracted"
BUILD="$WORK/build"
ROOTFS="$WORK/rootfs"
VM="$WORK/vm"
TREE="$WORK/ksrc/linux-6.1.176"
KREL=$(cat "$VM/kernelrelease")
IMAGE="localhost/squfs-r1r2-rw-vm-builder:debian12"

rm -rf "$ROOTFS" "$BUILD"
mkdir -p "$BUILD" "$ROOTFS"/{bin,sbin,proc,sys,dev,tmp,etc,lib/modules,mnt,mnt2} "$VM" "$WORK/logs"
cp "$VM/kernel.config" "$ROOTFS/etc/kernel-config"

for m in virtio virtio_ring virtio_pci_modern_dev virtio_pci_legacy_dev virtio_pci virtio_blk brd loop streebog_generic; do
    cp "$WORK/kmods/$m.ko" "$ROOTFS/lib/modules/"
done
cp "$EX/bin/busybox" "$ROOTFS/bin/busybox"
chmod +x "$ROOTFS/bin/busybox"
for app in sh mount insmod rmmod lsmod losetup dd head grep cat ls cmp sync poweroff dmesg sleep \
           umount find mkdir od awk sed stat wc cp rm touch tr ln mv seq printf; do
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
    cp kmod/squfs_vfs_rw.ko kmod/squfs_vfs_ro.ko /work/build/
    cp build/squfs build/test_vfs_hash build/test_vfs_extentmap /work/build/
    {
        echo 'QEMU version: recorded on ai.lan host in logs/qemu-version.txt'
        g++ --version | head -1
        dpkg-query -W libgcrypt20-dev gcc-12 make
        echo \"VM kernel: $KREL (Debian linux-source-6.1 6.1.176-1 + vm/kernel-rw.config: KASAN/UBSAN/lockdep)\"
        echo '--- /work/build/squfs_vfs_rw.ko ---'
        strings /work/build/squfs_vfs_rw.ko | grep -E '^vermagic=|^description=' || true
        echo '--- /work/build/squfs_vfs_ro.ko ---'
        strings /work/build/squfs_vfs_ro.ko | grep -E '^vermagic=|^description=' || true
    } > /work/build/versions.txt
"

cp "$BUILD/squfs" "$BUILD/test_vfs_hash" "$BUILD/test_vfs_extentmap" "$BUILD/squfs_vfs_rw.ko" "$BUILD/squfs_vfs_ro.ko" "$ROOTFS/"
ln -sf squfs "$ROOTFS/squfs-probe"
ln -sf squfs "$ROOTFS/squfs-verify"
cp "$SRC/vm/vm-rw-init.sh" "$ROOTFS/init"
chmod +x "$ROOTFS/init"

podman run --rm --network=none --cpus=4 --memory=8g -v "$WORK:/work:Z" "$IMAGE" bash -c '
    set -euo pipefail
    for b in /work/rootfs/squfs /work/rootfs/test_vfs_hash; do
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
echo "PREPARE-VM-RW-OK"
