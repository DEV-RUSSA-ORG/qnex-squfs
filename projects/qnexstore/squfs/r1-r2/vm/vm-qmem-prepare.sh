#!/usr/bin/env bash
# Runs on ai.lan as sarm (QMEM kmod wave). Prepares the disposable
# /dev/qnex_qmem VM: rootfs with the user-space tools, the qnex / qnex_skel /
# qnex_qmem modules built against the KASAN/UBSAN/lockdep VM kernel
# (vm/kernel-debug.config via build-kernel.sh) and the two-phase qmem init.
set -euo pipefail
WORK=/mnt/array/qnex/squfs-auto/work-qmem-vm
SRC="$WORK/src"
EX="$WORK/debs/extracted"
BUILD="$WORK/build"
ROOTFS="$WORK/rootfs"
VM="$WORK/vm"
KREL=$(cat "$VM/kernelrelease")
IMAGE="localhost/squfs-qmem-vm-builder:debian12"

rm -rf "$ROOTFS" "$BUILD"
mkdir -p "$BUILD" "$ROOTFS"/{bin,sbin,proc,sys,dev,tmp,etc,lib/modules} "$VM" "$WORK/logs"
cp "$VM/kernel.config" "$ROOTFS/etc/kernel-config"
cp "$WORK/logs/kernel-config-6.1.176-qnex-kasan" "$WORK/logs/kernel-config.used"

for m in virtio virtio_ring virtio_pci_modern_dev virtio_pci_legacy_dev virtio_pci virtio_blk brd loop streebog_generic; do
    cp "$WORK/kmods/$m.ko" "$ROOTFS/lib/modules/"
done
cp "$EX/bin/busybox" "$ROOTFS/bin/busybox"
chmod +x "$ROOTFS/bin/busybox"
for app in sh mount insmod rmmod lsmod dd head grep cat ls cmp sync poweroff dmesg sleep umount find mkdir od awk sed; do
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
    cp kmod/qnex.ko kmod/qnex_skel.ko kmod/qnex_qmem.ko /work/build/
    cp build/test_qmem_kmod_diff build/test_qmem_kmod_lifecycle /work/build/
    {
        echo 'QEMU version: recorded on ai.lan host in logs/qemu-version.txt'
        g++ --version | head -1
        dpkg-query -W libgcrypt20-dev gcc-12 make
        echo \"VM kernel: $KREL (Debian linux-source-6.1 6.1.176-1 + vm/kernel-debug.config: KASAN/UBSAN/lockdep)\"
        for ko in /work/build/qnex.ko /work/build/qnex_skel.ko /work/build/qnex_qmem.ko; do
            echo \"--- \$ko ---\"
            strings \"\$ko\" | grep -E '^vermagic=|^description=' || true
        done
    } > /work/build/versions.txt
"

cp "$BUILD/test_qmem_kmod_diff" "$BUILD/test_qmem_kmod_lifecycle" \
   "$BUILD/qnex.ko" "$BUILD/qnex_skel.ko" "$BUILD/qnex_qmem.ko" "$ROOTFS/"
cp "$SRC/vm/vm-qmem-init.sh" "$ROOTFS/init"
chmod +x "$ROOTFS/init" "$ROOTFS/test_qmem_kmod_diff" "$ROOTFS/test_qmem_kmod_lifecycle"

podman run --rm --network=none --cpus=4 --memory=8g -v "$WORK:/work:Z" "$IMAGE" bash -c '
    set -euo pipefail
    for b in /work/rootfs/test_qmem_kmod_diff /work/rootfs/test_qmem_kmod_lifecycle; do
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
echo "PREPARE-QMEM-VM-OK"
