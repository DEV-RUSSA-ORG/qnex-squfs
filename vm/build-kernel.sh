#!/usr/bin/env bash
# Runs inside the kernel-builder container on ai.lan with --network=none (offline build).
# Extracts Debian linux 6.1.176-1 source, merges a config fragment onto 6.1.0-50-amd64
# config, builds bzImage + VM modules. Fragment selectable via KCFG (default: the
# KASAN/UBSAN/lockdep kernel-debug.config of increment 03; vm/kernel-vfs.config for
# the ЭТАП 1.Б squfs_ro VFS VM).
set -euo pipefail
WORK=${WORK:-/work}
KCFG=${KCFG:-$WORK/src/vm/kernel-debug.config}
KCFG_NAME=$(basename "$KCFG" .config)
KJOBS=${KJOBS:-2}
KDIR="$WORK/ksrc"
TREE="$KDIR/linux-6.1.176"
LOG="$WORK/logs/kernel-build.log"
mkdir -p "$WORK/logs"

{
    echo "=== OFFLINE KERNEL BUILD START: $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
    echo "Fragment: $KCFG (name=$KCFG_NAME) jobs=$KJOBS"
    echo "CPUs allowed: $(nproc); Memory limit enforced by podman --memory=8g"
    export CC=gcc-12 HOSTCC=gcc-12 CXX=g++-12 HOSTCXX=g++-12
    gcc-12 --version | head -1
    make --version | head -1
    ld --version | head -1

    STAMP="$TREE/.qnex-$KCFG_NAME.config.sha256"
    WANT_SUM=$(sha256sum "$KCFG" | awk '{print $1}')
    GOT_SUM=$(cat "$STAMP" 2>/dev/null || true)

    if [ ! -f "$TREE/Makefile" ]; then
        rm -rf "$TREE" "$KDIR/unpack"
        mkdir -p "$KDIR/unpack"
        dpkg-deb -x "$KDIR/pool/linux-source-6.1_6.1.176-1_all.deb" "$KDIR/unpack"
        tar -xf "$KDIR/unpack/usr/src/linux-source-6.1.tar.xz" -C "$KDIR"
        mv "$KDIR/linux-source-6.1" "$TREE"
        rm -rf "$KDIR/unpack"
    else
        echo "Reusing existing extracted kernel tree: $TREE"
    fi

    cd "$TREE"
    if [ "$WANT_SUM" != "$GOT_SUM" ] || [ ! -f .config ]; then
        echo "Configuring kernel from pristine 6.1.0-50-amd64 config + $(basename "$KCFG")"
        cp "$WORK/debs/extracted/boot/config-6.1.0-50-amd64" .config
        ./scripts/kconfig/merge_config.sh -m .config "$KCFG"
        make ARCH=x86_64 CC=gcc-12 HOSTCC=gcc-12 olddefconfig
        echo "$WANT_SUM" > "$STAMP"
    else
        echo "Kernel config matches $(basename "$KCFG") ($WANT_SUM)"
    fi
    cp .config "$WORK/logs/kernel-config-6.1.176-qnex-$KCFG_NAME"
    cp "$KCFG" "$WORK/logs/kernel-$KCFG_NAME.config"

    echo "=== ACTIVE DEBUG CONFIG ==="
    grep -E "^CONFIG_(KASAN|KFENCE|UBSAN|PROVE_LOCKING|LOCKDEP|DEBUG_INFO|DEBUG_LOCK_ALLOC|DEBUG_MUTEXES|DEBUG_SPINLOCK|DEBUG_RWSEMS|DEBUG_ATOMIC_SLEEP|DEBUG_OBJECTS|DEBUG_LIST|DEBUG_SG|DEBUG_CREDENTIALS|DEBUG_NOTIFIERS|FORTIFY_SOURCE|HARDENED_USERCOPY|SLUB_DEBUG|PAGE_POISONING|INIT_ON_ALLOC_DEFAULT_ON|STRICT_KERNEL_RWX|STRICT_MODULE_RWX|DEBUG_WX|LOCKUP_DETECTOR|SOFTLOCKUP_DETECTOR|DETECT_HUNG_TASK|MODVERSIONS|LOCALVERSION)=" .config || true

    echo "=== BUILD bzImage (-j$KJOBS to keep GCC 12 peak RSS below the 8 GiB container limit) ==="
    make -j"$KJOBS" ARCH=x86_64 CC=gcc-12 HOSTCC=gcc-12 bzImage
    echo "=== PASS 1: populate Module.symvers from VM module directories (-j4) ==="
    make -j4 ARCH=x86_64 CC=gcc-12 HOSTCC=gcc-12 KBUILD_MODULES=1 \
        drivers/virtio/ drivers/block/ crypto/
    echo "=== PASS 2: link required VM .ko modules against populated Module.symvers (-j4) ==="
    make -j4 ARCH=x86_64 CC=gcc-12 HOSTCC=gcc-12 \
        drivers/virtio/virtio.ko \
        drivers/virtio/virtio_ring.ko \
        drivers/virtio/virtio_pci_modern_dev.ko \
        drivers/virtio/virtio_pci_legacy_dev.ko \
        drivers/virtio/virtio_pci.ko \
        drivers/block/virtio_blk.ko \
        drivers/block/brd.ko \
        drivers/block/loop.ko \
        crypto/streebog_generic.ko
    make ARCH=x86_64 CC=gcc-12 HOSTCC=gcc-12 modules_prepare

    mkdir -p "$WORK/vm" "$WORK/kmods"
    cp arch/x86/boot/bzImage "$WORK/vm/vmlinuz"
    cp .config "$WORK/vm/kernel.config"
    cp System.map "$WORK/vm/System.map"
    cp Module.symvers "$WORK/vm/Module.symvers"
    for f in drivers/virtio/virtio.ko drivers/virtio/virtio_ring.ko \
             drivers/virtio/virtio_pci_modern_dev.ko drivers/virtio/virtio_pci_legacy_dev.ko \
             drivers/virtio/virtio_pci.ko \
             drivers/block/virtio_blk.ko drivers/block/brd.ko drivers/block/loop.ko \
             crypto/streebog_generic.ko; do
        cp "$f" "$WORK/kmods/"
    done
    KREL=$(make -s ARCH=x86_64 CC=gcc-12 HOSTCC=gcc-12 kernelrelease)
    echo "KERNELRELEASE=$KREL"
    echo "$KREL" > "$WORK/vm/kernelrelease"
    sha256sum "$WORK/vm/vmlinuz" "$WORK"/kmods/*.ko | tee "$WORK/logs/kernel-artifacts.sha256"
    echo "=== OFFLINE KERNEL BUILD DONE: $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
    echo "KERNEL-BUILD-OK"
} 2>&1 | tee "$LOG"
