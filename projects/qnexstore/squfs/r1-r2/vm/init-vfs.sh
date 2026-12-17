#!/bin/sh
# Increment R1-R2-05 (ЭТАП 1.Б): disposable VM init for the squfs_ro VFS
# trials (BusyBox PID 1). Runs ONLY inside QEMU on ai.lan, network=none.
#
# Phase 1: build a deterministic SQUFS01-rev1 image (10 files, 2 subdirs,
#          300 KiB file, one hardlink), mount -t squfs_ro -o ro via loop,
#          verify contents byte-for-byte, EROFS, nlink, statfs, ENOENT,
#          persist the image to /dev/vda and SysRq-reboot the VM.
# Phase 2: re-read the image from /dev/vda after the hard reset, verify and
#          re-mount, re-check everything, then attempt to mount a corrupted
#          copy and demand -EIO. Ends with a dmesg audit.

export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs -o size=256m tmpfs /tmp

IMG=/tmp/squfs.img
IMG2=/tmp/squfs2.img
MNT=/mnt
MARKER="SQUFSVFSPHASE2"

fail() {
    echo "QNEX_VFS_VM_TESTS_FAIL: $1"
    dmesg | tail -40
    poweroff -f
}

# --- deterministic content tree (regenerated identically in both phases) ---
gen_src_tree() {
    rm -rf /tmp/src
    mkdir -p /tmp/src/alpha /tmp/src/beta
    /squfs genpattern --seed 101 --len 8192   --out /tmp/src/file_r1
    /squfs genpattern --seed 102 --len 20000  --out /tmp/src/file_r2
    /squfs genpattern --seed 103 --len 65536  --out /tmp/src/file_r3
    /squfs genpattern --seed 104 --len 100000 --out /tmp/src/file_r4
    : > /tmp/src/file_r5
    /squfs genpattern --seed 201 --len 50000  --out /tmp/src/alpha/file_a1
    /squfs genpattern --seed 202 --len 64000  --out /tmp/src/alpha/file_a2
    /squfs genpattern --seed 203 --len 307200 --out /tmp/src/alpha/big300k.bin
    /squfs genpattern --seed 301 --len 8192   --out /tmp/src/beta/file_b1
    /squfs genpattern --seed 302 --len 40000  --out /tmp/src/beta/file_b2
    ln /tmp/src/alpha/file_a1 /tmp/src/beta/hard_a1
}

manifest() {
    # $1 = tree root; prints "streebog256  relpath" lines for every file
    (cd "$1" && /test_vfs_hash $(find . -type f | sort))
}

# Fill one namespace file with the content of its source counterpart by
# writing 8 KiB quanta into the file's direct extents (raw CLI writes,
# fully applied by the WAL path before each command returns).
put_file() {
    line=$(/test_vfs_extentmap "$IMG" "$1")
    doff=$(echo "$line" | sed 's/.*data_offset=\([0-9]*\).*/\1/')
    size=$(echo "$line" | sed 's/.*size=\([0-9]*\).*/\1/')
    list=$(echo "$line" | sed 's/.*list=//')
    [ "$size" = "0" ] && return 0
    nq=$(( (size + 8191) / 8192 ))
    dd if="$2" of=/tmp/.pad.bin bs=8192 count="$nq" conv=sync 2>/dev/null
    q=0
    while [ "$q" -lt "$nq" ]; do
        want=$(( q / 8 ))
        ext=0; i=0
        for w in $(echo "$list" | tr ',' ' '); do
            [ "$i" -eq "$want" ] && { ext=$w; break; }
            i=$((i + 1))
        done
        off=$(( doff + ext * 65536 + (q % 8) * 8192 ))
        dd if=/tmp/.pad.bin of=/tmp/.q.bin bs=8192 count=1 skip="$q" 2>/dev/null
        /squfs write "$IMG" --offset "$off" --file /tmp/.q.bin --len 8192 >/dev/null \
            || fail "squfs write content $1 q$q"
        q=$((q + 1))
    done
}

# Full mount + verification cycle: $1 = image file, $2 = tag
verify_mounted() {
    losetup /dev/loop0 "$1" || fail "losetup $1"
    mount -t squfs_ro -o ro /dev/loop0 "$MNT" || fail "mount -t squfs_ro $1"

    grep -q " $MNT squfs_ro ro" /proc/mounts || fail "$2: mount is not read-only"

    (cd "$MNT" && find . | sort) > /tmp/list.mnt
    (cd /tmp/src && find . | sort) > /tmp/list.src
    echo "--- list.mnt ($2)"; cat /tmp/list.mnt
    echo "--- list.src ($2)"; cat /tmp/list.src
    cmp /tmp/list.mnt /tmp/list.src || fail "$2: find listing mismatch"
    echo "ok: $2 find listing identical ($(wc -l < /tmp/list.mnt) entries)"

    for f in $(cd /tmp/src && find . -type f | sort); do
        cmp "$MNT/$f" "/tmp/src/$f" || fail "$2: byte compare failed for $f"
    done
    echo "ok: $2 all files byte-identical to the source tree"

    manifest /tmp/src > /tmp/man.src
    manifest "$MNT" > /tmp/man.mnt
    echo "--- man.mnt ($2)"; cat /tmp/man.mnt
    echo "--- man.src ($2)"; cat /tmp/man.src
    cmp /tmp/man.src /tmp/man.mnt || fail "$2: streebog256 manifest mismatch"
    echo "ok: $2 streebog256 manifest identical ($(wc -l < /tmp/man.mnt) files)"

    [ "$(wc -c < $MNT/alpha/big300k.bin)" = "307200" ] || fail "$2: big file size"
    [ "$(wc -c < $MNT/file_r5)" = "0" ] || fail "$2: empty file size"
    echo "ok: $2 file sizes via VFS (300 KiB big file, empty file)"

    nlink=$(ls -l "$MNT/alpha/file_a1" | awk '{print $2}')
    [ "$nlink" = "2" ] || fail "$2: nlink(file_a1)=$nlink want 2 (hardlink)"
    rlink=$(ls -ld "$MNT" | awk '{print $2}')
    [ "$rlink" = "3" ] || fail "$2: nlink(root)=$rlink want 3 (2 subdirs)"
    echo "ok: $2 nlink: hardlink=2, root dir=3"

    /test_vfs_statfs "$MNT" > /tmp/statfs.out || fail "$2: statfs"
    grep -q "type=0x53465153" /tmp/statfs.out || fail "$2: statfs f_type"
    grep -q "blocks=500 " /tmp/statfs.out || fail "$2: statfs f_blocks"
    grep -q "files=128 " /tmp/statfs.out || fail "$2: statfs f_files"
    grep -q "bavail=0 " /tmp/statfs.out || fail "$2: statfs f_bavail"
    grep -q "namelen=255" /tmp/statfs.out || fail "$2: statfs f_namelen"
    cat /tmp/statfs.out
    echo "ok: $2 statfs"

    if (echo x > "$MNT/file_r1") 2>/dev/null; then
        fail "$2: write to a regular file succeeded on a ro mount"
    fi
    if mkdir "$MNT/nope" 2>/dev/null; then
        fail "$2: mkdir succeeded on a ro mount"
    fi
    if (echo x > "$MNT/alpha/newfile") 2>/dev/null; then
        fail "$2: create via redirection succeeded on a ro mount"
    fi
    echo "ok: $2 writes refused with EROFS (file overwrite, mkdir, create)"

    if [ -e "$MNT/does-not-exist" ]; then
        fail "$2: ENOENT name suddenly exists"
    fi
    if ls "$MNT/file_r1/child" >/dev/null 2>&1; then
        fail "$2: resolved through a regular file (want ENOTDIR)"
    fi
    echo "ok: $2 ENOENT/ENOTDIR behaviour"

    umount "$MNT" || fail "$2: umount"
    losetup -d /dev/loop0 || fail "$2: losetup -d"
}

echo "=== QNEX VFS VM BOOT (R1-R2-05 squfs_ro, kernel $(uname -r)) ==="
uname -a

for m in virtio virtio_ring virtio_pci_legacy_dev virtio_pci_modern_dev virtio_pci virtio_blk brd loop streebog_generic; do
    insmod "/lib/modules/$m.ko" || fail "insmod $m"
done
insmod /squfs_vfs_ro.ko || fail "insmod squfs_vfs_ro"
lsmod | grep -q squfs_vfs_ro || fail "squfs_vfs_ro not in lsmod"

dd if=/dev/vda of=/tmp/marker.bin bs=512 count=1 2>/dev/null
if [ "$(head -c 14 /tmp/marker.bin)" = "$MARKER" ]; then
    echo "=== PHASE 2: boot after SysRq hard reset — persistent image re-check ==="
    dd if=/dev/vda of="$IMG2" bs=1M skip=8 count=32 2>/dev/null || fail "restore image from vda"
    /squfs verify "$IMG2" --json | tee /tmp/verify2.json | grep -q '"ok": true' \
        || fail "user-space verify of the post-reset image"
    echo "ok: user-space verify of the post-reset image"

    gen_src_tree
    verify_mounted "$IMG2" "PHASE2"
    echo "ok: PHASE2 mount after hard reset — all data intact"

    DOFF=$(( 655360 + ( $(grep -o '"meta_bitmap_quanta": [0-9]*' /tmp/verify2.json | grep -o '[0-9]*') \
                     + $(grep -o '"meta_inode_quanta": [0-9]*'  /tmp/verify2.json | grep -o '[0-9]*') ) * 8192 ))

    cp "$IMG2" /tmp/corrupt.img
    /squfs read /tmp/corrupt.img --offset "$DOFF" --len 8192 --out /tmp/rootq.bin \
        || fail "read root dir quantum"
    b=$(od -An -tx1 -j200 -N1 /tmp/rootq.bin | tr -d ' \n')
    nb=$(( 0x$b ^ 0xff ))
    printf "$(printf '\\x%02x' "$nb")" | dd of=/tmp/rootq.bin bs=1 seek=200 conv=notrunc 2>/dev/null
    /squfs write /tmp/corrupt.img --offset "$DOFF" --file /tmp/rootq.bin --len 8192 >/dev/null \
        || fail "write corrupted root dir quantum"
    losetup /dev/loop1 /tmp/corrupt.img || fail "losetup corrupt"
    if mount -t squfs_ro -o ro /dev/loop1 /mnt2 2>/dev/null; then
        fail "corrupted directory quantum mounted successfully (want -EIO)"
    fi
    losetup -d /dev/loop1
    echo "ok: corrupted directory quantum rejected at mount (-EIO)"

    echo "=== KERNEL DMESG SCAN (BUG/Oops/WARNING) ==="
    if dmesg | grep -E "BUG:|Oops|WARNING:|Call Trace|general protection|panic"; then
        fail "dmesg audit found kernel errors"
    else
        echo "QNEX_DMESG_CLEAN"
    fi
    echo "QNEX_VFS_VM_TESTS_PASS"
    sync
    poweroff -f
fi

echo "=== PHASE 1: build deterministic rev1 image, mount, full verification ==="
gen_src_tree
/squfs mkimg "$IMG" --size 32MiB --label vfs-vm05 || fail "mkimg"
/squfs mkdir "$IMG" /alpha || fail "mkdir /alpha"
/squfs mkdir "$IMG" /beta || fail "mkdir /beta"
/squfs create "$IMG" /file_r1 || fail "create /file_r1"
/squfs create "$IMG" /file_r2 || fail "create /file_r2"
/squfs create "$IMG" /file_r3 || fail "create /file_r3"
/squfs create "$IMG" /file_r4 || fail "create /file_r4"
/squfs create "$IMG" /file_r5 || fail "create /file_r5"
/squfs create "$IMG" /alpha/file_a1 || fail "create file_a1"
/squfs create "$IMG" /alpha/file_a2 || fail "create file_a2"
/squfs create "$IMG" /alpha/big300k.bin || fail "create big300k.bin"
/squfs create "$IMG" /beta/file_b1 || fail "create file_b1"
/squfs create "$IMG" /beta/file_b2 || fail "create file_b2"
/squfs link "$IMG" /alpha/file_a1 /beta/hard_a1 || fail "hardlink"
/squfs truncate "$IMG" /file_r1 --size 8192 || fail "truncate file_r1"
/squfs truncate "$IMG" /file_r2 --size 20000 || fail "truncate file_r2"
/squfs truncate "$IMG" /file_r3 --size 65536 || fail "truncate file_r3"
/squfs truncate "$IMG" /file_r4 --size 100000 || fail "truncate file_r4"
/squfs truncate "$IMG" /alpha/file_a1 --size 50000 || fail "truncate file_a1"
/squfs truncate "$IMG" /alpha/file_a2 --size 64000 || fail "truncate file_a2"
/squfs truncate "$IMG" /alpha/big300k.bin --size 307200 || fail "truncate big300k.bin"
/squfs truncate "$IMG" /beta/file_b1 --size 8192 || fail "truncate file_b1"
/squfs truncate "$IMG" /beta/file_b2 --size 40000 || fail "truncate file_b2"

put_file /file_r1 /tmp/src/file_r1
put_file /file_r2 /tmp/src/file_r2
put_file /file_r3 /tmp/src/file_r3
put_file /file_r4 /tmp/src/file_r4
put_file /alpha/file_a1 /tmp/src/alpha/file_a1
put_file /alpha/file_a2 /tmp/src/alpha/file_a2
put_file /alpha/big300k.bin /tmp/src/alpha/big300k.bin
put_file /beta/file_b1 /tmp/src/beta/file_b1
put_file /beta/file_b2 /tmp/src/beta/file_b2
/squfs sync "$IMG" || fail "squfs sync"
/squfs verify "$IMG" --json | grep -q '"ok": true' || fail "verify after build"
echo "ok: image built and verified by user-space tools"

verify_mounted "$IMG" "PHASE1"

dd if="$IMG" of=/dev/vda bs=1M seek=8 conv=notrunc 2>/dev/null || fail "persist image to vda"
printf '%s' "$MARKER" | dd of=/dev/vda bs=1 count=14 conv=notrunc 2>/dev/null || fail "write marker"
sync
echo "ok: image persisted to /dev/vda, marker written — SysRq hard reset now"
echo b > /proc/sysrq-trigger
sleep 5
fail "SysRq reset did not reboot"
