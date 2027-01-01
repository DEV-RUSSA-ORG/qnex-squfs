#!/bin/sh
# RW wave (autonomous rwvfs): disposable VM init for the squfs_rw VFS trials
# (BusyBox PID 1, KASAN/UBSAN/lockdep kernel). Runs ONLY inside QEMU on
# ai.lan, network=none.
#
# The SQUFS image lives on /dev/vda at offset 8 MiB, mounted through a loop
# device, so a SysRq hard reset discards exactly the pages the kernel did not
# write back - the crash matrix is exact, no dd-persistence step involved.
#
# Phase 1: build the image, mount -t squfs_rw, exercise the write path
#          (create/mkdir/cp/rename/unlink/rmdir/hardlink, fsync matrix),
#          ENOSPC on a 2 MiB side image, EIO on a corrupted copy, degraded
#          read-only mount on a 2-bit-torn primary superblock, marker, reset.
# Phase 2: verify byte-exact content, namespace durability, fsync matrix
#          results, repeated mount, squfs_ro cross-check, dmesg audit.

export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs -o size=256m tmpfs /tmp
# deterministic fsync matrix: no background writeback before the SysRq reset
echo 9999999 > /proc/sys/vm/dirty_writeback_centisecs
echo 9999999 > /proc/sys/vm/dirty_expire_centisecs

MNT=/mnt
IMG_OFF=8388608
MARKER="SQUFSRWPHASE2"

fail() {
    echo "QNEX_RW_VM_TESTS_FAIL: $1"
    dmesg | tail -40
    poweroff -f
}

# --- deterministic source content (regenerated identically in both phases) ---
gen_src_tree() {
    rm -rf /tmp/src
    mkdir -p /tmp/src/alpha /tmp/src/beta
    /squfs genpattern --seed 11 --len 8192   --out /tmp/src/alpha/file_a1
    /squfs genpattern --seed 12 --len 65536  --out /tmp/src/alpha/file_a2
    /squfs genpattern --seed 13 --len 4096   --out /tmp/src/beta/file_a3
    /squfs genpattern --seed 14 --len 10000  --out /tmp/src/file_b1
    /squfs genpattern --seed 99 --len 12000  --out /tmp/src/file_b1x
    /squfs genpattern --seed 15 --len 50000  --out /tmp/src/file_c1
    /squfs genpattern --seed 16 --len 50000  --out /tmp/src/file_c2
    /squfs genpattern --seed 17 --len 300000 --out /tmp/src/big.bin
}

expected_tree() {
    cat <<'EOF'
.
./alpha
./alpha/file_a1
./alpha/file_a2
./alpha/file_a3.moved
./beta
./beta/deep2
./beta/file_b1x
./beta/hard_a1
./big.bin
./empty
./file_c
./rwtest_b
EOF
}

check_tree() {
    (cd "$MNT" && find . | sort) > /tmp/list.mnt
    expected_tree > /tmp/list.exp
    echo "--- tree ($1)"; cat /tmp/list.mnt
    cmp /tmp/list.mnt /tmp/list.exp || fail "$1: namespace tree mismatch"
    echo "ok: $1 namespace tree exact"
}

check_durable_bytes() {
    for pair in "alpha/file_a1:alpha/file_a1" "alpha/file_a2:alpha/file_a2" "alpha/file_a3.moved:beta/file_a3" "big.bin:big.bin" "rwtest_b:alpha/file_a1"; do
        m="${pair%%:*}"; s="${pair##*:}"
        if ! cmp "$MNT/$m" "/tmp/src/$s"; then
            echo "DBG our $m:"; od -An -tx1 -N32 "$MNT/$m"
            echo "DBG src $s:"; od -An -tx1 -N32 "/tmp/src/$s"
            ls -l "$MNT/$m" "/tmp/src/$s"
            fail "$1: $m bytes"
        fi
    done
    echo "ok: $1 durable files byte-identical"
}

check_manifest() {
    (cd "$MNT/alpha" && /test_vfs_hash $(find . -type f | sort) | awk '{print $1}' | sort) > /tmp/man.mnt
    (cd /tmp/src && /test_vfs_hash ./alpha/file_a1 ./alpha/file_a2 ./beta/file_a3 | awk '{print $1}' | sort) > /tmp/man.src
    cmp /tmp/man.mnt /tmp/man.src || fail "$1: streebog256 manifest mismatch"
    echo "ok: $1 streebog256 manifest identical"
}

check_nlink() {
    n=$(stat -c %h "$MNT/beta/hard_a1")
    [ "$n" = "2" ] || fail "$1: nlink(hard_a1)=$n want 2"
    n=$(stat -c %h "$MNT")
    [ "$n" = "3" ] || fail "$1: nlink(root)=$n want 3"
    n=$(stat -c %h "$MNT/alpha")
    [ "$n" = "2" ] || fail "$1: nlink(alpha)=$n want 2"
    n=$(stat -c %h "$MNT/beta/deep2")
    [ "$n" = "1" ] || fail "$1: nlink(deep2)=$n want 1"
    # rev1 canon (src/squfs_fs.cpp): nlink is adjusted on mkdir/rmdir only;
    # a rename between parents does NOT rebalance the subdir counts.
    n=$(stat -c %h "$MNT/beta")
    [ "$n" = "1" ] || fail "$1: nlink(beta)=$n want 1 (canon: rename drift)"
    echo "ok: $1 nlink values (hardlink=2, root=3, alpha=2, beta=1 canon-drift, deep2=1)"
}

check_fsync_matrix() {
    # durable file: full content survived the reset
    cmp "$MNT/alpha/file_a1" /tmp/src/alpha/file_a1 || fail "$1: fsync file lost data"
    # no-fsync file: metadata durable (size) but data pages lost -> the
    # source pattern must NOT be readable back (any recycled-extent bytes
    # are stale, never the just-written content)
    sz=$(stat -c %s "$MNT/beta/file_b1x")
    [ "$sz" = "12000" ] || fail "$1: file_b1x size=$sz want 12000"
    if cmp "$MNT/beta/file_b1x" /tmp/src/file_b1x; then
        fail "$1: file_b1x content survived the reset (writeback leak)"
    fi
    # half-fsync file: head durable, tail zeros
    sz=$(stat -c %s "$MNT/file_c")
    [ "$sz" = "100000" ] || fail "$1: file_c size=$sz want 100000"
    dd if="$MNT/file_c" of=/tmp/c.head bs=1000 count=50 2>/dev/null
    cmp /tmp/c.head /tmp/src/file_c1 || fail "$1: file_c head must be durable"
    dd if="$MNT/file_c" of=/tmp/c.tail bs=1000 skip=50 2>/dev/null
    if cmp /tmp/c.tail /tmp/src/file_c2; then
        fail "$1: file_c tail survived the reset (writeback leak)"
    fi
    echo "ok: $1 fsync matrix (durable kept, un-fsynced data lost, sizes kept)"
}

echo "=== QNEX RW VM BOOT (squfs_rw, kernel $(uname -r)) ==="
uname -a

for m in virtio virtio_ring virtio_pci_legacy_dev virtio_pci_modern_dev virtio_pci virtio_blk brd loop streebog_generic; do
    insmod "/lib/modules/$m.ko" || fail "insmod $m"
done
insmod /squfs_vfs_rw.ko || fail "insmod squfs_vfs_rw"
insmod /squfs_vfs_ro.ko || fail "insmod squfs_vfs_ro"
lsmod | grep -q squfs_vfs_rw || fail "squfs_vfs_rw not in lsmod"

dd if=/dev/vda of=/tmp/marker.bin bs=512 count=1 2>/dev/null
if [ "$(head -c 13 /tmp/marker.bin)" = "$MARKER" ]; then
    echo "=== PHASE 2: post-reset verification ==="

    dd if=/dev/vda of=/tmp/post.img bs=1M skip=8 count=56 2>/dev/null || fail "extract image from vda"
    /squfs verify /tmp/post.img --json > /tmp/verify2.json 2>&1
    vrc=$?
    echo "DBG verify rc=$vrc"
    cat /tmp/verify2.json
    if ! grep -q '"ok": true' /tmp/verify2.json; then
        DOFF=$(( 655360 + 16 * 8192 ))
        /squfs read /tmp/post.img --offset 655360 --len 8192 --out /tmp/bm0.bin 2>/dev/null
        echo "DBG bitmap q0 head:"; od -Ax -tx1 -N64 /tmp/bm0.bin
        echo "DBG bitmap bits[0..23]:"; od -An -tx1 -j128 -N24 /tmp/bm0.bin
        /squfs read /tmp/post.img --offset 720896 --len 8192 --out /tmp/itab0.bin 2>/dev/null
        echo "DBG itab q0 records (state/mode/size/nlink/ec/e0 per 256B slot):"
        i=0
        while [ "$i" -lt 20 ]; do
            off=$(( i * 256 ))
            printf "slot %d: " "$i"
            od -An -tu4 -j$off -N64 /tmp/itab0.bin | tr "\n" " "
            echo
            i=$(( i + 1 ))
        done
        /squfs read /tmp/post.img --offset $(( DOFF + 0 * 65536 )) --len 8192 --out /tmp/rootq.bin 2>/dev/null
        echo "DBG root extent 0 quantum 0 head (128B):"
        od -Ax -tx1 -N128 /tmp/rootq.bin
        fail "user-space verify of the post-reset image"
    fi
    echo "ok: PHASE2 user-space verify of the post-reset image"

    gen_src_tree
    losetup -o "$IMG_OFF" /dev/loop0 /dev/vda || fail "losetup vda"
    mount -t squfs_rw /dev/loop0 "$MNT" || fail "PHASE2 mount squfs_rw"

    check_tree "PHASE2"
    check_durable_bytes "PHASE2"
    check_manifest "PHASE2"
    check_nlink "PHASE2"
    check_fsync_matrix "PHASE2"
    echo "ok: PHASE2 mount after hard reset - committed state intact"

    umount "$MNT" || fail "PHASE2 umount"
    mount -t squfs_rw /dev/loop0 "$MNT" || fail "PHASE2 repeated mount"
    check_tree "PHASE2-remount"
    check_durable_bytes "PHASE2-remount"
    echo "ok: PHASE2 repeated mount consistent"
    umount "$MNT" || fail "PHASE2 repeated umount"

    losetup -o "$IMG_OFF" /dev/loop1 /dev/vda || fail "losetup vda ro"
    mount -t squfs_ro -o ro /dev/loop1 /mnt2 || fail "PHASE2 squfs_ro cross-mount"
    cmp /mnt2/alpha/file_a1 /tmp/src/alpha/file_a1 || fail "PHASE2 squfs_ro byte compare"
    umount /mnt2 || fail "PHASE2 squfs_ro umount"
    echo "ok: PHASE2 squfs_ro cross-check byte-identical"

    echo "=== KERNEL DMESG AUDIT ==="
    if dmesg | grep -E "BUG:|Oops|WARNING:|Call Trace|general protection|Kernel panic|KASAN:|UBSAN:|possible circular locking|possible recursive locking|inconsistent lock state"; then
        fail "dmesg audit found kernel errors"
    else
        echo "QNEX_DMESG_CLEAN"
    fi
    echo "QNEX_RW_VM_TESTS_PASS"
    sync
    poweroff -f
fi

echo "=== PHASE 1: build image, mount squfs_rw, exercise the write path ==="
gen_src_tree
/squfs mkimg /tmp/rw.img --size 56MiB --label rw-vm01 || fail "mkimg"
dd if=/tmp/rw.img of=/dev/vda bs=1M seek=8 conv=notrunc 2>/dev/null || fail "persist image to vda"
sync

losetup -o "$IMG_OFF" /dev/loop0 /dev/vda || fail "losetup vda"
mount -t squfs_rw /dev/loop0 "$MNT" || fail "mount squfs_rw"
grep -q " $MNT squfs_rw rw" /proc/mounts || fail "mount is not read-write"

mkdir "$MNT/alpha" "$MNT/beta" || fail "mkdir alpha/beta"
# durable content first: one sync flushes exactly this set through the WAL
dd if=/tmp/src/alpha/file_a1 of="$MNT/alpha/file_a1" || fail "write file_a1"
dd if=/tmp/src/alpha/file_a2 of="$MNT/alpha/file_a2" || fail "write file_a2"
dd if=/tmp/src/beta/file_a3  of="$MNT/beta/file_a3"  || fail "write file_a3"
dd if=/tmp/src/big.bin       of="$MNT/big.bin"       || fail "write big.bin"
touch "$MNT/empty"
dd if=/tmp/src/alpha/file_a1 of="$MNT/rwtest_a" || fail "write rwtest_a"
dd if=/tmp/src/file_b1       of="$MNT/rwtest_b" || fail "write rwtest_b"
dd if=/tmp/src/file_c1 of="$MNT/file_c" bs=1000 || fail "write file_c head"
printf '%s' "$MARKER" | dd of=/dev/vda bs=1 count=13 conv=notrunc 2>/dev/null || fail "write marker"
sync
# rename over an existing file (dropped inode's extents return to the bitmap)
mv "$MNT/rwtest_a" "$MNT/rwtest_b" || fail "rename over existing file"

# rename cycles and directory moves
mkdir -p "$MNT/alpha/deep1/deep2" || fail "mkdir deep tree"
mv "$MNT/beta/file_a3" "$MNT/alpha/file_a3.moved" || fail "rename file cross-dir"
mv "$MNT/alpha/deep1" "$MNT/beta/deep1" || fail "rename directory"
mv "$MNT/beta/deep1/deep2" "$MNT/beta/deep2" || fail "rename subdirectory out"
if rmdir "$MNT/beta/deep1" 2>/dev/null; then :; else fail "rmdir empty deep1"; fi
ln "$MNT/alpha/file_a1" "$MNT/beta/hard_a1" || fail "hardlink"
rm "$MNT/beta/file_a3" 2>/dev/null && fail "rm of moved file_a3 should be ENOENT" || :
# canonical refusals
if mv "$MNT/alpha" "$MNT/alpha/x" 2>/dev/null; then fail "rename dir into own subtree accepted"; fi
# NB: "rename onto a directory -> EINVAL" is covered by tests/test_vfs_rw_rename
# (kernel path); busybox mv routes `mv file dir` INTO the directory, so it
# cannot express the syscall case here.
if mv "$MNT/nonexistent" "$MNT/x" 2>/dev/null; then fail "rename of missing name accepted"; fi
if mkdir "$MNT/alpha/file_a1/child" 2>/dev/null; then fail "mkdir through a file accepted"; fi
if echo x > "$MNT/alpha" 2>/dev/null; then fail "create over a directory accepted"; fi
if rmdir "$MNT/alpha" 2>/dev/null; then fail "rmdir of a non-empty directory accepted"; fi
if rmdir "$MNT/beta/hard_a1" 2>/dev/null; then fail "rmdir of a regular file accepted"; fi
echo "ok: PHASE1 write path (create/mkdir/cp/fsync/rename/rmdir/hardlink) + canonical refusals"

if [ -e "$MNT/no-such-name" ]; then fail "ENOENT name exists"; fi

# NOTE: no umount, no sync — the SysRq reset must drop exactly the pages the
# kernel never wrote back; that is the crash matrix.

# --- ENOSPC on a 2 MiB image (20 data extents, 19 usable) ---
/squfs mkimg /tmp/small.img --size 2MiB --label rw-enospc || fail "mkimg small"
losetup /dev/loop2 /tmp/small.img || fail "losetup small"
mount -t squfs_rw /dev/loop2 /mnt2 || fail "mount small"
n=0
while dd if=/dev/zero of="/mnt2/fill$n" bs=65536 count=1 2>/dev/null; do
    n=$((n + 1))
    [ "$n" -gt 40 ] && fail "ENOSPC never hit"
done
echo "ok: ENOSPC hit after $n files (512K truncate next must fail)"
if dd if=/dev/zero of=/mnt2/big bs=65536 count=8 2>/dev/null; then
    fail "512K write on an exhausted volume accepted"
fi
rm /mnt2/fill0 || fail "rm on full volume"
dd if=/dev/zero of=/mnt2/after bs=65536 count=1 2>/dev/null || fail "write after rm on full volume"
umount /mnt2 || fail "umount small"
losetup -d /dev/loop2 || fail "losetup -d small"
echo "ok: ENOSPC + free-on-rm + rewrite"

# --- EIO: corrupted directory quantum must fail the mount ---
cp /tmp/small.img /tmp/corrupt.img
K=$(/squfs verify /tmp/small.img --json | grep -o '"bitmap_quanta": [0-9]*' | tr -cd '0-9')
T=$(/squfs verify /tmp/small.img --json | grep -o '"inode_quanta": [0-9]*' | tr -cd '0-9')
DOFF=$(( 655360 + (K + T) * 8192 ))
/squfs read /tmp/corrupt.img --offset "$DOFF" --len 8192 --out /tmp/rootq.bin || fail "read root quantum"
b=$(od -An -tx1 -j200 -N1 /tmp/rootq.bin | tr -d ' \n')
nb=$(( 0x$b ^ 0xff ))
printf "$(printf '\\x%02x' "$nb")" | dd of=/tmp/rootq.bin bs=1 seek=200 conv=notrunc 2>/dev/null
/squfs write /tmp/corrupt.img --offset "$DOFF" --file /tmp/rootq.bin --len 8192 >/dev/null || fail "write corrupted root quantum"
losetup /dev/loop3 /tmp/corrupt.img || fail "losetup corrupt"
if mount -t squfs_rw /dev/loop3 /mnt2 2>/dev/null; then
    fail "corrupted directory quantum mounted successfully (want -EIO)"
fi
losetup -d /dev/loop3
echo "ok: corrupted directory quantum rejected at mount (-EIO)"

# --- degraded: torn primary superblock (2 bits in the [0..160) body) -> backup fallback, RO ---
dd if=/dev/vda of=/tmp/degr.img bs=1M skip=8 count=56 2>/dev/null || fail "copy image for degraded test"
b1=$(od -An -tx1 -j100 -N1 /tmp/degr.img | tr -d ' \n')
b2=$(( (0x$b1 ^ 0x03) & 0xff ))
printf "$(printf '\\x%02x' "$b2")" | dd of=/tmp/degr.img bs=1 seek=100 conv=notrunc 2>/dev/null
losetup /dev/loop4 /tmp/degr.img || fail "losetup degraded"
mount -t squfs_rw /dev/loop4 /mnt2 || fail "degraded mount refused (want success, read-only)"
grep -q " /mnt2 squfs_rw ro" /proc/mounts || fail "degraded mount is not read-only"
if mkdir /mnt2/nope 2>/dev/null; then fail "mkdir on degraded mount accepted"; fi
cmp /mnt2/alpha/file_a1 /tmp/src/alpha/file_a1 || fail "degraded read mismatch"
umount /mnt2 || fail "umount degraded"
losetup -d /dev/loop4
echo "ok: degraded mount (backup superblock) - read-only, EROFS, reads intact"

# crash matrix: NOT durable - written into the page cache with background
# writeback disabled, seconds before the reset; must be lost. The source is
# unique (seed 99) so a recycled extent cannot mimic durability.
cp /tmp/src/file_b1x "$MNT/beta/file_b1x" || fail "cp file_b1x"
dd if=/tmp/src/file_c2 of="$MNT/file_c" bs=1000 seek=50 conv=notrunc || fail "write file_c tail"

check_tree "PHASE1"
check_durable_bytes "PHASE1"
check_manifest "PHASE1"
check_nlink "PHASE1"
echo "ok: PHASE1 in-live verification"

echo "ok: marker written and flushed by the durable sync; loop dirty pages must die"
echo b > /proc/sysrq-trigger
sleep 5
fail "SysRq reset did not reboot"
