#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

PASS=0
FAIL=0
run_one() {
    local name="$1"
    shift
    echo "=== RUN $name ==="
    if "$@"; then
        echo "=== PASS $name ==="
        PASS=$((PASS + 1))
    else
        echo "=== FAIL $name (rc=$?) ==="
        FAIL=$((FAIL + 1))
    fi
}

for t in test_streebog test_secded test_geometry test_superblock test_wal_crash test_corruption test_probe test_abi_negotiation \
         test_bitmap test_inode test_dir test_namespace test_wal_ns_crash test_qmem_gf2 \
         test_scsi_engine test_iscsi_target test_nfsd test_smbd test_torus_tele \
         test_cas test_cas_hardening test_snap test_snap_crash test_snap_gc test_snap_data_extent test_meta_fuzz test_tier \
         test_backends test_rep_fencing test_failmodel test_pqc test_mtele test_tele_ref_e2e \
         test_split_brain test_domains test_rest test_grpc_stub test_metrics test_csi test_llm \
         test_domguard \
         test_spsc test_accel test_nasm_diff test_bench test_grpc_e2e; do
    run_one "$t" "./build/$t"
done

run_one "cli_qmem_selftest" ./build/squfs qmem-selftest

run_one "cli_tele_selftest" bash -c '
    out="$(./build/squfs tele-selftest)"
    echo "$out"
    echo "$out" | grep -q "TELE-OK"
    echo "$out" | grep -q "DATA-INTACT"
    echo "$out" | grep -q "spn_match=golden"
    echo "$out" | grep -q "status=PASS"
'

run_one "cli_pqc_selftest" bash -c '
    out="$(./build/squfs pqc-selftest)"
    echo "$out"
    echo "$out" | grep -q "PQC-OK"
    echo "$out" | grep -q "pk_match=golden"
    echo "$out" | grep -q "transcript_match=golden"
    echo "$out" | grep -q "status=PASS"
'

TMPCLI="$(mktemp -d /tmp/squfs-cli-XXXXXX)"
trap 'rm -rf -- "$TMPCLI"' EXIT

# Increment 04: file data begins at the rev1 data_offset (768 KiB for a 2 MiB image);
# data extent 0 belongs to the root directory, so raw CLI I/O uses extent 1.
DATA_OFF=851968
Q3_OFF=$((DATA_OFF + 3 * 8192))

run_one "cli_mkimg_write_read_verify" bash -c '
    set -euo pipefail
    ./build/squfs mkimg "'"$TMPCLI"'/cli.img" --size 2MiB --label cli-test
    head -c 65536 /dev/urandom > "'"$TMPCLI"'/ext.bin"
    ./build/squfs write "'"$TMPCLI"'/cli.img" --offset '"$DATA_OFF"' --file "'"$TMPCLI"'/ext.bin" --len 65536
    ./build/squfs read "'"$TMPCLI"'/cli.img" --offset '"$DATA_OFF"' --len 65536 --out "'"$TMPCLI"'/out.bin"
    cmp "'"$TMPCLI"'/ext.bin" "'"$TMPCLI"'/out.bin"
    ./build/squfs verify "'"$TMPCLI"'/cli.img" --json
'
run_one "cli_reject_bad_len" bash -c '
    ! ./build/squfs write "'"$TMPCLI"'/cli.img" --offset '"$DATA_OFF"' --file "'"$TMPCLI"'/ext.bin" --len 4096
'
run_one "cli_crash_and_recover" bash -c '
    set -euo pipefail
    head -c 8192 /dev/urandom > "'"$TMPCLI"'/q.bin"
    if ./build/squfs write "'"$TMPCLI"'/cli.img" --offset '"$Q3_OFF"' --file "'"$TMPCLI"'/q.bin" --len 8192 --crash-at 4 2>/dev/null; then
        echo "expected crash-at 4 to exit non-zero"; exit 1
    fi
    ./build/squfs verify "'"$TMPCLI"'/cli.img" --json
    ./build/squfs sync "'"$TMPCLI"'/cli.img"
    ./build/squfs read "'"$TMPCLI"'/cli.img" --offset '"$Q3_OFF"' --len 8192 --out "'"$TMPCLI"'/q.out"
    cmp "'"$TMPCLI"'/q.bin" "'"$TMPCLI"'/q.out"
    ./build/squfs verify "'"$TMPCLI"'/cli.img" --json
'
run_one "cli_probe_and_abi" bash -c '
    set -euo pipefail
    ./build/squfs-probe --image "'"$TMPCLI"'/cli.img" | grep -q "\"format\": \"SQUFS01\""
    ./build/squfs-verify "'"$TMPCLI"'/cli.img" --json | grep -q "\"ok\": true"
    ! ./build/squfs abi-check --dev /dev/nonexistent-qnex
'
run_one "cli_namespace_ops" bash -c '
    set -euo pipefail
    IMG="'"$TMPCLI"'/ns.img"
    ./build/squfs mkimg "$IMG" --size 4MiB --label ns-test
    ./build/squfs create "$IMG" /file1
    ./build/squfs mkdir "$IMG" /dirA
    ./build/squfs mkdir "$IMG" /dirA/sub
    ./build/squfs create "$IMG" /dirA/f2
    ./build/squfs link "$IMG" /file1 /dirA/hard1
    ./build/squfs ls "$IMG" / | grep -q "name=file1"
    ./build/squfs ls "$IMG" /dirA | grep -q "name=hard1"
    ./build/squfs stat "$IMG" /file1 | grep -q "nlink=2"
    ./build/squfs rename "$IMG" /dirA/f2 /dirA/f3
    ./build/squfs truncate "$IMG" /file1 --size 131072
    ./build/squfs stat "$IMG" /file1 | grep -q "size=131072"
    ./build/squfs unlink "$IMG" /dirA/hard1
    ./build/squfs stat "$IMG" /file1 | grep -q "nlink=1"
    ./build/squfs verify "$IMG" --json | grep -q "\"root_ok\": true"
    # error codes: EEXIST=17, ENOENT=2, EINVAL=22
    rc=0; ./build/squfs create "$IMG" /file1 2>/dev/null || rc=$?; test "$rc" -eq 17
    rc=0; ./build/squfs stat "$IMG" /nonexistent 2>/dev/null || rc=$?; test "$rc" -eq 2
    rc=0; ./build/squfs create "$IMG" /dirA 2>/dev/null || rc=$?; test "$rc" -eq 17
    rc=0; ./build/squfs mkdir "$IMG" /file1/child 2>/dev/null || rc=$?; test "$rc" -eq 22
    rc=0; ./build/squfs unlink "$IMG" /dirA 2>/dev/null || rc=$?; test "$rc" -eq 22
    rc=0; ./build/squfs rename "$IMG" /file1 /dirA 2>/dev/null || rc=$?; test "$rc" -eq 22
    # EROFS=30 on a read-only-permission image (non-root runner)
    if [ "$(id -u)" != "0" ]; then
        chmod a-w "$IMG"
        rc=0; ./build/squfs create "$IMG" /rotest 2>/dev/null || rc=$?; test "$rc" -eq 30
        chmod u+w "$IMG"
    fi
'
run_one "cli_mkimg_inodes" bash -c '
    set -euo pipefail
    IMG="'"$TMPCLI"'/inodes.img"
    ./build/squfs mkimg "$IMG" --size 2MiB --inodes 512
    ./build/squfs verify "$IMG" --json | grep -q "\"inode_count\": 512"
'
run_one "cli_snapshots_rollback" bash -c '
    set -euo pipefail
    IMG="'"$TMPCLI"'/snap.img"
    ./build/squfs mkimg "$IMG" --size 8MiB --label cli-snap
    ./build/squfs mkdir "$IMG" /a
    ./build/squfs mkdir "$IMG" /a/b
    ./build/squfs create "$IMG" /a/f1
    ./build/squfs truncate "$IMG" /a/f1 --size 8192
    ./build/squfs snapshot "$IMG" s1 | grep -q "snapshot ok: s1"
    ./build/squfs create "$IMG" /a/new
    ./build/squfs unlink "$IMG" /a/f1
    # live vs snapshot view
    ./build/squfs ls "$IMG" /a | grep -q "name=new"
    ! ./build/squfs ls "$IMG" /a --snap s1 | grep -q "name=new"
    ./build/squfs ls "$IMG" /a --snap s1 | grep -q "name=f1"
    # error codes: EEXIST=17, ENOENT=2
    rc=0; ./build/squfs snapshot "$IMG" s1 2>/dev/null || rc=$?; test "$rc" -eq 17
    rc=0; ./build/squfs ls "$IMG" /a --snap nope 2>/dev/null || rc=$?; test "$rc" -eq 2
    # second snapshot, listing newest-first
    ./build/squfs snapshot "$IMG" s2 >/dev/null
    ./build/squfs snapshot "$IMG" | head -1 | grep -q "name=s2"
    # rollback: s1 restored (f1 back with its size), s2 truncated away
    ./build/squfs rollback "$IMG" s1 | grep -q "rollback ok: s1"
    ./build/squfs ls "$IMG" /a | grep -q "name=f1"
    ./build/squfs stat "$IMG" /a/f1 | grep -q "size=8192"
    rc=0; ./build/squfs ls "$IMG" /a --snap s2 2>/dev/null || rc=$?; test "$rc" -eq 2
    ./build/squfs verify "$IMG" --json | grep -q "\"ok\": true"
    # read-only file read through the snapshot view
    ./build/squfs read "$IMG" --snap s1 /a/f1 --len 4096 --out "'"$TMPCLI"'/snap-read.bin"
    test "$(stat -c %s "'"$TMPCLI"'/snap-read.bin")" -eq 4096
    # rollback idempotence at the CLI level (same result, still consistent)
    ./build/squfs rollback "$IMG" s1
    ./build/squfs verify "$IMG" --json | grep -q "\"ok\": true"
    # explicit rm only
    ./build/squfs create "$IMG" /junk >/dev/null
    ./build/squfs unlink "$IMG" /junk >/dev/null
    ./build/squfs snapshot "$IMG" | grep -q "name=s1"
    ./build/squfs snapshot rm "$IMG" s1 | grep -q "snapshot rm ok: s1"
    rc=0; ./build/squfs snapshot rm "$IMG" s1 2>/dev/null || rc=$?; test "$rc" -eq 2
    ./build/squfs snapshot "$IMG" | (! grep -q "name=")
    ./build/squfs verify "$IMG" --json | grep -q "\"ok\": true"
'
run_one "cli_cas_bench" bash -c '
    set -euo pipefail
    ./build/squfs genpattern --len 8192 --out "'"$TMPCLI"'/blk.bin" --seed 42
    : > "'"$TMPCLI"'/cas.in"
    for i in $(seq 1 128); do
        cat "'"$TMPCLI"'/blk.bin" >> "'"$TMPCLI"'/cas.in"
        head -c 8192 /dev/zero >> "'"$TMPCLI"'/cas.in"
    done
    out="$(./build/squfs cas-bench "'"$TMPCLI"'/cas.in")"
    echo "$out"
    echo "$out" | grep -q "\"input_bytes\": 2097152"
    echo "$out" | grep -q "\"stored_bytes\": 8192"
    echo "$out" | grep -q "\"dedup_ratio\": 256"
    echo "$out" | grep -q "\"zero_elided\": 128"
    for t in 0 1 2 3; do
        pat="$(printf 'QNEX-CAS-PAT%04d' "$t")"
        for i in $(seq 1 512); do printf '%s' "$pat"; done >> "'"$TMPCLI"'/casop.in"
    done
    for i in $(seq 1 4); do head -c 8192 /dev/zero >> "'"$TMPCLI"'/casop.in"; done
    out="$(./build/squfs cas-bench "'"$TMPCLI"'/casop.in")"
    echo "$out"
    echo "$out" | grep -q "\"operator_hits\": 4"
    echo "$out" | grep -q "\"zero_elided\": 4"
'

echo "SUMMARY: PASS=$PASS FAIL=$FAIL"
test "$FAIL" -eq 0
