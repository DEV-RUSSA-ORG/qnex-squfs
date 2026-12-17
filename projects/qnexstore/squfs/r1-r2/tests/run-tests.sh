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

for t in test_streebog test_geometry test_superblock test_wal_crash test_corruption test_probe test_abi_negotiation test_cas test_cas_hardening; do
    run_one "$t" "./build/$t"
done

TMPCLI="$(mktemp -d /tmp/squfs-cli-XXXXXX)"
trap 'rm -rf -- "$TMPCLI"' EXIT
run_one "cli_mkimg_write_read_verify" bash -c '
    set -euo pipefail
    ./build/squfs mkimg "'"$TMPCLI"'/cli.img" --size 2MiB --label cli-test
    head -c 65536 /dev/urandom > "'"$TMPCLI"'/ext.bin"
    ./build/squfs write "'"$TMPCLI"'/cli.img" --offset 655360 --file "'"$TMPCLI"'/ext.bin" --len 65536
    ./build/squfs read "'"$TMPCLI"'/cli.img" --offset 655360 --len 65536 --out "'"$TMPCLI"'/out.bin"
    cmp "'"$TMPCLI"'/ext.bin" "'"$TMPCLI"'/out.bin"
    ./build/squfs verify "'"$TMPCLI"'/cli.img" --json
'
run_one "cli_reject_bad_len" bash -c '
    ! ./build/squfs write "'"$TMPCLI"'/cli.img" --offset 655360 --file "'"$TMPCLI"'/ext.bin" --len 4096
'
run_one "cli_crash_and_recover" bash -c '
    set -euo pipefail
    head -c 8192 /dev/urandom > "'"$TMPCLI"'/q.bin"
    if ./build/squfs write "'"$TMPCLI"'/cli.img" --offset 663552 --file "'"$TMPCLI"'/q.bin" --len 8192 --crash-at 4 2>/dev/null; then
        echo "expected crash-at 4 to exit non-zero"; exit 1
    fi
    ./build/squfs verify "'"$TMPCLI"'/cli.img" --json
    ./build/squfs sync "'"$TMPCLI"'/cli.img"
    ./build/squfs read "'"$TMPCLI"'/cli.img" --offset 663552 --len 8192 --out "'"$TMPCLI"'/q.out"
    cmp "'"$TMPCLI"'/q.bin" "'"$TMPCLI"'/q.out"
    ./build/squfs verify "'"$TMPCLI"'/cli.img" --json
'
run_one "cli_probe_and_abi" bash -c '
    set -euo pipefail
    ./build/squfs-probe --image "'"$TMPCLI"'/cli.img" | grep -q "\"format\": \"SQUFS01\""
    ./build/squfs-verify "'"$TMPCLI"'/cli.img" --json | grep -q "\"ok\": true"
    ! ./build/squfs abi-check --dev /dev/nonexistent-qnex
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
