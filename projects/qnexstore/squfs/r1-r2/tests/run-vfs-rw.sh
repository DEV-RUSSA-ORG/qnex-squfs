#!/usr/bin/env bash
# RW wave: model tests for the squfs_rw kernel write path (extent
# allocation, rename cycles, truncate boundaries, WAL data-write/replay).
# Run on ai.lan inside the isolated builder container (tests/run-isolated.sh
# stages and builds; this runner executes the built binaries).
set -euo pipefail
cd "$(dirname "$0")/.."

PASS=0
FAIL=0
run_one() {
    local name="$1"
    echo "=== RUN $name ==="
    if "./build/$name"; then
        echo "=== PASS $name ==="
        PASS=$((PASS + 1))
    else
        echo "=== FAIL $name (rc=$?) ==="
        FAIL=$((FAIL + 1))
    fi
}

for t in test_vfs_rw_alloc test_vfs_rw_rename test_vfs_rw_truncate test_vfs_rw_write; do
    run_one "$t"
done

echo "RW-SUMMARY: PASS=$PASS FAIL=$FAIL"
test "$FAIL" -eq 0
