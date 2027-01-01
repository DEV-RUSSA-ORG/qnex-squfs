#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0
# TSan contour (ADR-117): mandatory data-race detector over the factually
# multithreaded targets. TSan needs a fixed memory map; the default podman
# seccomp profile blocks personality(ADDR_NO_RANDOMIZE), so the stage runs
# the test container with --security-opt seccomp=unconfined and launches
# every binary via `setarch -R` (ASLR off for the process only).
#
# Markers: TSAN-PASS / TSAN-FAIL per target, final TSAN-SUMMARY.
# Exit code is the gate: 0 = pass or explicit TSAN-SKIP, 1 = failure.
set -uo pipefail
cd "$(dirname "$0")/.."

IMAGE="localhost/squfs-r1r2-builder:debian12"
# Stage 5 (ADR-121): the REST gateway and the metrics registry are factually
# multithreaded -> part of the mandatory contour (see Makefile TSAN_TESTS).
# Stage 6 (ADR-122): SPSC ring is factually multithreaded (producer/consumer).
# Patch-release rule (1.0.4): delta regression tests are part of the
# release gate (precedent: test_snap_data_extent on 1.0.2/1.0.3).
TSAN_TARGETS="${TSAN_TARGETS:-test_cas_hardening test_iscsi_target test_snap_gc test_smbd test_rep_fencing test_pqc test_split_brain test_rest test_metrics test_spsc test_snap_data_extent}"
TSAN_OPTIONS="${TSAN_OPTIONS:-halt_on_error=1 second_deadlock_stack=1 report_bugs=1 history_size=7}"
SECOPTS="--security-opt seccomp=unconfined"

skip() { echo "TSAN-SKIP: $1"; exit 0; }
fail() { echo "TSAN-FAIL: $1"; exit 1; }

command -v podman >/dev/null 2>&1 || skip "podman not found on host"

if ! podman image exists "$IMAGE"; then
    echo "TSAN: building $IMAGE"
    podman build -t "$IMAGE" -f tests/Containerfile tests >/dev/null 2>&1 \
        || skip "cannot build toolchain image $IMAGE (no registry access?)"
fi

ARCH="$(podman run --rm --network=none $SECOPTS "$IMAGE" uname -m 2>/dev/null)" \
    || fail "container probe failed"
[ -n "$ARCH" ] || fail "container probe returned empty arch"

# Path 1+2 gate: without personality(ADDR_NO_RANDOMIZE) TSan dies at startup
# with FATAL "unexpected memory mapping". Verify the escape hatch works here.
podman run --rm --network=none $SECOPTS "$IMAGE" "setarch" "$ARCH" -R /bin/true >/dev/null 2>&1 \
    || skip "setarch -R unavailable even with seccomp=unconfined (paths 1-3 exhausted)"

echo "=== TSAN BUILD (targets: $TSAN_TARGETS) ==="
podman run --rm --network=none -v "$PWD:/work:Z" -w /work "$IMAGE" bash -c \
    'set -euo pipefail; make tsan' \
    || fail "make tsan (build)"

RUNS=0
FINDINGS=0
FAILED=0
for t in $TSAN_TARGETS; do
    [ -x "./build/tsan/$t" ] || fail "missing binary build/tsan/$t"
    LOG="./build/tsan/$t.log"
    RUNS=$((RUNS + 1))
    echo "=== TSAN RUN $t ==="
    if podman run --rm --network=none $SECOPTS -v "$PWD:/work:Z" -w /work \
        -e "TSAN_OPTIONS=$TSAN_OPTIONS" "$IMAGE" \
        bash -c "setarch $ARCH -R ./build/tsan/$t" >"$LOG" 2>&1; then
        if grep -q "WARNING: ThreadSanitizer" "$LOG"; then
            echo "TSAN-FAIL: $t (race report in build/tsan/$t.log)"
            grep -m3 -A6 "WARNING: ThreadSanitizer" "$LOG" | sed 's/^/    /'
            FINDINGS=$((FINDINGS + 1))
            FAILED=$((FAILED + 1))
        else
            echo "TSAN-PASS: $t"
        fi
    else
        rc=$?
        if grep -q "WARNING: ThreadSanitizer" "$LOG"; then
            echo "TSAN-FAIL: $t (rc=$rc, race report in build/tsan/$t.log)"
            FINDINGS=$((FINDINGS + 1))
        else
            echo "TSAN-FAIL: $t (rc=$rc, no sanitizer report; see build/tsan/$t.log)"
        fi
        FAILED=$((FAILED + 1))
    fi
done

if [ "$FAILED" -eq 0 ]; then
    echo "TSAN-SUMMARY: runs=$RUNS findings=0 status=PASS"
    exit 0
else
    echo "TSAN-SUMMARY: runs=$RUNS findings=$FINDINGS failed=$FAILED status=FAIL"
    exit 1
fi
