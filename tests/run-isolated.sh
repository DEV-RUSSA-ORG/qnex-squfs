#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build

IMAGE="localhost/squfs-r1r2-builder:debian12"
podman image exists "$IMAGE" || podman build -t "$IMAGE" -f tests/Containerfile tests

LOG_TMP="$(mktemp /tmp/squfs-test-output-XXXXXX.log)"
cleanup() {
    mkdir -p build
    cp "$LOG_TMP" build/test-output.log
    rm -f "$LOG_TMP"
}
trap cleanup EXIT

podman run --rm --network=none -v "$PWD:/work:Z" -w /work "$IMAGE" bash -c '
    set -euo pipefail
    ulimit -c 0
    echo "=== ENVIRONMENT ==="
    head -3 /etc/os-release
    g++ --version | head -1
    dpkg-query -W libgcrypt20-dev linux-headers-amd64 nasm
    echo "=== CLEAN BUILD ==="
    rm -rf build kmod/*.o kmod/*.ko kmod/*.mod* kmod/.*.cmd kmod/Module.symvers kmod/modules.order
    make -j"$(nproc)" all
    echo "=== KERNEL MODULE BUILD (no host load) ==="
    HDR="$(ls -d /usr/src/linux-headers-*-amd64 | grep -v -- -common | head -1)"
    KVER="$(basename "$HDR" | sed "s/linux-headers-//")"
    mkdir -p "/lib/modules/$KVER"
    ln -sfn "$HDR" "/lib/modules/$KVER/build"
    make -C kmod KDIR="/lib/modules/$KVER/build"
    test -f kmod/qnex_skel.ko
    echo "=== TESTS ==="
    ./tests/run-tests.sh
' 2>&1 | tee "$LOG_TMP"

# --- TSan contour (ADR-117): data-race detector over multithreaded targets.
# ON by default; RUN_TSAN=0 disables. A hard failure of this stage fails the gate.
# Scope note (1.0.4): the TSan stage is in-container and covers host-side/userland
# targets ONLY. kmod code is not TSan-instrumented here (kernel contour): the kmod
# stage above only builds in-container against linux-headers; kmod deltas are
# verified host-side under kernel sources — they stay outside this gate by design.
if [ "${RUN_TSAN:-1}" = "1" ]; then
    echo "=== TSAN STAGE (ADR-117) ===" | tee -a "$LOG_TMP"
    ./tests/run-tsan.sh 2>&1 | tee -a "$LOG_TMP"
else
    echo "TSAN-SKIP: RUN_TSAN=0 (stage disabled by caller)" | tee -a "$LOG_TMP"
fi
