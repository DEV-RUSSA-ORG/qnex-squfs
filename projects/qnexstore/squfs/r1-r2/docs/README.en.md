# SQUFS01 — Increment R1–R2-01 (Format, WAL, Verify, Probe, qnex-uapi Skeleton)

## 1. Scope
Local MVP of the new `SQUFS01` format per `SQUFS-CANON-v1`:
1) strict **8 KiB (quantum) / 64 KiB (extent)** geometry;
2) primary/backup superblocks with CRC32C + SECDED + GOST Streebog-256 (`libgcrypt`, RFC 6986 byte order);
3) WAL coalescing 8 KiB writes into 64 KiB extents, `fdatasync → COMMITTED → ACK`, and idempotent replay;
4) read-only `squfs verify` (JSON `squfs-verify/1`, never modifies the image);
5) read-only `squfs-probe` (JSON `squfs-probe/1`, capability matrix, no automatic pool assignment);
6) versioned `qnex-uapi` v1.0 ABI and safe `/dev/qnex_skel` skeleton (no block I/O).

## 2. Requirements and Build
Dependencies: `g++` (C++17, SSE4.2), `make`, `libgcrypt20-dev`, `linux-headers-amd64` (for the kmod skeleton), `nasm`.
```sh
make -j"$(nproc)" all          # build build/squfs, build/squfs-probe, build/squfs-verify and tests
./tests/run-tests.sh           # run all unit/contract/integration/crash/corruption tests
./tests/run-isolated.sh        # clean build + kmod + all tests in Podman debian:12-slim (--network=none)
```

## 3. CLI Examples (synthetic regular-file images only)
```sh
./build/squfs mkimg /tmp/vol.img --size 64MiB --label demo
./build/squfs write /tmp/vol.img --offset 655360 --file extent64k.bin --len 65536
./build/squfs write /tmp/vol.img --offset 663552 --file quantum8k.bin --len 8192
./build/squfs read  /tmp/vol.img --offset 655360 --len 65536 --out readback.bin
./build/squfs sync  /tmp/vol.img
./build/squfs verify /tmp/vol.img --json
./build/squfs-probe --image /tmp/vol.img
./build/squfs-probe --system
./build/squfs abi-check --dev /dev/qnex
```

## 4. Exit Codes
- `0` — success (all checks passed, primary SB valid);
- `2` — degraded (primary SB damaged, backup SB used);
- `1` — integrity error / validation refusal / I/O error;
- `64` — command-line usage error.

## 5. Implemented in R1–R2-01
- `SQUFS01` format, `mkimg` (new regular file only, block-device refusal), `write`, `read`, `sync`, `verify`, `probe`, `abi-check`.
- 7 C++ test suites + 4 CLI integration groups (11/11 PASS), `qnex_skel.ko` built against Linux 6.1.0-58 headers.

## 6. NOT Implemented (Explicit Limitations)
1. Full `/dev/qnex` kernel data path (ABI and `qnex_skel` skeleton without block I/O only; module not loaded into the host kernel).
2. NASM hot-path optimizations, CAS deduplication, toric `T^N_L` representation, QNEXQMEM GF(2) duplet pairing.
3. Linux filesystem mount / root FS integration, VFS interface, directory metadata journaling.
4. `2N+1` cluster, `NM+AB` geo-scheme, PQC transport, teleportation, NVMe/LTO tiering, LLM adaptation, GPU/ASIC.
5. Testing on real block devices (forbidden in increment 01; non-regular file refusal tested in the container, `S_ISBLK → -EPERM` branch covered in code and tested when a block node is present).
6. Production readiness and OS support beyond the tested Debian 12 container are not claimed.
