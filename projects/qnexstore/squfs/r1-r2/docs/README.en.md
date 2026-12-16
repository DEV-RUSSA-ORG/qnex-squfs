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

## 6. Increment R1–R2-02: Minimal `/dev/qnex` Kernel Data Path in a Disposable VM
1) `kmod/qnex.c` (`/dev/qnex`): ABI v1.0, exclusive attach of `loop`/`ram`/`virtio` only, CMPXCHG ownership epoch (`ACQUIRE`/`TRANSFER`/`RELEASE`, auto-release on `close`), synchronous 8K/64K read/write/sync with `blkdev_issue_flush` before ACK, `WRITE_EIO`/`FLUSH_EIO` injection, in-kernel Streebog-256 (`streebog_generic`).
2) CLI: `squfs kvolinit <blkdev> --size ...`, `squfs genpattern --seed N --len L --out F`, `--via-qnex` flag for `write`/`read`/`sync`/`verify`.
3) Reproducible VM harness on `ai.lan` (2 vCPU, 2 GiB RAM, 64 MiB qcow2, `-nic none`, no host dirs or passthrough):
```sh
./vm/orchestrate.sh   # downloads 6.1.0-50 kernel debs, builds initramfs+qnex.ko, runs tests + SysRq reset + recovery, exports logs, deletes VM
```

## 7. NOT Implemented (Explicit Limitations after R1–R2-02)
1. DMA, zero-copy SPSC/MPMC rings, high-performance multi-threaded QNEXQMEM (`QNEX_FEAT_QMEM_MAP` is not claimed).
2. VFS/mount, directories/inodes, root FS, snapshots, CAS deduplication, toric `T^N_L` representation, NASM optimizations.
3. `2N+1` cluster, `NM+AB`, PQC transport, teleportation, NVMe/LTO tiering, LLM adaptation, GPU/ASIC.
4. KASAN, UBSAN, and lockdep are not built into the stock Debian `6.1.0-50-amd64` kernel (`# CONFIG_... is not set`); available `slub_debug=FZPU`, `page_poison=1`, `init_on_alloc=1`, `DEBUG_LIST`, `FORTIFY_SOURCE`, `HARDENED_USERCOPY` were enabled.
5. Performance on ramdisk/loop was neither measured nor claimed (functional verification only). Production readiness is not claimed.
