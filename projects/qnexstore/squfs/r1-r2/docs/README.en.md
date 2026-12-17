# SQUFS01 — Increment R1–R2-01 (Format, WAL, Verify, Probe, qnex-uapi Skeleton)

## 1. Scope
Local MVP of the new `SQUFS01` format per `SQUFS-CANON-v1`:
1) strict **8 KiB (quantum) / 64 KiB (extent)** geometry;
2) primary/backup superblocks with CRC32C + Hamming(39,32) SECDED (single-bit correction, double-bit detection) + GOST Streebog-256 (`libgcrypt`, RFC 6986 byte order);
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

## 7. Increment R1–R2-03: Debug Kernel (KASAN/UBSAN/lockdep) and 8×3 WAL Crash Matrix
1) Offline build of `6.1.176-qnex-kasan` from GPG+SHA256-verified Debian `linux-source-6.1` (`6.1.176-1`, same base as `6.1.0-50-amd64`) inside a Podman container on `ai.lan` (`--cpus=4 --memory=8g`, `--network=none` during compilation; `vm/kernel-debug.config`, ADR-108).
2) Isolated `qnex.mode=selftest` boot (`vm/selftest/qnex_debug_selftest.c`, requires `arm=1`) proves KASAN, UBSAN (shift + bounds), and lockdep detection; its `selftest-serial.log` is kept separate from the main run.
3) Main `qnex.mode=main` boot: ABI/ownership regression, 4×2000 acquire race (8,000 ops) and 4-thread real 8-KiB I/O race (1,000 txns), 10 `rmmod/insmod` cycles, loop test, and an **8 WAL fault points × 3 repeats = 24** hard SysRq VM reset matrix via `/dev/qnex` (`tests/test_wal_vm.cpp`), checking read-only `verify` immutability and replay idempotence.
4) Reproduce: `./vm/orchestrate.sh` (from `devpc000`; exports `logs/*` to `build/vm-logs/`, then deletes the VM, overlays, kernel build tree, and temporary container images on `ai.lan`).

## 8. Increment R1–R2-04: SQUFS01 Metadata rev1 and Namespace Operations (Stage 1.A)
1) On-disk rev1 without changing the `SQUFS01` magic: free-extent bitmap `QNXBM01`, fixed inode table (256 B records, direct extents), `QNXDIR01` directories (Streebog-256 name hashes plus stored names), revision in the superblock `MetaLayoutV1`; layout: superblock -> WAL -> bitmap -> inode table -> data (ADR-109, `docs/SQUFS01-FORMAT.*` sections 1-10).
2) Namespace WAL operations `create/mkdir/link/unlink/rename/truncate`: each is a single META transaction (PREPARED->COMMITTED->APPLIED) with idempotent replay; 6 operations x 8 fault points crash matrix = 48/48 PASS.
3) CLI: `create/mkdir/link/unlink/rename/truncate/ls/stat` (exit code = errno), `mkimg --inodes N`; namespace commands operate on rev1 images, kvolinit stays rev0 until Stage 1.B.
4) Tests: +5 suites (bitmap, inode, dir, namespace e2e, WAL-ns crash matrix); isolated run 18/18 PASS.

## 9. NOT Implemented (Explicit Limitations after R1–R2-04)
1. DMA, zero-copy SPSC/MPMC rings, high-performance multi-threaded QNEXQMEM (`QNEX_FEAT_QMEM_MAP` is not claimed).
2. VFS/mount and kernel read path, root FS, snapshots, CAS deduplication, toric `T^N_L` representation, NASM optimizations. Metadata rev1 is ready as an on-disk contract (Stage 1.A); a read-only VFS mount is the next increment (1.B).
3. `2N+1` cluster, `NM+AB`, PQC transport, teleportation, NVMe/LTO tiering, LLM adaptation, GPU/ASIC.
4. `CONFIG_DEBUG_INFO`/`DEBUG_INFO_BTF` are disabled in the test kernel to fit the 4-CPU / 8-GiB limit; `DEBUG_PAGEALLOC` is Kconfig-incompatible with KASAN in 6.1 (superseded by `PAGE_POISONING` + `slub_debug=FZPU` + KASAN). KCSAN and `FAULT_INJECTION` were not enabled.
5. Performance on ramdisk/loop/qcow2 was neither measured nor claimed (functional verification under sanitizers only). Production readiness is not claimed.
6. rev1 limits: direct extents only (files/directories <= 512 KiB), no rmdir and no file-content write path via namespace; a full link-count fsck is not implemented (verify checks structure and cross-references).
1. DMA, zero-copy SPSC/MPMC rings, high-performance multi-threaded QNEXQMEM (`QNEX_FEAT_QMEM_MAP` is not claimed).
2. VFS/mount, directories/inodes, root FS, snapshots, CAS deduplication, toric `T^N_L` representation, NASM optimizations.
3. `2N+1` cluster, `NM+AB`, PQC transport, teleportation, NVMe/LTO tiering, LLM adaptation, GPU/ASIC.
4. `CONFIG_DEBUG_INFO`/`DEBUG_INFO_BTF` are disabled in the test kernel to fit the 4-CPU / 8-GiB limit; `DEBUG_PAGEALLOC` is Kconfig-incompatible with KASAN in 6.1 (superseded by `PAGE_POISONING` + `slub_debug=FZPU` + KASAN). KCSAN and `FAULT_INJECTION` were not enabled.
5. Performance on ramdisk/loop/qcow2 was neither measured nor claimed (functional verification under sanitizers only). Production readiness is not claimed.
