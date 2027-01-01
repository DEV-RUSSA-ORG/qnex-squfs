# ADR-108 — Debug VM Kernel (KASAN/UBSAN/lockdep) and 8×3 WAL Reset Matrix via `/dev/qnex` (Increment R1–R2-03)

- **Date:** 2026-12-16 · **Status:** ACCEPTED · **Branch:** `squfs-r1-r2-increment-03`
- **Normative base:** `SQUFS-CANON-v1.en.md` (A,1; C,1; Invariants 1, 2), Increment R1–R2-03 order (Q1 = option A, Q2 = kernel build in an isolated container on `ai.lan`, Q3 = `ai.lan` as VM runner)

## 1. Context
In Increment R1–R2-02, the stock Debian `6.1.0-50-amd64` kernel lacked KASAN, UBSAN, and lockdep (`# CONFIG_... is not set`), and the hard SysRq VM reset was tested at only one WAL fault point (`AfterCommitFlush`). Dynamic memory, UB, and locking detectors must be enabled and acknowledged-write durability plus replay idempotence proven at all eight WAL fault points (three independent repetitions each) through `/dev/qnex`, without installing anything on the host.

## 2. Decision

### 2.1. Kernel Source Provenance and Verification
1. Keep the exact base version of Increment 02: **Linux 6.1.176** packaged by Debian as **`6.1.176-1`** (the source of stock `6.1.0-50-amd64`), isolating the debug-configuration effect from a kernel version change.
2. Fetch official `deb.debian.org/debian` (bookworm) artifacts: `InRelease`, `Sources.xz`, `Packages.xz`, `linux-source-6.1_6.1.176-1_all.deb`, `linux_6.1.176-1.dsc`, `linux_6.1.176.orig.tar.xz`, `linux_6.1.176-1.debian.tar.xz`.
3. Trust chain: `gpgv` verifies `InRelease` using `Debian Stable Release Key (12/bookworm)` and the archive automatic signing keys; the `SHA256:` section of `InRelease` pins `Sources.xz` and `Packages.xz`; those pin `linux-source-6.1` and the upstream/Debian source tarballs. Results are recorded in `logs/kernel-checksums.log`.
4. Build inside a Podman container (`--cpus=4 --memory=8g`, temporary storage `< 40 GiB`) in two stages: container/image and source fetch (networked) → offline compilation (`--network=none`). `bzImage` is compiled with `-j2` (GCC 12 with KASAN/UBSAN on `net/mptcp/bpf.o` exceeds the 8 GiB cgroup limit under `-j4`); modules use `-j4`. No `make install` on the host; no host headers/modules/DKMS/bootloader/cmdline changes.

### 2.2. Debug Kernel Configuration (`vm/kernel-debug.config`)
1. Base `.config` is `/boot/config-6.1.0-50-amd64` from `6.1.176-1` + `merge_config.sh` + `make olddefconfig`; `CONFIG_LOCALVERSION="-qnex-kasan"` (`KERNELRELEASE=6.1.176-qnex-kasan`).
2. Enabled: `CONFIG_KASAN=y` (`GENERIC`, `OUTLINE`, `EXTRA_INFO`), `CONFIG_KFENCE=y` (`SAMPLE_INTERVAL=100`), `CONFIG_UBSAN=y` (`BOUNDS`, `SHIFT`, `DIV_ZERO`, `BOOL`, `ENUM`, `SANITIZE_ALL`), `CONFIG_PROVE_LOCKING=y`, `CONFIG_DEBUG_LOCK_ALLOC=y`, `DEBUG_MUTEXES`, `DEBUG_SPINLOCK`, `DEBUG_RWSEMS`, `DEBUG_ATOMIC_SLEEP`, `DEBUG_OBJECTS` (`WORK`, `TIMERS`, `RCU_HEAD`, `PERCPU_COUNTER`), `DEBUG_LIST`, `DEBUG_SG`, `DEBUG_CREDENTIALS`, `DEBUG_NOTIFIERS`, `DEBUG_WX`. `CONFIG_UBSAN_ALIGNMENT` remains disabled (the x86_64 default: the kernel intentionally performs unaligned accesses in `mm/maccess.c`, the module loader, and string routines, so forcing it on floods the boot with thousands of false positives before any test runs).
3. Preserved from Increment 02: `FORTIFY_SOURCE`, `HARDENED_USERCOPY`, `SLUB_DEBUG`, `PAGE_POISONING`, `INIT_ON_ALLOC_DEFAULT_ON`, `STRICT_KERNEL_RWX`, `STRICT_MODULE_RWX`, `LOCKUP_DETECTOR`, `SOFTLOCKUP_DETECTOR`, `DETECT_HUNG_TASK`, `MODVERSIONS`.
4. `CONFIG_DEBUG_INFO=n` and `CONFIG_DEBUG_INFO_BTF=n` disable only DWARF/BTF (saving RAM/disk under the 4-CPU / 8-GiB limit); stack traces use `KALLSYMS_ALL` + `FRAME_POINTER`. `DEBUG_PAGEALLOC` is mutually exclusive with KASAN in 6.1 Kconfig and is superseded by `PAGE_POISONING` + `slub_debug=FZPU` + KASAN.
5. The VM boots directly via QEMU `-kernel vmlinuz -initrd initramfs.cpio.gz -append ...`; built kernels and `.ko` binaries are never committed to Git.

### 2.3. Positive-Control Detector Self-Test (Isolated Boot)
1. `vm/selftest/qnex_debug_selftest.c` refuses to load without `arm=1` and runs **only** in a separate `qnex.mode=selftest` boot with its own fresh `selftest.qcow2` and separate `selftest-serial.log`; `qnex.ko` is not loaded in that boot.
2. It intentionally triggers: an `A→B→A` lock order on two free mutexes in one thread (lockdep `possible circular locking dependency detected` **without** an actual deadlock), `1U << 40` and `arr[7]` on a stack `int[4]` (UBSAN `shift-out-of-bounds` and `array-index-out-of-bounds`; `arr[7]` also crosses the stack redzone, so KASAN reports `stack-out-of-bounds` and suppresses the subsequent 32-byte `kmalloc` overread under its default single-shot mode).
3. The lockdep check runs **before** KASAN because a KASAN report calls `add_taint(TAINT_BAD_PAGE, LOCKDEP_NOW_UNRELIABLE)` (`mm/kasan/report.c`), which disables lockdep. `panic_on_warn` is omitted in the self-test boot; the module is unloaded normally via `rmmod`. Its log is kept separate from `qnex` cleanliness evaluation.

### 2.4. 8×3 WAL Crash Matrix via `/dev/qnex` with SysRq Hard Reset
1. The main boot (`qnex.mode=main`) uses `slub_debug=FZPU page_poison=1 init_on_alloc=1 panic_on_warn=1 oops=panic`, `-nic none`, 2 vCPU, 2 GiB RAM, fresh 64 MiB `data.qcow2`.
2. Test state lives on `/dev/vda` itself (surviving SysRq `b`):
   - extent 1 (`720896`): `CtrlBlock` (8 KiB, CRC32C + SECDED) holding `(fp, rep, stage, commit_durable, seeds, acked_writes_before, region_streebog512)`;
   - extent 2 (`786432`): table of 24 × `ResultRecord` (256 B each, CRC32C);
   - extent 3 (`851968`): `PHASE3` boot marker branching `/init` after reset;
   - extent 4 (`917504`): WAL crash target extent (quantum #3 at `942080`);
   - extent 5 (`983040`): sentinel extent checking for collateral writes.
3. Each `(fp, rep)` run first writes a baseline extent (`seed_base` + `q_old` in quantum #3) via `WalEngine` over `/dev/qnex`, arms `CtrlBlock.stage=1`, and issues `write_quantum(TARGET_QUANT, q_new)`. At `FaultPoint fp`, the hook prints `CRASH_RESET_NOW` and immediately triggers SysRq `b` (with an `/init` fallback reset).
4. On reboot `/init` sees `PHASE3` and runs `test_wal_vm --recover`:
   - read-only `verify` before replay + bitwise Streebog-512 comparison of `[0, 1 MiB)` (superblocks + entire WAL + extents 0..5) across `verify`;
   - no torn quantum and all 7 neighboring quanta of the extent intact;
   - `fp=1` (`AfterWalData`: `PREPARED` header and payload written, explicit `sync` not yet called) and `fp=2` (`AfterWalFlush`: `sync` completed): header on disk is `PREPARED`, replay ignores it (`applied_now=0`), old data preserved; `fp=3`: either complete old or complete new; `fp=4..8`: acknowledged write applied exactly once (`applied_now=1` for `4..6`, `0` for `7..8` where WAL is already `APPLIED`);
   - second `replay` → `applied_now=0`, `committed_found=0`, identical extent hash;
   - read-only `verify` after replay + region immutability and sentinel integrity.
5. The host audits the entire `serial.log` across all 25 boots: exactly 24 `CRASH_RESET_NOW`, 24 `CRASH_CASE_RESULT` (3 per fault point), `CRASH_MATRIX_8x3_ALL_PASS`, and zero `BUG/Oops/WARNING/Call Trace/KASAN/UBSAN/KFENCE/lockdep` findings.

## 3. Consequences
- KASAN, UBSAN, and lockdep are active and proven to catch controlled faults; all ABI/ownership regressions (including the 8,000-op acquire race and the 4-thread real 8-KiB I/O race — 1,000 txns) and all 24 hard-reset WAL scenarios run under sanitizers.
- The VM, overlays, kernel build tree, and temporary containers are deleted after log export; the `ai.lan` host remains unchanged.

## 4. Rollback
Branch `squfs-r1-r2-increment-03` is isolated; rollback is deleting the branch/worktree and `/mnt/array/qnex/squfs-r1r2-03` on `ai.lan`.

---
[KUZNETS] · [ZASLON]
