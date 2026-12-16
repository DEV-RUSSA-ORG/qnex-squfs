# ADR-107 — Minimal `/dev/qnex` Kernel Data Path and CMPXCHG Ownership Epoch (Increment R1–R2-02)

- **Date:** 2026-12-16 · **Status:** ACCEPTED · **Branch:** `squfs-r1-r2-increment-02`
- **Normative base:** `SQUFS-CANON-v1.en.md` (C,1; Invariants 1, 2), Increment R1–R2-02 order (one disposable VM on `ai.lan`, priority A)

## 1. Context
Verify a minimal safe vertical slice of the kernel ABI and block I/O on a synthetic device inside a disposable VM, without DMA, VFS, or production QNEXQMEM.

## 2. Decision

### 2.1. Strict Allowed-Device Boundary
`QNEX_IOC_ATTACH` accepts an open block-device fd and rejects (`-EINVAL`/`-EOPNOTSUPP`) everything except:
1. `brd` (`/dev/ram*`, major 1);
2. `loop` (`/dev/loop*`, major 7);
3. `virtio-blk` (`/dev/vd*`, parent bus `virtio`).

SCSI/SATA (`sd`), NVMe, device-mapper, md, iSCSI, FC, USB, regular files, and character devices are refused. The device is claimed exclusively (`FMODE_EXCL`). The module is never loaded on the `ai.lan` host.

### 2.2. CMPXCHG Ownership Epoch
1. Ownership state lives in `atomic64_t owner_epoch`: upper 32 bits = `epoch`, lower 32 bits = `owner_id` (`0` = free).
2. `ACQUIRE`, `TRANSFER`, `RELEASE` use `atomic64_cmpxchg` (`LOCK CMPXCHG` on x86_64); every transition increments `epoch` by 1.
3. Each `open("/dev/qnex")` creates an independent `struct qnex_file`. After `TRANSFER`, the new owner binds its known `(epoch, owner_id)` tuple to its own fd; other fds cannot use that tuple (`-EACCES`).
4. Closing an fd (`release()`, including `_exit(1)`/`SIGKILL`) auto-releases ownership via `cmpxchg` with an epoch increment; a stale fd cannot release a newer owner.
5. `WRITE` with a stale epoch or wrong `owner_id` is rejected (`-EACCES`) **before** any bio is issued; `rejected_stale` is incremented.

### 2.3. Block I/O and ACK Boundary
1. Lengths are strictly `8192` B (quantum) or `65536` B (extent); offsets are 8 KiB-aligned, full extents 64 KiB-aligned. Other sizes/alignment → `-EINVAL`.
2. Buffers use physically contiguous `alloc_pages_exact(65536)`; user pointers are checked via `access_ok` + `copy_from_user`/`copy_to_user` (`-EFAULT`).
3. Partial 8 KiB writes perform read-modify-write of the full 64 KiB extent (`submit_bio_wait` READ → merge → `submit_bio_wait` WRITE).
4. After a successful write, `blkdev_issue_flush(bdev)` runs before returning **ACK** (`ack_seq`). Write or flush errors return `-EIO` with no false ACK.
5. Fault injection (`QNEX_IOC_SET_FAULT`): `WRITE_EIO` (pre-bio, old data untouched), `FLUSH_EIO` (write reached device, flush unacknowledged).

### 2.4. SQUFS01 WAL Integration and In-Kernel Streebog
1. `Image::open_qnex_block` routes `read_at`/`write_at`/`sync` through `/dev/qnex`, so the increment-01 `WalEngine` runs unchanged on `/dev/vda` and `/dev/loop0`.
2. The `>= 640 KiB` data-area boundary for file extents is enforced by `WalEngine`; the raw block ioctl permits 8 KiB-aligned I/O across the volume (superblocks, WAL, data).
3. Kernel Streebog-256 (`QNEX_IOC_HASH_STREEBOG`) uses the stock `streebog_generic` Crypto API module, normalized to RFC 6986 byte order and verified byte-for-byte against `libgcrypt`.

### 2.5. VM Debug Checks
- VM kernel: Debian `6.1.0-50-amd64` (`6.1.176-1`), booted from an extracted `vmlinuz` + initramfs (nothing installed on the host).
- Active checks: `slub_debug=FZPU`, `page_poison=1`, `init_on_alloc=1`, `panic_on_warn=1`, `oops=panic`, `CONFIG_DEBUG_LIST`, `CONFIG_FORTIFY_SOURCE`, `CONFIG_HARDENED_USERCOPY`, `CONFIG_STRICT_KERNEL_RWX`, `CONFIG_STRICT_MODULE_RWX`, `LOCKUP_DETECTOR`, `DETECT_HUNG_TASK`.
- **Unavailable in stock Debian kernel** (`# CONFIG_... is not set` in `/boot/config-6.1.0-50-amd64`): `CONFIG_KASAN`, `CONFIG_UBSAN`, `CONFIG_PROVE_LOCKING` / `CONFIG_DEBUG_LOCK_ALLOC` (lockdep), `CONFIG_DEBUG_PAGEALLOC`, `CONFIG_DEBUG_OBJECTS`, `CONFIG_DEBUG_KMEMLEAK`, `CONFIG_FAULT_INJECTION`. Building a custom KASAN/lockdep kernel is out of scope for increment 02 and proposed as a separate gate.

## 3. Consequences
- Inside the disposable VM on `ai.lan`, the following passed: 10 load/unload cycles, ABI contract and negative tests, a 4-thread race (800 ops), stale-owner rejection, I/O errors without false ACK, hard SysRq VM reset after ACK with mismatch-free WAL recovery, and zero `BUG/Oops/WARNING/Call Trace` across both boots.

## 4. Rollback
Branch `squfs-r1-r2-increment-02` is isolated; the module and VM were deleted after log export.

---
[KUZNETS] · [ZASLON]
