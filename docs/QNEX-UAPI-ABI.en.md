# QNEX-UAPI v1.0 Specification (`/dev/qnex` Skeleton, Increment R1–R2-01)

## 1. Purpose and Ownership Boundary
`qnex-uapi` is the versioned contract between the Linux kernel (`/dev/qnex` module) and `squfs` user space.
- **Mandatory data path (mounted I/O):** kernel data path only (`QNEX_DATA_PATH_KERNEL`).
- **User-space `libqnexqmem`:** strictly offline recovery (`QNEX_DATA_PATH_USER_RECOVERY_ONLY`), **never** a substitute for the kernel data path when mounted.

## 2. `qnex_abi_hello` Structure (80 B)
| Offset | Field | Type | Direction | Description |
|---|---|---|---|---|
| 0 | `magic` | u32 | in | `0x514e4558` (`"QNEX"`) |
| 4 | `abi_major` | u16 | in | `1` |
| 6 | `abi_minor` | u16 | in | `0` |
| 8 | `struct_size` | u32 | in | `80` (`sizeof(struct qnex_abi_hello)`) |
| 12 | `flags` | u32 | in | `0` (other values → `-EINVAL`) |
| 16 | `requested_features` | u64 | in | Requested feature mask |
| 24 | `kernel_features` | u64 | out | Kernel-supported mask |
| 32 | `accepted_features` | u64 | out | `requested & kernel_features` |
| 40 | `active_data_path` | u32 | out | `1` (`KERNEL`) or `0` (`NONE`) |
| 44 | `status` | s32 | out | `0` or negative `errno` |
| 48 | `reserved[4]` | u64[4] | out | `0` |

## 3. Feature Bits
| Bit | Macro | Purpose | In `qnex_skel` |
|---|---|---|---|
| 0 | `QNEX_FEAT_QMEM_MAP` | Kernel-pinned 8 KiB quantum buffers | Yes |
| 1 | `QNEX_FEAT_WAL_DMA` | In-kernel WAL ring / DMA | No |
| 2 | `QNEX_FEAT_SQUFS01` | SQUFS01 (8K/64K) block layer | Yes |
| 3 | `QNEX_FEAT_GOST_STREEBOG` | Hardware/kernel Streebog acceleration | Yes |
| 4 | `QNEX_FEAT_PQC_LINK` | In-kernel PQC link context | No |
| 5 | `QNEX_FEAT_KERNEL_BLOCK_IO` | Synchronous 8K/64K block I/O via `/dev/qnex` (increment 02, loop/ram/virtio only) | No (`qnex.ko`: yes) |
| 6 | `QNEX_FEAT_EPOCH_OWNERSHIP` | Atomic CMPXCHG ownership acquire/transfer/release (increment 02) | No (`qnex.ko`: yes) |

## 4. IOCTLs
- `QNEX_IOC_GET_ABI` = `_IOR('q', 0x01, struct qnex_abi_hello)` — query version and masks without activating a path.
- `QNEX_IOC_NEGOTIATE` = `_IOWR('q', 0x02, struct qnex_abi_hello)` — negotiate features.

## 5. Negotiation Rules
1. `magic != "QNEX"`, `struct_size != 80`, or `flags != 0` → `-EINVAL`, `active_data_path = NONE`.
2. `abi_major != 1` → `-EPROTONOSUPPORT`, `active_data_path = NONE` (silent degradation forbidden).
3. `accepted_features = requested_features & kernel_features`.
4. `active_data_path = KERNEL` only if `QNEX_FEAT_QMEM_MAP` is set in `accepted_features`; otherwise `NONE`.

## 6. Safe `qnex_skel` Skeleton (Increment 01)
- Registers only misc device `/dev/qnex_skel` (mode `0600`).
- Registers no block devices, opens no volumes, performs no disk I/O.
- Shared `kmod/qnex_skel_logic.h` logic is verified by the `test_abi_negotiation` contract test.

## 7. Increment 02 Extension: `/dev/qnex` (`kmod/qnex.c`)
In increment 02 `active_data_path = KERNEL` is set when `QNEX_FEAT_KERNEL_BLOCK_IO` is negotiated (without claiming `QNEX_FEAT_QMEM_MAP`).

| Code | IOCTL | Struct | Purpose and errors |
|---|---|---|---|
| `0x10` | `QNEX_IOC_ATTACH` | `qnex_attach_req` | Exclusive attach of loop/ram/virtio by `blk_fd`. Other devices/files → `-EINVAL`/`-EOPNOTSUPP`; repeat → `-EBUSY` |
| `0x11` | `QNEX_IOC_DETACH` | `qnex_stats_resp` | Detach by owner or when free; foreign ownership → `-EBUSY` |
| `0x12` | `QNEX_IOC_ACQUIRE` | `qnex_owner_req` | Atomic `cmpxchg` capture; `epoch=0xffffffff` wildcard. Busy → `-EBUSY`; binds transferred token via `target_owner` |
| `0x13` | `QNEX_IOC_TRANSFER` | `qnex_owner_req` | Transfer ownership (`QNEX_OWNER_NEW_TOKEN` or explicit token) with `epoch+1`. Stale → `-EACCES` |
| `0x14` | `QNEX_IOC_RELEASE` | `qnex_owner_req` | Release ownership with `epoch+1`. Non-owner → `-EACCES` |
| `0x15` | `QNEX_IOC_WRITE` | `qnex_io_req` | Write 8192/65536 B (8K RMW into 64K), `blkdev_issue_flush` → ACK (`ack_seq`). Stale → `-EACCES`; I/O/flush error → `-EIO` without ACK |
| `0x16` | `QNEX_IOC_READ` | `qnex_io_req` | Read 8192/65536 B without ownership (for read-only verify) |
| `0x17` | `QNEX_IOC_SYNC` | `qnex_stats_resp` | `blkdev_issue_flush` |
| `0x18` | `QNEX_IOC_SET_FAULT` | `qnex_fault_req` | Inject `WRITE_EIO` / `FLUSH_EIO` / `READ_EIO` (VM tests only) |
| `0x19` | `QNEX_IOC_HASH_STREEBOG` | `qnex_hash_req` | In-kernel Streebog-256 (`streebog_generic`), RFC 6986 byte order |
| `0x1a` | `QNEX_IOC_GET_STATS` | `qnex_stats_resp` | `reads/writes/flushes/rejected_stale/io_errors` and raw `owner_epoch` |

Closing an fd automatically releases its held ownership with an epoch increment. Details: `docs/ADR/ADR-107-kernel-data-path-epoch.en.md`.

In Increment 03 ABI v1.0 is unchanged; contract, negative, multithreaded, and 8×3 crash/recovery tests were repeated on the `6.1.176-qnex-kasan` kernel with active KASAN, UBSAN, and lockdep (`docs/ADR/ADR-108-debug-kernel-and-8x3-wal-reset-matrix.en.md`).
