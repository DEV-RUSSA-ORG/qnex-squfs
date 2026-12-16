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

## 4. IOCTLs
- `QNEX_IOC_GET_ABI` = `_IOR('q', 0x01, struct qnex_abi_hello)` — query version and masks without activating a path.
- `QNEX_IOC_NEGOTIATE` = `_IOWR('q', 0x02, struct qnex_abi_hello)` — negotiate features.

## 5. Negotiation Rules
1. `magic != "QNEX"`, `struct_size != 80`, or `flags != 0` → `-EINVAL`, `active_data_path = NONE`.
2. `abi_major != 1` → `-EPROTONOSUPPORT`, `active_data_path = NONE` (silent degradation forbidden).
3. `accepted_features = requested_features & kernel_features`.
4. `active_data_path = KERNEL` only if `QNEX_FEAT_QMEM_MAP` is set in `accepted_features`; otherwise `NONE`.

## 6. Safe `qnex_skel` Skeleton
- Registers only misc device `/dev/qnex_skel` (mode `0600`).
- Registers no block devices, opens no volumes, performs no disk I/O.
- Built inside isolated Podman (`linux-headers-6.1.0-58-amd64`); never loaded into the host kernel.
- Shared `kmod/qnex_skel_logic.h` logic is verified by the `test_abi_negotiation` contract test.
