# SQUFS01 Format Specification (Version 1, Increments R1–R2-01…04, Metadata rev1)

**Status:** implemented and test-verified · **Geometry:** quantum **8192 B (8 KiB)**, extent **65536 B (64 KiB)**
**Metadata:** revision **rev1** (increment R1–R2-04, ADR-109); the revision is recorded in the superblock, the `SQUFS01` magic is unchanged

## 1. Image Layout (meta_rev = 1)
| Offset | Size | Purpose |
|---|---|---|
| `0x000000` (0 B) | 8 KiB (2048 B SB + zeros) | Primary superblock |
| `0x010000` (64 KiB) | 8 KiB (2048 B SB + zeros) | Backup superblock |
| `0x020000` (128 KiB) | 512 KiB (64 quanta) | WAL: 7 slots of 9 quanta (72 KiB); quantum 63 reserved |
| `0x0A0000` (640 KiB) | K × 8 KiB | Free-extent bitmap (`QNXBM01`), K multiple of 8 |
| `0x0A0000 + K·8KiB` | T × 8 KiB | Fixed-size inode table, T multiple of 8 |
| `data_offset` | `(total_bytes - data_offset)` | Data area: strictly 64 KiB extents |

`data_offset = 655360 + (K+T)·8192` (multiple of 65536), `extent_count = (total_bytes - data_offset) / 65536`.
Minimum image size: `1,179,648` B; size must be a multiple of 65536 B. K and T are derived from
`total_bytes` and `--inodes` by `meta_compute_layout()` (deterministic, ≤ 8 convergence passes).
For `meta_rev = 0` (legacy volumes of increments 01–03, kvolinit) there is no metadata region and `data_offset = 655360`.

## 2. `SuperblockV1` (2048 B, packed, little-endian)
| Offset | Field | Type | Description |
|---|---|---|---|
| 0 | `magic[8]` | u8[8] | `SQUFS01\0` |
| 8 | `version` | u32 | `1` |
| 12 | `quantum_bytes` | u32 | Strictly `8192` |
| 16 | `extent_bytes` | u32 | Strictly `65536` |
| 20 | `header_crc32c` | u32 | `crc32c([0..20)) ^ crc32c([24..160))` |
| 24 | `uuid[16]` | u8[16] | `getrandom()` at creation |
| 40 | `total_bytes` | u64 | Total image size |
| 48 | `wal_offset` | u64 | `131072` |
| 56 | `wal_quanta` | u32 | `64` |
| 60 | `reserved0` | u32 | `0` |
| 64 | `data_offset` | u64 | Data area start (`655360` for rev0) |
| 72 | `extent_count` | u64 | `(total_bytes - data_offset) / 65536` |
| 80 | `label[32]` | char[32] | Volume label (NUL-terminated) |
| 112 | `seq` | u32 | Initial `1` |
| 116 | `meta` | `MetaLayoutV1` (32 B) | Metadata revision (ADR-109); zeros for rev0 |
| 148 | `secded` | u8 | XOR fold of `secded_words` over `[0..20) + [24..148)` (with `secded=0`); fast reject |
| 149 | `reserved1[11]` | u8[11] | `0` |
| 160 | `streebog256[32]` | u8[32] | Streebog-256 over `[0..160)` (with `streebog256=0`), RFC 6986 order |
| 192 | `secded_words[36]` | u8[36] | Hamming(39,32) code byte per 32-bit word of the body (little-endian); single-bit errors corrected, double-bit detected (never mis-fixed) |
| 228 | `reserved2[1820]` | u8[1820] | `0` |

`MetaLayoutV1`: `meta_rev` (u32; 0 = legacy, 1 = rev1), `inode_count` (u32), `bitmap_quanta` (u32, K),
`inode_quanta` (u32, T), `flags` (u32, 0), `reserved[3]`.

## 3. WAL: `WalTxnHeaderV1` (8192 B) + 8 Payload Quanta
| Offset | Field | Type | Description |
|---|---|---|---|
| 0 | `magic[8]` | u8[8] | `SQUFSW1\0` |
| 8 | `version` | u32 | `1` |
| 12 | `state` | u32 | `1=PREPARED`, `2=COMMITTED`, `3=APPLIED` (covered by CRC) |
| 16 | `seq` | u64 | Monotonic transaction number (`1, 2, …`) |
| 24 | `extent_offset` | u64 | DATA: target extent (multiple of 65536, `>= data_offset`); META: `0` |
| 32 | `valid_mask` | u32 | Bits `0..7`: which payload quanta are valid |
| 36 | `header_crc32c` | u32 | `crc32c([0..36)) ^ crc32c([40..400))` |
| 40 | `quanta[8]` | 8 × 40 B | `crc32c` (4 B) + `streebog[32]` + `offset_in_extent` (4 B) |
| 360 | `extent_streebog[32]` | u8[32] | Streebog-256 over the 64 KiB payload (invalid quanta = zeros) |
| 392 | `secded` | u8 | XOR fold of `secded_words` over `[0..36) + [40..392)` (with `secded=0`); fast reject |
| 393 | `reserved_pad0` | u8 | `0` (covered by `header_crc32c`) |
| 394 | `type` | u32 | `0=DATA` (data extent), `1=META` (metadata, increment 04); covered by `header_crc32c` |
| 398 | `reserved_pad1[2]` | u8[2] | `0` |
| 400 | `secded_words[97]` | u8[97] | Hamming(39,32) code byte per 32-bit word of the body (little-endian) |
| 497 | `reserved[7695]` | u8[7695] | `0` |

For `type=DATA`, `quanta[i].offset_in_extent = i·8192`. For `type=META` payload quantum *i* holds a
metadata quantum image and `quanta[i].offset_in_extent` = the **absolute target quantum index**
(address = value × 8192); targets are quantum-aligned offsets in `[655360, total_bytes)` (metadata
region quanta and directory quanta in data extents; superblocks and the WAL are off limits). For META,
`valid_mask` counts the targets (≤ 8).

## 4. Write and Recovery Protocol (ADR-103, unchanged)
1. Write `PREPARED` (zero old header → 8 payload quanta → header) → `fdatasync`.
2. Write `COMMITTED` (full header quantum with recomputed CRC32C/SECDED) → `fdatasync` → **ACK**.
3. Apply to the target (DATA: merge valid quanta into the extent; META: write images to target addresses) → `fdatasync`.
4. Write `APPLIED` → `fdatasync`.
5. `replay()` applies only valid `COMMITTED` entries in `seq` order after verifying CRC32C + Streebog-256 of every quantum
   and of the whole payload extent; a second `replay()` leaves the image unchanged.

## 5. Free-Extent Bitmap `QNXBM01` (8192 B quantum)
One bit per 64 KiB data extent (1 = allocated). One quantum covers 64512 extents (~3.94 TiB).

| Offset | Field | Type | Description |
|---|---|---|---|
| 0 | `magic[8]` | u8[8] | `QNXBM01\0` |
| 8 | `version` | u32 | `1` |
| 12 | `quantum_index` | u32 | Quantum index within the bitmap area |
| 16 | `base_extent` | u64 | First covered extent (`quantum_index · 64512`) |
| 24 | `capacity_bits` | u32 | `64512` |
| 28 | `used_bits` | u32 | Allocated bits in this quantum |
| 32 | `streebog256[32]` | u8[32] | Streebog-256 over the whole quantum (field zeroed for computation) |
| 64 | `reserved[64]` | u8[64] | `0` |
| 128 | `bits[8064]` | u8[8064] | Bitmap, LSB of byte 0 = first extent |

## 6. Inode Table (256 B records, 32 records per quantum)
Slot 0 = NULL, slot 1 = root directory. A free record is all zeros (no checksum stored).

| Offset | Field | Type | Description |
|---|---|---|---|
| 0 | `state` | u32 | `0` = free, `1` = used |
| 4 | `mode` | u32 | `S_IFMT \| permissions` |
| 8 | `uid` | u32 | Owner |
| 12 | `gid` | u32 | Group |
| 16 | `size` | u64 | File: bytes; directory: sum of record bytes |
| 24 | `atime` | u64 | Unix seconds |
| 32 | `mtime` | u64 | Unix seconds |
| 40 | `ctime` | u64 | Unix seconds |
| 48 | `nlink` | u32 | Directory: 1 + number of subdirectories |
| 52 | `extent_count` | u32 | Valid extent pointers (≤ 8) |
| 56 | `extents[8]` | u32[8] | Data-area extent indices, `0xffffffff` = none |
| 88 | `streebog256[32]` | u8[32] | Streebog-256 over the record (field zeroed for computation) |
| 120 | `reserved[136]` | u8[136] | `0` |

Direct extents only: max file/directory size in rev1 = 512 KiB.

## 7. Directories `QNXDIR01` (8192 B quantum, up to 8 extents)
Variable-length records, densely packed with 8-byte alignment. Quantum header:

| Offset | Field | Type | Description |
|---|---|---|---|
| 0 | `magic[8]` | u8[8] | `QNXDIR01` |
| 8 | `version` | u32 | `1` |
| 12 | `flags` | u32 | `0` |
| 16 | `ino` | u64 | Owning directory inode |
| 24 | `entry_count` | u32 | Records in this quantum |
| 28 | `used_bytes` | u32 | Bytes used in the entries area |
| 32 | `streebog256[32]` | u8[32] | Streebog-256 over the whole quantum (field zeroed for computation) |
| 64 | `reserved[64]` | u8[64] | `0` |
| 128 | `entries[8064]` | u8[8064] | Records |

Record: `DirEntryHeadV1` (40 B) = `ino` (u32), `name_len` (u16), `flags` (u16; `1`=file, `2`=directory),
`name_hash[32]` (Streebog-256 of the name bytes), then the name bytes, then padding to an 8-byte boundary
(`entry_total = (40 + name_len + 7) & ~7`). A full quantum spills into the next quantum of the same
extent; a full extent allocates a new one via the bitmap; quanta emptied by removal are reused.
`.` and `..` are virtual and never stored. Quanta of an allocated extent are formatted lazily: on
growth only the receiving quantum is sealed, the rest stay all-zero and are treated as empty on
load/verify until first written.

## 8. Namespace Operations and WAL META (Increment R1–R2-04)
Each `create/mkdir/link/unlink/rename/truncate` operation collects the dirty metadata quanta
(bitmap, inode table, directory quanta; ≤ 8 per operation) and writes them as one META transaction
through the shared protocol of § 4. Recovery: § 5 (META branch). Error mapping:
`ENOSPC` (no extents/inodes/directory space), `EEXIST`, `ENOENT`, `EROFS`, `EIO`, `EINVAL`.

## 9. Snapshots and rollback (increment R1-R2-06, ADR-116)
A namespace consistency point: a full copy of the metadata (K bitmap quanta + T inode-table quanta + D written directory quanta) in a run of contiguous data extents; the manifest is the last quantum of the run.

**Anchor** (2 quanta at offsets 8192 and 16384, alternating by `seq`): `magic[8]="QNXSNCT1"`, `version`, `seq` (A/B selection on torn writes), `head_qidx` (absolute quantum index of the head manifest; `0xffffffff` = empty), `snap_count`, `volume_epoch`, `streebog256[32]` (over the whole quantum, field zeroed).

**Manifest** `QNXSNP01` (8 KiB): `magic[8]`, `version`, `name_len`, `name[48]`, `created_unix`, `wal_epoch` (last acked WAL seq at creation), `bm_quanta` (K), `in_quanta` (T), `dir_quanta` (D), `payload_extent0`, `payload_extents`, `prev_qidx`/`prev_valid` (newest-first chain), `payload_quanta` (K+T+D), `streebog256[32]`, then `entries[D]` of 8 bytes each: `{target_qidx u32, ino u32}`. Payload layout: linear quanta `[0,K)` bitmap, `[K,K+T)` inode table, `[K+T,K+T+D)` directory quantum images in entries order.

**Protocol:** creation journals the manifest as a `WAL_TYPE_SNAPSHOT` transaction (type=2, payload = 1 quantum, `quanta[0].offset_in_extent` = absolute manifest quantum index); visibility arrives with the anchor store (direct write+fdatasync, A/B). Delete relinks the predecessor (anchor or manifest) with the same transaction. Rollback restores images in `WAL_TYPE_META` batches (<=8 quanta; inode table/directories first, **bitmap strictly last**), frees the truncated snapshots' runs (WAL-zeroing included) and erases the whole WAL region. A repeated rollback to the same target yields a byte-identical image. File data is not copied (rev1 never rewrites data in place; COW protection is via CAS pins, ADR-113).

## 10. Hash Byte Order
All multi-byte integers are little-endian. Streebog-256/512 digests are stored on disk in the **byte order reversed
relative to the canonical RFC 6986 §10 print**: the kernel `streebog_generic` output (and the RFC print) is
canonical, while the `squfs::streebog256/512` wrapper reverses libgcrypt's native output into this on-disk
representation (ADR-115 §2.3 finding; this section previously described the desired rather than the actual order —
fixed by the integration wave). `squfs_ro` reverses every kernel digest before comparing it with on-disk bytes;
the empty-message KAT verifies the unwrapped canonical output. The snapshot manifest `QNXSNP01` and the anchor
`QNXSNCT1` follow the same order.

## 11. Legacy
`meta_rev = 0` (increment 01–03 images, kvolinit) keeps opening the old way: `data_offset = 655360`,
the WAL holds only DATA transactions, and the `type` field of old headers reads as `0` (zeros in `reserved_pad`).
There is no backward compatibility with the old QNEXFS01 format.
