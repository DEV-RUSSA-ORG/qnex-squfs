# SQUFS01 Format Specification (Version 1, Increment R1–R2-01)

**Status:** implemented and test-verified · **Geometry:** quantum **8192 B (8 KiB)**, extent **65536 B (64 KiB)**

## 1. Image Layout
| Offset | Size | Purpose |
|---|---|---|
| `0x000000` (0 B) | 8 KiB (2048 B SB + zeros) | Primary superblock |
| `0x010000` (64 KiB) | 8 KiB (2048 B SB + zeros) | Backup superblock |
| `0x020000` (128 KiB) | 512 KiB (64 quanta) | WAL: 7 slots of 9 quanta (72 KiB); quantum 63 reserved |
| `0x0A0000` (640 KiB) | `(total_bytes - 655360)` | Data area: strictly 64 KiB extents |

Minimum image size: `655360 + 8 * 65536 = 1,179,648` B; size must be a multiple of 65536 B.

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
| 64 | `data_offset` | u64 | `655360` |
| 72 | `extent_count` | u64 | `(total_bytes - 655360) / 65536` |
| 80 | `label[32]` | char[32] | Volume label (NUL-terminated) |
| 112 | `seq` | u32 | Initial `1` |
| 116 | `reserved_geom[8]` | u32[8] | `0` (geometry reserve) |
| 148 | `secded` | u8 | XOR fold of `secded_words` over `[0..20) + [24..148)` (with `secded=0`); fast reject |
| 149 | `reserved1[11]` | u8[11] | `0` |
| 160 | `streebog256[32]` | u8[32] | Streebog-256 over `[0..160)` (with `streebog256=0`), RFC 6986 order |
| 192 | `secded_words[36]` | u8[36] | Hamming(39,32) code byte per 32-bit word of the body (little-endian); single-bit errors corrected, double-bit detected (never mis-fixed) |
| 228 | `reserved2[1820]` | u8[1820] | `0` |

## 3. WAL: `WalTxnHeaderV1` (8192 B) + 8 Payload Quanta
| Offset | Field | Type | Description |
|---|---|---|---|
| 0 | `magic[8]` | u8[8] | `SQUFSW1\0` |
| 8 | `version` | u32 | `1` |
| 12 | `state` | u32 | `1=PREPARED`, `2=COMMITTED`, `3=APPLIED` (covered by CRC) |
| 16 | `seq` | u64 | Monotonic transaction number (`1, 2, …`) |
| 24 | `extent_offset` | u64 | Target extent (`>= 655360`, multiple of 65536) |
| 32 | `valid_mask` | u32 | Bits `0..7`: which extent quanta are updated |
| 36 | `header_crc32c` | u32 | `crc32c([0..36)) ^ crc32c([40..400))` |
| 40 | `quanta[8]` | 8 × 40 B | `crc32c` (4 B) + `streebog[32]` + `offset_in_extent` (4 B) |
| 360 | `extent_streebog[32]` | u8[32] | Streebog-256 over 64 KiB (invalid quanta = zeros) |
| 392 | `secded` | u8 | XOR fold of `secded_words` over `[0..36) + [40..392)` (with `secded=0`); fast reject |
| 393 | `reserved_pad[7]` | u8[7] | `0` (covered by `header_crc32c`) |
| 400 | `secded_words[97]` | u8[97] | Hamming(39,32) code byte per 32-bit word of the body (little-endian) |
| 497 | `reserved[7695]` | u8[7695] | `0` |

## 4. Write and Recovery Protocol
1. Write `PREPARED` (zero old header → 8 payload quanta → header) → `fdatasync`.
2. Write `COMMITTED` (full header quantum with recomputed CRC32C/SECDED) → `fdatasync` → **ACK**.
3. Merge valid quanta with current extent → write 64 KiB → `fdatasync`.
4. Write `APPLIED` → `fdatasync`.
5. `replay()` applies only valid `COMMITTED` entries in `seq` order after verifying CRC32C + Streebog-256 of every quantum and the extent; a second `replay()` leaves the image unchanged.

## 5. Hash Byte Order
All multi-byte integers are little-endian. Streebog-256/512 digests are stored in **canonical RFC 6986 §10 byte order** (the `squfs::streebog256/512` wrapper reverses libgcrypt's little-endian output).
