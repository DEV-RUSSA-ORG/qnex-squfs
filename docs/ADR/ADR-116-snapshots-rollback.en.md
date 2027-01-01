# ADR-116 — SQUFS01 snapshots, rollback and recovery: WAL_TYPE_SNAPSHOT, A/B anchor, manifest chain

- **Date:** 2026-12-17 · **Status:** ACCEPTED
- **Normative base:** `SQUFS-CANON-v1.ru.md` (invariant 1 — rollback only via the journal; A.3 — CAS); ADR-103 (WAL protocol), ADR-109 (metadata rev1), ADR-113 (CAS: snapshot_pin/unpin)

## 1. Context
Increments 01–05 built the 8K/64K geometry, idempotent-replay WAL, rev1 metadata (bitmap/inode/QNXDIR01) and the CAS layer with snapshot pins and GC. The format still had no namespace consistency point: no snapshots, no rollback. Stage 1.V adds user snapshots with crash consistency (a crash yields "snapshot either exists or not"), read-only snapshot access, idempotent rollback, explicit-only deletion, reuse of `CasStore::snapshot_pin/unpin` for COW protection of CAS addresses, and deterministic metadata fuzzing.

## 2. Decision
1. **Volume slots — geometry unchanged.** Quanta 1 and 2 of the superblock extent (offsets 8 KiB / 16 KiB; the superblock occupies 2048 bytes of quantum 0 and the remainder was never used) hold two alternating `SnapAnchorV1` images (8 KiB, magic `QNXSNCT1`, Streebog-256, `seq` field). The valid image with the higher `seq` wins — A/B torn-write safety, same scheme as primary/backup superblocks. Anchor writes are direct `write_at` + `fdatasync` (outside WAL, like superblocks).
2. **Consistency point = full metadata copy.** A snapshot copies into a run of data extents: all K bitmap quanta, all T inode-table quanta and every **written** directory quantum (unwritten lazy quanta are skipped — at restore they stay all-zero and decode as empty). The run is a **contiguous window** (`Bitmap::alloc_run`): the manifest addresses it as (extent0, count). The bitmap is captured **after** run allocation — the snapshot's own image must keep its payload allocated (rollback restores exactly this bitmap).
3. **Manifest `QNXSNP01` (8 KiB)** — the last quantum of the run: name (<=48), creation time, `wal_epoch` (last acked WAL seq), K/T/D, run address, `prev_qidx/prev_valid` (newest-first chain), table `SnapDirEntV1[D]` {target_qidx, ino} mapping copied dir quanta back to live targets. Streebog-256 over the whole quantum. Every payload quantum carries its own standard structure checksum (bitmap/inode/dir) — the payload is self-validating.
4. **WAL_TYPE_SNAPSHOT = 2.** The only WAL protocol extension: payload = one manifest quantum image, `quanta[0].offset_in_extent` = absolute target quantum index. Replay applies it via the META branch (image to absolute address). Manifest create and chain relink are journaled with this type.
5. **Visibility = anchor.** Create phase order: (bitmap allocation commit) -> payload via DATA transactions -> manifest (WAL_TYPE_SNAPSHOT) -> anchor store. A crash at any point before the anchor leaves the snapshot invisible (allocated extents may leak — never overwrite foreign data). "Snapshot either exists or not."
6. **Rollback.** Order: anchor cut (invalidating all newer snapshots) -> free their runs (WAL-zeroing + bitmap commit; zeroing preserves the rev1 invariant "recycled extents are all-zero", without which the lazy directory format breaks) -> restore images via WAL_TYPE_META batches of <= 8 quanta: **inode table and directories first, the bitmap area strictly last** (the current bitmap is a superset of the snapshot's references, so every intermediate combination passes cross-checks; no hybrid states) -> `load_meta()` -> erase the WAL (the whole region, else a repeated rollback is not byte-idempotent). A repeated rollback to the same target is a byte-for-byte no-op. A crash between batches is completed by replay; the hybrid is consistent and a re-issued rollback converges.
7. **Snapshot reads** — `SnapshotView` (read-only, works on a RO-opened image): imports payload bitmap/inode, decodes directories from payload images via the ents table, reads file bytes from shared data extents (rev1 never rewrites file data in place; content protection on the CAS tier is point 8).
8. **CAS COW protection (ADR-113 reuse).** `Fs::snapshot_create/rm/rollback(name, CasStore*)`: payload images are `put()` (dedup with byte-exact verification) and `snapshot_pin()`; delete/truncate `snapshot_unpin()` addresses re-derived from the immutable payload. Pins are runtime-only, not serialized into the index.
9. **Deletion is explicit only.** `snapshot rm`; namespace operations and rollback never remove the target snapshot. Delete: relink the predecessor (anchor or manifest — WAL_TYPE_SNAPSHOT) -> free the run (zeroing included).
10. **Base-operation defects found by the fuzzer:** renaming a directory into its own subtree is refused (-EINVAL), otherwise the subtree detaches from the reachable tree; directory-capacity pre-checks moved from `free_bytes >= bytes` (imprecise under fragmentation) to exact first-fit simulation (`Dir::can_fit`, `Dir::would_fit_after_remove`) — otherwise an operation could fail after mutations began, leaving an orphaned inode (restores the ADR-109 "no failure points after mutations" invariant). `start_txn` reseals the header after seq assignment (the PREPARED header is self-valid); `validate_wal_header` accepts type <= WAL_TYPE_SNAPSHOT.

## 3. Consequences
- rev1 limits: a manifest holds D <= 1003 directory quanta per snapshot; the run needs a contiguous window (fragmentation -> -ENOSPC); the chain is bounded (guarded walk <= 1024 + cycle detection).
- The WAL is erased entirely on rollback — seq continues from `sb.seq`, old epochs never reapply.
- Snapshots are user-space (Fs); kmod/ABI/geometry/crypto-core unchanged.

## 4. Rollback (of this ADR)
Disabling snapshots: deleting the chain (`snapshot rm` each) returns the volume to rev1 without snapshot slots; the anchor quanta stay occupied (negligible). No backward compatibility for snapshot-bearing volumes below this code.

---
[КУЗНЕЦ] · [ЗАСЛОН]
