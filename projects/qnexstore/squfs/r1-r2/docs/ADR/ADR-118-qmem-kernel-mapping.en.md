# ADR-118 — QNEXQMEM kernel mapping (kmod): НХ-022 port into qnex_qmem.ko, per-superblock contexts

- **Date:** 2026-12-17 · **Status:** ACCEPTED · **Branch:** `squfs-autonomous-qmemkmod`
- **Normative basis:** `SQUFS-CANON-v1` (A.3.1.g — GF(2) duplet pairing; block C — kernel data path mandatory for mounted I/O), ADR-110 (user-space QNEXQMEM core, differential etalon), ADR-107 (CMPXCHG ownership epochs), `kernel/qnex-uapi/uapi.c` (canon v2.0 4.3/4.4, НХ-022 lifecycle, НХ-024 descriptor ABI, НХ-108 layout rules, НХ-114 wipe), `docs/qtafs-inheritance-matrix.md` (stage 2 plan)

## 1. Context

ADR-110 ported the QNEXQMEM mechanics into user space (`squfs::qmem::Qmem`) and explicitly deferred the kernel mapping (`QNEX_FEAT_QMEM_MAP`, page-ioctl group) to a dedicated wave. This wave implements the mapping. Mandatory integration requirement: **per-superblock/contextual state instead of the global `g_ctx`** — `kmod/qnex.c` (R1-R2-02) holds a single global context (one attach, one device), which is unacceptable for multiple superblocks/instances.

## 2. Decision

### 2.1. Module `kmod/qnex_qmem.c` → `qnex_qmem.ko`, device `/dev/qnex_qmem`

Port of uapi.c mechanisms onto the ADR-110 GF(2) core:

1. **Capability**: `QNEX_FEAT_QMEM_MAP` advertised via `QMEM_IOC_NEGOTIATE` (hello struct of `qnex_uapi_v1.h`); `active_data_path = KERNEL` when accepted.
2. **Page-ioctl group** (duplet-page mapping per uapi.c canon): `QMEM_IOC_ALLOC` (IDLE→MAPPING), `QMEM_IOC_PAGE_WRITE` (commit MAPPING→ACTIVE; bytes [0,64) of the 128-byte page = duplet payload h1 — the kernel computes twin = P·h1 and writes all 9 planes; bytes [64,128) = per-slot metadata tail), `QMEM_IOC_PAGE_READ` (quorum reconstruction with up to 4 lost planes, else `-EIO`), `QMEM_IOC_FREE` (ACTIVE→TEARDOWN→IDLE, generation++), `QMEM_IOC_DESCRIBE`.
3. **State machine** (per the wave requirement, uapi.c НХ-022 discipline): `IDLE → MAPPING → ACTIVE → HEAL → TEARDOWN`, plus `QUARANTINED` as the error-containment sink (exit only via wipe). Allowed-transition table; anything else `-EPERM` with state preserved, out-of-range `-EINVAL` (CBMC boundary from uapi.c T-011).
4. **Domain quotas 512** (Э2): per-context `domain_used[8]`, hard `-EDQUOT` at ≥512, backpressure `-EAGAIN` at ≥7/8 (448), pool exhaustion `-ENOSPC`.
5. **ABA generations**: `generation` tag on the slot (64-bit control word never crosses a cache line, НХ-108), bumped on every release; the 128-bit handle carries `id | generation | epoch | owner | rights`; generation or epoch mismatch → `-ESTALE`.
6. **Reaper**: timeout reaper (MAPPING/HEAL stuck longer than 5 s forced TEARDOWN→IDLE with quota refund; periodic module timer + explicit `QMEM_IOC_REAP`) and teardown reaper (`CTX_DESTROY` and module exit free everything, including leaks).
7. **Other uapi.c ports**: `HANDOFF` (domain quota move, epoch++), `CANCEL` (abort MAPPING/HEAL, event accounted exactly once), `WIPE` (НХ-114: revoke → memzero_explicit → zero confirmation → reuse), `TELEPORT` (lane ownership handoff, epoch++, ADR-107 semantics), `VERIFY`/`HEAL`/`OBJ_HEAL` (etalon quorum paths).
8. **GF(2) core**: P permutation seed 20261215 — one shared const table initialised in `module_init` (stateless, read-only; differential vectors never depend on instance state). Plane records byte-exact with the etalon `Duplet` (144 B). Fault injection (`CORRUPT`, `CORRUPT_BOTH`) reproduces the qtafs vectors verbatim; `CORRUPT` with plane 9..17 is a test-only twin-damage primitive for a single plane (without it the two stock primitives cannot break the 5-of-9 quorum: `corrupt_both` yields twin groups of 4/5, and the larger one is always ≥5).

### 2.2. Per-superblock state (mandatory requirement)

- A `qmem_ctx` context = superblock instance: own bank (512×9×144 B), slot table, domain quotas, epoch counter, statistics. Creation/destruction via `QMEM_IOC_CTX_CREATE/DESTROY` (`CAP_SYS_ADMIN`).
- Lookup: by `ctx_id` in the context registry (superblock-list analog; `mutex` + `kref` protection — destroy/unload does not free memory while ioctl references are alive), inside the context by handle (slot id + ABA generation + epoch).
- No global mutable device state: the registry is enumeration infrastructure, the reaper timer is infrastructure; no data-path state is shared.

### 2.3. CPU↔kernel differential tests

`tests/test_qmem_kmod_diff.cpp` and `tests/test_qmem_kmod_lifecycle.cpp` (helper `tests/qmem_kmod_util.h`) run **the same vectors** (seed 20261215, 512×9 bank, qtafs corruption scenarios) through the `squfs::qmem::Qmem` etalon and through the kmod in the VM, comparing byte-exactly: quorum reads, `verify` counters, `healed` counters, post-heal fetch, teleport epochs, and the refusal with fewer than 5 valid planes (etalon `-1`, kernel `-EIO`). Lifecycle coverage: map/unmap, ABA (slot reuse with a live tag → `-ESTALE`), quota (backpressure `-EAGAIN` at 448, 512th ok, 513th `-ENOSPC`), cancel-once, reaper after ageing + teardown with leaks, wipe path, 4-thread race.

## 3. Consequences

- VM contour `vm/vm-qmem-*.sh`: debug kernel KASAN+UBSAN+lockdep (kernel-debug.config), 2 boots with a SysRq hard reset between phases, network=none, panic_on_warn, serial.log audit (0 KASAN/UBSAN/lockdep/BUG/Oops/WARNING); modules and `/dev/qnex*` exist only in the VM; ai.lan cleaned up after runs.
- `qnex.ko`/`qnex_skel.ko` unchanged; `kmod/squfs_vfs_ro.c` and the RW VFS zone untouched; Makefile changes are line additions only.
- Deliberate deviations from uapi.c: TEARDOWN is a synchronous pass-through state (externally observable via reaper/destroy), HANDOFF executes on ACTIVE without a TRANSIT step (cancel/reaper cover MAPPING/HEAL), the SECDED integrity field is reserved (SECDED wave is separate, see ADR-110 §3).
- Parallel-wave zones: `squfs_vfs_rw*` does not exist in this base; if it appears, the zones do not intersect.

## 4. Rollback

Isolated branch; files are new (except two Makefiles — line additions), reverting the commits rolls back the wave entirely.

---
[KUZNETS]
