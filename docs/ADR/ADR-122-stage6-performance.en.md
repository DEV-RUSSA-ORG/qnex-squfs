# ADR-122 — Stage 6: performance — SPSC/dring, NASM hot paths, accelerator plugins, CPU<->accelerator diff tests

- **Date:** 2026-12-18 · **Status:** ACCEPTED
- **Normative base:** canon C.2.1 (NASM for every speed-critical area: GF(2) pair/unpair, CRC32C, zero-copy SPSC/MPMC rings, CMPXCHG primitives), canon E2 (>=46 MB/s), qtafs inheritance matrix (974e147: spsc.c/dring.c -> Stage 6), ADR-117 (TSan contour)

## 1. Context
Stage 6 of the SQUFS autonomous development program. Base — integrated HEAD b46be6f (r2-r6: 44/44 + TSan runs=7). Zone: `nasm/` (new), `include/squfs_spsc.h`, `src/squfs_spsc.cpp`, `include/squfs_accel.h`, `src/squfs_accel*.cpp`, `include/squfs_bench.h`, `src/squfs_bench*.cpp`, `tests/test_{spsc,accel,nasm_diff,bench}.cpp`; hot paths (`squfs_crypto/wal/cas/qmem`) — point replacement of calls with the IAccel dispatcher only; `kmod/` untouched. Four subtasks in one wave: (a) SPSC/dring; (b) NASM hot paths; (c) accelerator plugin framework; (d) bench + diff tests.

The canon demands >=46 MB/s (E2). Inherited reality: qtafs reached 46.2 MB/s *through the overhead* of per-page 128-B ioctls (1024 syscalls + a global mutex per 128-KiB batch); SQUFS runs the bio path of 8K/64K blocks, so the canon figure on a loop-file is achievable with a wide margin — the stage goal is correct rings, an honest NASM dispatcher with proven byte-exact equivalence, and a measured margin.

## 2. Decisions

### 2.1 SPSC/dring (a) — port of spsc.c/dring.c
- `SpscRing<T,N>` (`include/squfs_spsc.h`): bounded power-of-two ring, head/tail on separate cache lines (64 B), acquire/release on index publication, batch `push_some`/`pop_some` returning the actually moved count (non-blocking contract: a full/empty ring is a boundary case, not an error). The index arithmetic compiles to `lock xadd` (captured by objdump in the wave report) — the canonical CMPXCHG primitive without hand-written asm.
- `BioDring` (`src/squfs_spsc.cpp`): descriptor ring for 8K/64K bio requests — the dring.c idea of a small descriptor instead of a fat object: a 24-byte `BioDesc{offset,length,flags,seq}` (write/stop flags); payload travels through a separate arena.
- Tests: empty/full boundaries, order, batch, index wrap-around, two-thread saturation on a capacity-2 ring (200,000 items, checksum), BioDring batch of 256 + order. Mandatory TSan target (multithreaded by definition) — added to the ADR-117 contour.

### 2.2 NASM hot paths (b)
- **CRC32C** (`nasm/squfs_crc32c.asm`): two bodies — `squfs_crc32c_1way` (single SSE4.2 `crc32` chain, any length) and `squfs_crc32c_seg4_raw` (raw register of one contiguous segment). The 4-segment contiguous split (`squfs_accel_nasm.cpp::crc32c_nasm`): segment 0 carries init `0xffffffff`, segments 1..3 run zero-init, junctions joined by an exact GF(2) shift `raw <- shiftn(raw, 8*len) ^ seg`. **Chain-compression math**: `shiftn(a,N)=mulx^N(a)` via byte tables of linear operators `T_i=mulx^(2^i)` (exact composition, 33 levels), `mulx(a)=(a>>1)^(G&-(a&1))`, `G=0x82F63B78` — reflected CRC32C. Semantics confirmed by a calibration harness before any asm was written: (I1) `mulx^8t(raw(S)) == raw(S||0^t)` (zero-byte append), (I3) tables == iterated mulx for N up to 2^24, (I2) the full composition == the table implementation over 5000 random buffers up to 8 KiB. The interleaved (non-contiguous) split was **rejected**: the chain register stride (x^64) does not match the message stride (x^256) and the re-stride map is non-linear (counterexample at k=2) — which is exactly why `crc32`-instruction implementations (unlike PCLMULQDQ folding) must use contiguous segments.
- **copy** (`nasm/squfs_copy.asm`): `rep movsb` (ERMS, CPUID.7.0:EBX[9]), an AVX2 32-byte loop, an SSE2 16-byte loop with a byte tail. Dispatch: ERMS -> `rep movsb`, else SSE2.
- **GF(2)** (`nasm/squfs_gf2.asm`): `xor_blocks` (AVX2/SSE2, the workhorse of qmem-heal and CAS operators), `gf2_mul64` (PCLMULQDQ, CPUID.1:ECX[1]), `pair`/`unpair` — branchless 512-bit bit permutation (bt/sbb/shl/or). **unpair semantics use the same perm table, not inv** — as in `QubitBackend::unpair_gf2`: pair writes `twin[perm[i]]=h1[i]`, unpair reads the same positions (`h1[i]=twin[perm[i]]`).
- Runtime dispatch: CPUID at init -> body selection; shift tables built once; a per-primitive **self-check** against the C reference on deterministic vectors (including a 64-KiB buffer and an alignment sweep) runs before caps are published; on failure the plugin silently falls back to "c".
- Cross-platform: the Makefile builds NASM objects only when `uname -m=x86_64`; otherwise the whole library is the C plugin (canon: ARM64 assembler is a separate wave).

### 2.3 Plugin framework (c)
- `IAccel` (`include/squfs_accel.h`): `name/caps + crc32c/copy/xor_blocks/gf2_mul64/pair/unpair`. Caps: Crc32cSw/Hw, CopySw/Erms/Avx2, Gf2Sw/Avx2/Pclmul/Sse42.
- Registry (up to 8 plugins), `accel_init()` idempotent/thread-safe; selection: max caps, registration order as tie-break; **`SQUFS_ACCEL=<name>`** pins a plugin (tests use it to fix a comparison side; verified: `SQUFS_ACCEL=c` -> name `c`, otherwise `nasm`).
- Built-in plugins: `"c"` (portable, always) and `"nasm"` (x86_64 + SSE4.2 + self-check). The registry is open for extra plugins until init.
- Point replacements (minimal diffs): `squfs::crc32c()` -> `accel_crc32c`; WAL — the 8K combined/old_extent/merged copies; CAS — `is_xor_blocks`/`op_render` (block xor + copies); qmem — `Qmem::pair/unpair`. Nothing else in those files was touched.

### 2.4 Bench + diff tests + performance regression (d)
- `squfs-bench` CLI + `run_bench()` core: sequential write/read of 8K/64K blocks through the plain path and through the dring pipeline (the producer fills the arena with the qtafs run_io_bench pattern `w[k]=((b)<<40)^((b+1)<<16)^k` and submits BioDesc; the consumer issues the syscalls; read-back is verified byte for byte, `mismatches=0` mandatory). **Backpressure = arena credit**: the producer never overwrites a slot until `consumed` confirms consumption (atomic counter; ring capacity == slot count — the exact analogue of kernel-side dring throttling).
- **Loop-file emulation (documented)**: "loop-file" = a plain image file with buffered I/O (page cache) on the ai.lan filesystem; no real NVMe in the contour. The numbers below are the contour's upper bound; the canon norm >=46 MB/s is met with a 20-60x margin and must be re-measured on real block devices in Stage 7.
- CPU<->accelerator diff tests (`test_nasm_diff`): byte-exact NASM-vs-C comparison of every primitive: CRC — all lengths 0..600 exhaustively + alignment sweep 0..7 x lengths up to 64 KiB + bench/chaos pattern vectors; copy/xor — the same + unequal sides; gf2_mul64 — fixed edges (0, 1, all-ones, top bits) + 20,000 random pairs; pair/unpair — the **golden pair vector from qtafs-golden.json** (twin_hex) anchors both sides + 1000 roundtrips. Total: 23,034 vectors.
- Performance regression (`test_bench`): median-of-7 on a 4-MiB buffer in one process; NASM >= C within tolerance (measured this wave: crc32c x21, copy x3).

## 3. Gate facts (ai.lan, debian12-builder container)
- Regression: 45/45 (a) -> 48/48 (b+c+d final: +test_spsc +test_accel +test_nasm_diff +test_bench).
- TSan: runs=8 (+test_spsc), findings=0.
- NASM-DIFF: 23,034 vectors, status=PASS. ACCEL-RESULT: name=nasm caps=0x1a6 (Crc32cHw|CopyErms|Gf2Sw|Gf2Avx2|Gf2Pclmul|Gf2Sse42).
- Perf regression: hw_crc ~0.45-0.54 ms vs C ~9.4-10.6 ms (4 MiB) — x19-21; copy x3.
- Canon gate (64 MiB, 8K blocks, loop-file): plain write ~1005-1129 MB/s, plain read ~2600-2848, dring write ~1073-1147, dring read ~2350-2550 (target >=46 — x20+); dring >= 0.5x plain (measured ~0.86-1.0).
- `SQUFS_ACCEL=c ./build/test_accel` -> `ACCEL-RESULT name=c` (override works).

## 4. Golden vectors and determinism
No new sections were required in qtafs-golden.json: the pair/unpair pair anchors to the existing `gf2.pair_vector` section (seed 20261215). All other vectors are generated deterministically (SplitMix64/xorshift with fixed seeds, bench_pattern/chaos formulas from the golden file). The CRC compression GF(2) tables are built from first principles (mulx) and verified by self-check at every init — no baked-in constants.

## 5. Consequences
- Hot paths in WAL/CAS/qmem/crypto now go through a single dispatcher with proven equivalence; porting to ARM64 is a matter of adding an assembler analogue and one Makefile line.
- dring/SPSC are ready as the transport for the future kernel-side bio pipeline (Stage 7, 20 TB proving ground).
- Limitations: (1) CRC acceleration uses the `crc32` instruction without PCLMULQDQ folding (folding is a separate wave; the derivable-constants + self-check approach is ready for it); (2) gf2_mul64 is not reduced mod G (the 128-bit product is a primitive for future erasure coding); (3) loop-file emulation is not an NVMe measurement (re-measure at the proving ground); (4) NASM paths are not TSan-instrumented (asm touches no shared memory; races are covered by the C++ targets).

## 6. Rollback
The modules do not intersect on-disk formats; rollback = deleting the wave's files from the Makefile. The dispatcher falls back to the "c" plugin under any anomaly (self-check); filesystem behaviour is unchanged.

---
[КУЗНЕЦ] · [ЗАСЛОН]
