# ADR-114 — Torus core and teleportation by reference (reference v1, canon E.2.2)

- **Date:** 2026-12-17 · **Status:** ACCEPTED
- **Normative base:** canon E.2.2 (both teleportation mechanics), canon 5.1–5.3 (T^N_L), НХ-030 (canonical serialization), golden scenario `run_qnex_probe` (`src/qnexstor.cpp:665-724`)

## 1. Context
Stage 4, part 1: port the reference-teleportation core from qtafs (`kernel/qnex-uapi/torus.c`, 137 lines) into user-space SQUFS as the canon E.2.2 reference, ahead of returning the kernel `TORUS_SET/TOR_PUSH/TELEPORT` ioctl group (stage 4, kernel part). The parallel qmem branch owns QNEXQMEM pages/duplets; there is no file overlap (`include/squfs_qmem.h` is absent from this branch).

## 2. Decision
1. **Torus `T^N_L`** (`include/squfs_torus.h`, `src/squfs_torus.cpp`): exact port of `torus.c` — ndim ≤ 8, dims ∈ [2, 65536], modulus ≤ 2³¹ (`-EOVERFLOW` otherwise), strides `s_1=1, s_k=∏_{j<k}L_j`, wrap-around `coord[k] % dims[k]`; the inverse mapping `torus_coord` (mixed-radix) is added as the missing piece needed to validate links.
2. **SP^n accumulator**: fold `Σ SplitMix64(sorted[i] ⊕ salt)` in ascending order (insertion sort) — the result does not depend on the order quanta were added. The property is critical for CAS deltas and quorum; verified by shuffling 1000 random sets. The port is dynamic: user-space batches are not capped by the kernel's `QNEX_TELE_MAX_N=16` (the cap belongs to the ioctl).
3. **Circulant M (Q16.16)**: the first row is the parameter, `a' = M a`, `a ← a'/‖a'‖₂`; error metric as in the kernel, `|norm2/‖a'‖² − 1|` in ppm; bound ≤ 2 ppm across 10 000 random vectors; `-ERANGE` outside (1e-24, 1e24). **Deliberate deviation from torus.c:** in the kernel, `a[r]=coeffs[r]` runs inside the same loop that reads `a[c]` for all `c` — reading uninitialized slots (latent UB, producing NaN at -O2); the port copies the whole vector before the multiply loop, preserving the FP operation order per (r,c) pair. The deviation is recorded for the kernel-side backport.
4. **Information quantum (reference link), block QTR1**: canonical 168-byte LE block: magic `QTR1`, schema=1, `ndim`, `dims[8]`, `modulus`, `n`, `coord[8]` (base landing coordinate of the batch), `matrix[8]` (Q16.16), `salt`, `spn_acc` (expected), Streebog-256 over the first 136 bytes. No layout mixing: wrong magic → `-EPROTOTYPE`, foreign schema → `-EOPNOTSUPP`, broken checksum/fields → `-EBADMSG`. A batch of n quanta occupies linear offsets `(base+i) mod modulus`; `n` is part of the block because SP^n cannot be verified without it.
5. **Teleportation by reference v1 — deterministic structures only**: the canonical probe-page generator `wbuf[i]=(i*7+0x3c)&0xff` (as in `run_qnex_probe`). `tele_ref_build`, given non-null input, byte-checks every quantum against the generator (`-EBADMSG` on divergence); `tele_ref_reconstruct` regenerates quanta, recomputes SP^n and compares it with the link's `spn_acc`, and byte-compares the output when an expectation is supplied. The ownership epoch is incremented on each handoff (build → D2_TELE, reconstruct → back), mirroring kernel epoch fencing.
6. **v1 boundary (fixed)**: arbitrary (non-deterministic) data is not carried by a link — only deterministic structures recoverable from the link's parameters. The general case is the second mechanic, manifest+CAS (stage 4.2, separate wave); this ADR does not define its contract.
7. **Byte-wise verification is mandatory** (canon E.2.2): no successful reconstruct emits data without a byte-wise comparison (build input ↔ generator, reconstruct output ↔ expectation); divergence is an error, not a warning.
8. **Page/duplet serialization QPG1/QDP1** (`serialize.c`, НХ-030) remains in the qmem branch scope (`squfs_qmem`); no duplication is introduced — QTR1 is self-sufficient for reference teleportation.

## 3. Golden vectors
`tests/diff/qtafs-golden.json` (`torus` section): dims 16³, modulus 4096, offset (17,3,1)→305, offset (1,2,3)→801, salt `0x514e4558`, matrix[0]=65536; `spn_acc_n1_base_coord_1_2_3 = 0xc6c54e33c4d5bf4a` — cross-checked by `test_torus_tele.cpp` and `squfs tele-selftest` (the constant is embedded in the CLI with a source pointer). The file did not exist in the tree before this ADR; values were computed with an independent implementation (Python, no project build) before the port was written — cross-verify: byte-exact match is expected, the status is recorded in the increment report.

## 4. Consequences
- The canon E.2.2 reference (mechanic 1) is reproducible in user space without the kernel; the kernel ioctl group gets differential vectors for its return in `kmod/qnex.c`.
- CLI: `squfs tele-selftest` — full scenario mirroring `run_qnex_probe` with `TELE-OK`/`DATA-INTACT`/`TELE-RESULT` markers.
- QTR1 extension (manifest fields) — only via a new schema version (schema=2); keep deserializer compatibility.

---
[KUZNETS] · [ZASLON]
