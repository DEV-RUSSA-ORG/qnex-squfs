# ADR-117 — Mandatory TSan contour: race detection inside isolated Podman

- **Date:** 2026-12-17 · **Status:** ACCEPTED
- **Basis:** verdict of the architecture committee — the race detector must not be replaced by stress tests (the ADR-113 §6.3 fallback is retired from operation)
- **Code:** `Makefile` (`tsan` target), `tests/run-tsan.sh`, `RUN_TSAN` stage in `tests/run-isolated.sh`

## 1. Context
A TSan binary dies at startup inside a Podman container: FATAL "unexpected memory mapping" (exit 139/SIGSEGV). Cause: the ThreadSanitizer runtime needs a fixed memory map and calls `personality(ADDR_NO_RANDOMIZE)`, which the container default seccomp profile answers with ENOSYS. Without the detector, concurrency was covered only by a deterministic stress with post-join invariant validation (ADR-113 §6.3) — deemed insufficient by the architecture committee's verdict.

## 2. Decision
Environment configuration that makes the detector work (verified on ai.lan, podman 4.9.3, debian12-builder):
1. **`podman run --security-opt seccomp=unconfined`** for the test container: puts `personality(2)` back on the syscall allow-list — a necessary condition for TSan startup.
2. **Binaries launched via `setarch $(uname -m) -R`**: ASLR disabled for that process only (TSan requires a fixed map). The script probes `setarch "$ARCH" -R /bin/true` under the same profile; on refusal it emits `TSAN-SKIP` with the reason.
3. **TSAN_OPTIONS=`halt_on_error=1 second_deadlock_stack=1 report_bugs=1 history_size=7`**: stop at the first race, both stacks in deadlock reports, speed/coverage optimum.
4. The alternative "build and run on the host" is unavailable on ai.lan: no `libgcrypt20-dev` dev package on the host and installing is forbidden — the container path is the only one.

## 3. Implementation
1. **`make tsan`**: a `build/tsan/` tree holding every library object and the test, compiled with `-fsanitize=thread -g -O1` (no uninstrumented object may be linked into a TSan binary, hence a separate tree). Targets are the factually multithreaded tests only: `test_cas_hardening` (CasStore: parallel put/inc/dec/get + concurrent GC), `test_iscsi_target` (per-connection server threads + accept loop), `test_snap_gc` (snapshot contour: a GC thread hammers the store while a reader thread continuously opens SnapshotViews — the pin vs sweep race). `test_qmem_gf2` is excluded — no threads; `test_qnex_kernel` is excluded — needs the loaded kernel module `/dev/qnex*` and is covered by the VM contour.
2. **`tests/run-tsan.sh`**: brings up the builder image, builds `make tsan`, runs each target in a separate `seccomp=unconfined` container via `setarch -R` with TSAN_OPTIONS. Per-target `TSAN-PASS`/`TSAN-FAIL` markers, final `TSAN-SUMMARY: runs=N findings=M status=PASS|FAIL`; exit code is the gate. `TSAN-SKIP` with a reason only when paths 1–3 are exhausted (no podman; image build fails; `setarch -R` unavailable even with seccomp=unconfined).
3. **Integration**: `tests/run-isolated.sh` runs the TSan stage after the main pass when `RUN_TSAN=1` (default on); a stage failure fails the whole gate. Stage output is also appended to `build/test-output.log`.

## 4. Why seccomp=unconfined is acceptable (test container only)
- The container is throwaway: `--rm`, `--network=none`, only the build tree mounted at `/work`, no privileges (`--privileged` is not used), no added capabilities (SYS_NICE is not required: `setarch -R` changes the process personality and only needs an unfiltered `personality`).
- The relaxation touches only the syscall seccomp filter; podman user namespaces, SELinux labels (`:Z`) and the rest of the isolation stay in place.
- целевая ОС production images never use this profile: the relaxation is strictly bound to the `run-tsan.sh` CI/test stage and never ships in release artifacts.

## 5. Findings status
`RUN_TSAN=1` run on ai.lan (work-tsan, base 03bcb12 + tsan commits): targets `test_cas_hardening`, `test_iscsi_target` — **no races found** (`TSAN-SUMMARY: runs=2 findings=0 status=PASS`). This agrees with the ADR-113 §6.3 synchronization model (single CasStore mutex, atomic `digest_fn_`, `std::atomic<bool> stop_` + `eng_mu_` in the iSCSI target): the stress invariants are confirmed by the detector under the same workloads. Any race found in the future is a blocker: fixed in code (never suppressed) in a dedicated commit, with the finding recorded here.

Integration addition (round 3, squfs-autonomous-r2-r6 after vfs+snap merge): `test_snap_gc` added to the targets (factually multithreaded per §3.1 — GC thread vs snapshot reader thread); run on ai.lan: `TSAN-SUMMARY: runs=3 findings=0 status=PASS` — no races detected in the snapshot contour.

Integration addition (round 4, ЭТАП 3 wave stage3 after CIFS merge): `test_smbd` added to the targets (factually multithreaded per §3.1 — accept loop + per-connection threads). The first TSan run **found one race**: a plain `int tcp_l` read by `accept_loop()` while `stop_all()` wrote it during shutdown (`src/squfs_smbd.cpp`, Smb2Server::Impl). Fixed in code (never suppressed) in a dedicated commit: `tcp_l` is now `std::atomic<int>` with load/exchange discipline (the same pattern the iSCSI target uses for `stop_`). Re-run on ai.lan: `TSAN-SUMMARY: runs=1 findings=0 status=PASS` for test_smbd; full contour re-verified by the isolated gate. This validates the ADR-117 §3.1 criterion in action: a newly added multithreaded target was caught and fixed by the detector, not by stress invariants.

## 6. Rollback
Reverting to the stress fallback (ADR-113 §6.3) requires a new verdict from the architecture committee: the detector is restored via environment configuration and is a mandatory stage of the isolated run.

---
