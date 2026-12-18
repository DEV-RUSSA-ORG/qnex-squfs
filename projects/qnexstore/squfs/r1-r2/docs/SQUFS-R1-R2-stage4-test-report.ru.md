# SQUFS — ЭТАП 4: test-report волны squfs-autonomous-stage4

- **Дата:** 2026-12-18 · **Ветка:** `squfs-autonomous-stage4` · **Основание:** ADR-120
- **Тестовый контур:** user-space регрессия (container Debian 12, ai.lan, work-stage4, run-isolated.sh).

## 1. User-space регрессия (run-isolated.sh)

| Прогон | Ожидание | Факт |
|---|---|---|
| Гейт (a) e2f1bf6 | PASS=35 FAIL=0 | **PASS=35 FAIL=0** (34 базовых + test_rep_fencing) |
| Гейт (b) 911faa9 | PASS=36 FAIL=0 | **PASS=36 FAIL=0** (+ test_failmodel) |
| Гейт (c) 94cc321 | PASS=38 FAIL=0 | **PASS=38 FAIL=0** (+ test_pqc + cli_pqc_selftest) |
| Гейт (d) 042c67c | PASS=40 FAIL=0 | **PASS=40 FAIL=0** (+ test_mtele + test_tele_ref_e2e) |
| Гейт (e) 50dd212 | PASS=41 FAIL=0 | **PASS=41 FAIL=0** (+ test_split_brain) |
| Финал HEAD | PASS=41 FAIL=0 | **PASS=41 FAIL=0** (подтверждено финальным прогоном) |

TSan-контур (ADR-117) после гейта (e): **runs=6 findings=0 status=PASS**
(test_cas_hardening, test_iscsi_target, test_snap_gc — база; test_rep_fencing, test_pqc, test_split_brain — волна ЭТАПА 4: heartbeats, beacon/transport-потоки, split-brain-гонка).

Сборка: bins + tests + kmod (qnex_skel.ko против заголовков хоста) — OK на каждом гейте.

## 2. Функциональные факты (из выводов тестов)

### test_rep_fencing
- epoch store: persist/monotonic/adopt/-ESTALE/corruption-refused — ok
- membership 2N+1: join/leave/quorum/validate — ok
- fencing: acquire/check/expire/foreign-epoch(-EBUSY)/supersede(-ESTALE) — ok
- heartbeats: partition A↔B+C: alive 1/2/2, heal → 3/3/3 — ok

### test_failmodel
- C1 N=1 M=3 obs=1: матрица 3×2, max tolerated (A+B)=2 — ok
- C2 N=3 M=3 obs=3: матрица 7×4, max=7 — ok
- C3 N=3 M=5 obs=1 no-promotion: матрица 10×7, max=8 — ok
- валидация: 5 негативов (N-even, M-even, single-plane, dup-id, promotion-no-witness) — ok

### test_pqc (golden: tests/diff/qtafs-golden.json pqc, эталон pqc_ref.py)
- SQKEM KAT: pk/sk/ct/ss против golden, roundtrip 200 seed-пар — ok
- тампер: ct[pos=1]^=0x40 → ss иной (hash golden); LSB-флип C1 поглощается (зафиксировано) — ok
- beacon PQBC обе стороны: enc_key/mac_key/transcript golden, согласие сторон — ok
- порча ct на проводе (proxy): responder -EBADMSG, initiator обрыв — ok
- транспорт: golden-фрейм (seq=1), replay-отказ (dup seq), tamper-MAC отказ, 400 фрейм эхо (1..4096 Б) — ok

### test_mtele (манифестная телепортация)
- экспорт A: 8 entries (2 dirs + 6 files), 13+1+24+3 quanta, zero-elision /fzero (3 zero-stub) — ok
- сериализация→десериализация: дайджест сходится; порча блока → -EBADMSG; обрезок → -EBADMSG — ok
- перенос CAS src→dst: адреса идентичны (content identity) — ok
- импорт B: **byte-exact 324800 байт** по всем файлам; nlink=2 через link-группу; check() обеих Fs — ok
- re-export B: data_digest == исходный — ok
- негатив: неизвестный CAS-адрес → -EIO — ok

### test_tele_ref_e2e (ссылочная телепортация)
- beacon PQBC поверх socketpair; QTR1 168 Б транспортом; batch n=16 (golden SP^n 0xdd2330b437206047) + n=1000 (golden 0x55b952e18b5f04b5) — ok
- реконструкция: byte-exact против генератора; M-norm build=0/reconstruct=0 ppm (≤2) — ok
- эпохи handoff: A 5000→5001, B 1000→1001 (по батчу) — ok
- TELE-REF-RESULT status=PASS

### test_split_brain
- связанная фаза: B fenced -EBUSY, старая эпоха -ESTALE; single writer — ok
- разрыв A↔B: обе плоскости с кворумом через наблюдателя (alive 2/2, O видит 3) — ok
- конкурентные записи A (3) / B (2) в потоках: обе приняты, реплики расходятся (дайджесты разные) — ok
- heal: наблюдатель видел эпохи обеих (peer_epoch) — ok
- merge: победитель ровно один (A, max эпоха), проигравший adopt, 2 конфликтные записи отвергнуты (-ESTALE), состояние победителя, **дайджесты сошлись** — ok
- post-merge fencing: stale токен -EPERM, устаревшая эпоха -ESTALE, запись с конвергированной эпохи — ok

## 3. Замечания
- Золотые векторы PQC вычислены независимой реализацией (tests/diff/pqc_ref.py) до порта; self-check: KAT roundtrip + RFC 6986 M1/M2 для Стрибога.
- Номера gcrypt на хосте и в контейнере совпадают (STRIBOG256=309, STRIBOG512=310); эталон запускался на хосте ai.lan (1.10.3), портуемый код — в контейнере (1.10.1) — векторы сошлись.
- Стабильность: гейты (a)-(e) и финал — все прогоны зелёные, TSan без находок.
