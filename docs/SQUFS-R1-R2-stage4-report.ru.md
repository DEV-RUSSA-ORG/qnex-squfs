# SQUFS — ЭТАП 4 (отказоустойчивость): отчёт волны squfs-autonomous-stage4

- **Дата:** 2026-12-18 · **Ветка:** `squfs-autonomous-stage4` (база 3010727, r2-r6)
- **Задача:** 2N+1 членство/эпохи/fencing; NM+AB модель отказов; PQC beacon + транспорт; обе телепортации E2E; split-brain.
- **ADR:** `docs/ADR/ADR-120-fault-tolerance-stage4.{ru,en}.md`
- **Test-report:** `docs/SQUFS-R1-R2-stage4-test-report.ru.md`

## Состав волны (коммиты, база 3010727 → HEAD)

| Коммит | Содержание |
|---|---|
| e2f1bf6 | a: squfs_rep — RepGroup 2N+1, EpochStore {term,counter} persistent, FenceDomain lease+watermark, HeartbeatEngine/LinkHub; test_rep_fencing (TSan) |
| 911faa9 | b: squfs_failmodel — N×M решётка, плоскости A/B, witness-пул, дисперсионная матрица допустимых отказов, fm_validate; test_failmodel (3 конфигурации) |
| 94cc321 | c: squfs_pqc — SQKEM (FrodoKEM-структура, n=64/nbar=8/q=2^15), PqcKem vtable, beacon PQBC, транспорт (seq+mac), golden pqc + pqc_ref.py; test_pqc (TSan), cli pqc-selftest |
| 042c67c | d: squfs_mtele (SQMTEL01 манифест, CAS-данные, read-back сверка) + test_mtele; test_tele_ref_e2e (QTR1 поверх PQBC, M-norm) |
| 50dd212 | e: test_split_brain (A/B разрыв, кворум через наблюдателя, merge по эпохам, fencing heal); rep: self-progression, peer_epoch (TSan) |
| e9f5a45 | ADR-120 (ru/en) + отчёты волны (report + test-report) |

## Результаты (ai.lan, work-stage4, run-isolated.sh)

| Гейт | Коммит | Регрессия | TSan |
|---|---|---|---|
| (a) | e2f1bf6 | PASS=35 FAIL=0 | runs=4 findings=0 |
| (b) | 911faa9 | PASS=36 FAIL=0 | runs=4 findings=0 |
| (c) | 94cc321 | PASS=38 FAIL=0 | runs=5 findings=0 |
| (d) | 042c67c | PASS=40 FAIL=0 | runs=5 findings=0 |
| (e) | 50dd212 | PASS=41 FAIL=0 | runs=6 findings=0 |
| финал | HEAD | PASS=41 FAIL=0 | runs=6 findings=0 |

Базовый контур r2-r6 (34 гейта) не пострадал; волна добавила 7 гейтов (5 бинарных + 1 CLI + fencing в составе rep).

## Что построено
1. **squfs_rep**: членство 2N+1 (кворум n+1), персистентные эпохи {term,counter} (fdatasync, adopt/-ESTALE, corruption-refused), fencing lease-токены с watermark и self-progression, потоковые heartbeats с детекцией split (sever/heal, quorum-view), peer_epoch для witness-арбитража.
2. **squfs_failmodel**: матрицы допустимых отказов на 3 конфигурациях (C1 N=1 M=3 obs=1 max=2; C2 N=3 M=3 obs=3 max=7; C3 N=3 M=5 obs=1 no-promotion max=8), проверка конфигурации (5 негативов).
3. **squfs_pqc**: SQKEM golden KAT (pk/sk/ct/ss против pqc_ref.py), handshake PQBC обе стороны (transcript/keys golden), отказ при порче ct (-EBADMSG), транспорт: golden-фрейм, replay/tamper отказ, 400 фрейм эхо.
4. **Телепортации E2E**: манифестная — byte-exact 324800 Б между двумя инстансами, дайджесты сошлись, zero-elision, hardlink-группы, негативы (-EBADMSG/-EIO); ссылочная — QTR1 через PQBC, M-norm 0 ppm, эпохи handoff, n=16/1000.
5. **Split-brain**: ровно один победитель (эпоха+tiebreak), merge-целостность, дайджесты сошлись, fencing heal; обе плоскости фактически расходились в окне разрыва.

## Зоны и границы
- `kmod/` не тронут; Makefile — только добавление строк; основная линия и ветка r2-r6 не тронуты; push не выполнялся.

## Замечания для интеграции
- SQKEM — референсные параметры; продовая замена — liboqs ML-KEM через `PqcKem` vtable (`pqc_kem_set`).
- LSB-флип байта C1 поглощается декодером округления (golden: `ct_flip0_changes_ss=false`); тампер-вектор — первый эффективный флип.
- Fencing self-progression (своя большая эпоха вытесняет свой lease) введён split-brain сценарием.
- ai.lan: рабочий каталог `~/work-stage4` оставлен для проверки; зачистка — `rm -rf ~/work-stage4` (вне критичного).
