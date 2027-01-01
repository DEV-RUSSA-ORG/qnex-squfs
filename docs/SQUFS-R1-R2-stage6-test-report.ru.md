# SQUFS — ЭТАП 6: test-report волны squfs-autonomous-stage6

- **Дата:** 2026-12-18 · **Ветка:** `squfs-autonomous-stage6` · **Основание:** ADR-122
- **Тестовый контур:** user-space регрессия (container Debian 12, ai.lan, work-stage6, run-isolated.sh)

## 1. User-space регрессия (run-isolated.sh)

| Прогон | Ожидание | Факт |
|---|---|---|
| База b46be6f (pre-wave) | PASS=44 FAIL=0 | PASS=44 FAIL=0 (зафиксировано в задании волны; контрольная точка гейта (a) ниже) |
| Гейт (a) fff27b8+фиксы | PASS=45 FAIL=0 | **PASS=45 FAIL=0** (44 + test_spsc) |
| Финал HEAD (b+c+d) | PASS=48 FAIL=0 | **PASS=48 FAIL=0** (подтверждено финальным прогоном, см. SUMMARY) |

TSan-контур (ADR-117): **runs=8 findings=0 status=PASS** — базовые 7 целей + test_spsc
(двухпоточная сатурация кольца ёмкости 2, 200 000 элементов; BioDring batch 256).

Сборка: bins + tests + kmod + NASM-объекты (nasm 2.16.01, `nasm -f elf64`) — OK на каждом гейте.

## 2. Функциональные факты (из выводов тестов)

### test_spsc (a)
- empty/full границы, try_push/try_pop отказы, batch-частичные перемещения — ok
- wrap-around индексов (последовательность пересекает маску кольца 1000+ циклов, инвариант available==next-expect на каждом шаге) — ok
- двухпоточная сатурация: 200000 элементов, порядок + checksum (кольцо ёмкости 2) — ok
- BioDring: submit/fetch, batch 256, поле seq/flags/offset порядок — ok

### test_accel (c)
- selection: name=nasm caps=0x1a6 (Crc32cHw|CopyErms|Gf2Sw|Gf2Avx2|Gf2Pclmul|Gf2Sse42) — ok
- registry: accel_find("c")/"nasm" — ok, неизвестное имя → nullptr — ok
- dispatch == C-референс: crc32c (16KiB и 37B), copy, xor, gf2_mul64 (включая ×2, ×1, 2000 случайных) — ok
- `SQUFS_ACCEL=c ./build/test_accel` → ACCEL-RESULT name=c (override) — ok

### test_nasm_diff (b, CPU↔ускоритель)
- crc32c: все длины 0..600 исчерпывающе + align 0..7 × {1..65536} + паттерны bench/chaos — побайтово == C — ok
- copy: 0..600 + sweep align + неравные стороны (off 1/7, 65536) — == memcpy — ok
- xor_blocks: 0..600 + sweep + неравные стороны — == C — ok
- gf2_mul64: края (0,1,all-ones,старшие биты), x^i·x^j, 20000 случайных пар — == C (PCLMULQDP vs schoolbook) — ok
- pair: золотой вектор qtafs-golden.json gf2.pair_vector (twin_hex, seed 20261215) — обе стороны == golden — ok
- pair/unpair roundtrip 1000 случайных входов (обе реализации, оба направления) — ok
- итог: **NASM-DIFF-RESULT status=PASS vectors=23034**

### test_bench (d)
- PERF-REGRESSION (4 МиБ, median-of-7): hw_crc ≈0.45–0.54 мс vs C ≈9.4–10.6 мс (×19–21, допуск 1.15×) — ok; copy hw ≈0.27–0.32 мс vs C ≈0.87–0.96 мс (допуск 1.30×) — ok
- CANON-GATE Э2 (64 МиБ, 8К, loop-file): plain write ≈1005–1129, plain read ≈2600–2848, dring write ≈1073–1147, dring read ≈2350–2550 МБ/с — все ≥46 (×20+); dring ≥ 0.5×plain (факт 0.86–1.0); mismatches=0 — ok
- BENCH-RESULT status=PASS

### squfs-bench CLI (фактура)
```
BENCH-HEADER accel=nasm caps=0x1a6 size=67108864 block=8192
BENCH-RESULT mode=plain  phase=write mbps=1055.54  mismatches=0
BENCH-RESULT mode=plain  phase=read  mbps=2848.49  mismatches=0
BENCH-RESULT mode=dring  phase=write mbps=1073.18  mismatches=0
BENCH-RESULT mode=dring  phase=read  mbps=2549.44  mismatches=0
(dring, 64К блоки: write 1215.20 / read 2647.57, mismatches=0)
```

## 3. Замечания
- Гонка dring-бенча (перезапись слота арены до потребления) поймана именно read-back сверкой mismatches; исправление — arena-credit до fill. Это подтверждает ценность обязательной сверки данных в bench, а не только таймингов.
- Self-check плагина поймал 2 реальных дефекта до гейта: нарушение контракта zeroing в pair/unpair и семантику unpair (perm vs inv).
- Стабильность: гейты (a), (b+c+d) и финал — зелёные; TSan без находок; дифф-векторы детерминированы.
