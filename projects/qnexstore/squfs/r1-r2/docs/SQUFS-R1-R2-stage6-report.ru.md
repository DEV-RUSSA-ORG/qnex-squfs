# SQUFS — ЭТАП 6: report волны squfs-autonomous-stage6

- **Дата:** 2026-12-18 · **Ветка:** `squfs-autonomous-stage6` · **Основание:** ADR-122
- **База:** интегрированный HEAD b46be6f (r2-r6: 44/44 + TSan runs=7)
- **Контур:** user-space регрессия (container Debian 12, ai.lan, work-stage6, run-isolated.sh)

## 1. Подзадачи и коммиты

| Подзадача | Содержание | Коммиты |
|---|---|---|
| (a) SPSC/dring | `include/squfs_spsc.h`, `src/squfs_spsc.cpp` (SpscRing + BioDring 24-Б дескрипторы bio 8K/64K), `tests/test_spsc.cpp` (edges/batch/wrap/saturation 2-потока), TSan-цель | fff27b8, 02a6b1d, 0a0d1e4 |
| (b) NASM-пути | `nasm/{squfs_crc32c,squfs_copy,squfs_gf2}.asm`, фреймворк `include/squfs_accel.h` + `src/squfs_accel{,_c,_nasm}.cpp`, дифф-тесты `tests/test_nasm_diff.cpp` | d38b7d5 + фиксы 57ed7ff…35085ef |
| (c) Plugin framework + hot paths | IAccel/registry/SQUFS_ACCEL/self-check; точечные замены: `squfs_crypto.cpp::crc32c`, WAL-копии, CAS xor/copy, qmem pair/unpair; `tests/test_accel.cpp` | 44fc6cd, ae47512, 780c1c2 |
| (d) bench + регрессия производительности | `include/squfs_bench.h`, `src/squfs_bench{,_main}.cpp` (squfs-bench CLI), `tests/test_bench.cpp` | 9bc5f52, 12149fe, 9657193 + makefile-фиксы |

Фиксы по ходу волны (поймано гейтами/self-check): дедлок реестра плагинов; семантика unpair = та же таблица perm (qtafs), не inv; movdqu vs movdqa (SIGSEGV на невыровненных буферах); .SECONDARY для NASM-объектов (GNU make удалял их как intermediates); гонка dring-бенча (арена-кредит до fill); парсинг суффиксов --size.

## 2. Ключевые решения
1. **SPSC**: bounded кольцо, head/tail на отдельных cache-линиях, acquire/release, batch-операции с честным возвратом «сколько влезло». Индексная арифметика = `lock xadd` (objdump).
2. **CRC32C**: SSE4.2; 4-сегментный контигуальный сплит со стыками `shiftn(raw, 8·len)` через GF(2)-таблицы `T_i=mulx^(2^i)` (33 уровня, точная композиция). Математика сжатия цепочек верифицирована калибровочным стендом (I1–I3) до написания asm; интерливенный сплит отклонён (шаг регистра x^64 ≠ шаг сообщения x^256, перестройка стride нелинейна).
3. **GF(2)**: xor_blocks AVX2/SSE2 (qmem-heal/CAS), gf2_mul64 PCLMULQDQ, pair/unpair безветвные (bt/sbb/shl/or); unpair читает позиции pair тем же perm.
4. **Фреймворк**: выбор по caps при init, `SQUFS_ACCEL` — пин для тестов, self-check против C-референса до публикации caps (fallback «c»).
5. **Дифф-тесты**: побайтовая сверка NASM↔C на 23034 векторах, включая золотой gf2.pair_vector из qtafs-golden.json как якорь обеих сторон.

## 3. Фактура (ai.lan, debian12-builder)
- Гейт (a): PASS=45 FAIL=0; TSan runs=8 findings=0.
- Финал (b+c+d): PASS=48 FAIL=0; TSan runs=8 findings=0 (см. test-report).
- NASM-DIFF-RESULT: status=PASS vectors=23034.
- ACCEL-RESULT: name=nasm caps=0x1a6 (Crc32cHw|CopyErms|Gf2Sw|Gf2Avx2|Gf2Pclmul|Gf2Sse42); `SQUFS_ACCEL=c` → name=c.
- Perf-регрессия (4 МиБ, median-of-7): crc32c nasm ≈0.45–0.54 мс vs C ≈9.4–10.6 мс (×19–21); copy ≈0.27–0.32 мс vs ≈0.87–0.96 мс (×3).
- Canon-gate Э2 (64 МиБ, 8К, loop-file): plain write ≈1005–1129 МБ/с, read ≈2600–2848; dring write ≈1073–1147, read ≈2350–2550 — цель ≥46 МБ/с превышена ×20+, dring ≥ 0.5×plain (факт 0.86–1.0), mismatches=0.

## 4. Замечания
- Loop-file = буферизованный regular-файл (page cache), реального NVMe в контуре нет; цифры — верхняя граница контура, переизмерить на полигоне ЭТАПА 7 (зафиксировано в ADR-122 §2.4).
- NASM-пути под TSan не инструментированы (asm не трогает разделяемую память; гонки покрываются C++-целями, включая новый test_spsc).
- PCLMULQDQ-фолдинг CRC (вместо 4-сегментного crc32) — готовая следующая волна: инфраструктура выводимых констант + self-check уже на месте.
- `squfs_copy_avx2` оставлен в nasm/ невыбранным (ERMS предпочтительнее на современных ядрах); тело покрыто дифф-векторами на случай будущего выбора.
