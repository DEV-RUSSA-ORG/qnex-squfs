# МИНЕРАЛ (mineraL) v0.1 — майнер Роя (NASM/C++20)
# Повелитель Рой, 2026-11-21. Источники поиска → майнинг → токены (потребитель: Kimi Code).

## Цель и место в экономике Роя
- Задача: майнинг криптовалюты; результат: токены; потребитель: Kimi Code (экземпляры Роя).
- Связка с Приказ.2 (QNEX-credit): подтверждённые shares → внутренняя эмиссия/учёт;
  внешние токены — на кошелёк Роя (регуляторика РФ — в1–в12 Приказ.2, внешний оборот только по решению Повелителя).

## Источники (поиск 2026-11-21)
- RandomX (Monero): CPU-ориентированный PoW; десктопы 5–27 kH/s ([cloudminecrypto](https://cloudminecrypto.com/learn/monero-mining), [monerica](https://blog.monerica.com/articles/monero-cpu-miner)); эталон реализации — XMRig (C, [github topics/randomx](https://github.com/topics/randomx)).
- Пулы: P2Pool (p2p, без кастодиального пула), monerica/pool-списки; stratum v1: методы login/submit.
- Риски: RandomX-ASIC уже существуют (Antminer X5/X9, Pinecone R1X — [MillionMiner](https://millionminer.com/news/monero-mining-guide-2026-antminer-x5-x9-pinecone-r1x-randomx)); CPU-доходность низкая; PoW на SHA-256d нерентабелен (ASIC-доминирование) — v0.1 использует его как проверяемый горячий цикл, ядро RandomX — этап 2 (внешняя lib + блобы сети).
- Регуляторика РФ: баны майнинга в 10–13 регионах до 15.03.2031 (Приказ.2 §4) — работа только вне бан-регионов, налоги с оборотов.

## Архитектура
```
asm/sha256_core.asm   горячий цикл: sha256_compress (NASM, System V AMD64)
src/mineral.cpp       stratum-транспорт (login/submit, этап 2 — job-цикл RandomX),
                      балансировщик, телеметрия, selftest
```
Интерфейс ядра сменный: kernel_init(job)/kernel_hash(nonce) → замена SHA-256d на RandomX без переписывания транспорта и балансировщика.

## Балансировка и приоритизация ресурсов (ключевой приказ)
Приоритеты (высший → низший):
1. LLM-инференс (ollama/roj/* на ульях) — CPU-фидеры, GPU;
2. зерлинги и контур эволюции (K_QNEX) — таймеры 2–30 мин;
3. МИНЕРАЛ — только свободные циклы.
Правила: nice 19 + ionice idle; работа только при load1 < threshold (конфиг, default 1.5 на 8 ядер);
пауза при росте load (гистерезис 30 с); лимит threads ≤ nproc−2. На devpc000 старт не ранее подтверждения Повелителя (рабочая станция).

## Телеметрия
telemetry/mineral.jsonl: {ts, mode, hashrate, cycles, paused_by, load1}. State-line: `mineral h/s=N cyc=N pause=0/1`.

## Статус
- [x] v0.1: NASM-ядро (selftest SHA-256 "abc"), балансировщик, каркас stratum, телеметрия.
- [ ] Этап 2: RandomX-ядро (lib), job-цикл stratum (blob/target/seed), submit shares.
- [ ] Этап 3: QNEX-credit учёт shares; кошелёк Роя; решение Повелителя по внешнему обороту.
