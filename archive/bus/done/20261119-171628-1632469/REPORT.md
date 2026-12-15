# Отчёт: 20261119-171628-1632469 — инвентаризация vLLM и моделей (ai.lan)

- Приказ: `bus/inbox/ai.lan/20261119-171628-1632469.md` (issuer: sme@devpc000, target: ai.lan)
- Узел: ai.lan (E3-gpu-baremetal), пользователь sarm
- Дата: 2026-11-19

## 1. Политика и класс операций

Все действия приказа — только чтение. По `/swarm/policy/global.md` и env-матрице ai.lan (E3):

- классификация всех блоков 01–07 — GREEN, change-записи не требуются;
- sudo не использовался;
- операции RED (в т.ч. драйверы NVIDIA и CUDA вне change) не выполнялись → `STOPPED.md` не формировался;
- будущая установка vLLM/ML-стека попадёт в YELLOW: пакеты, драйверы и обновления на E3 идут только через change-запись (см. env-матрицу E3, п. «YELLOW — через change»); трогать драйверы NVIDIA и CUDA вне change — RED.

## 2. Статус блоков

| № | About | R%F | State | NTDF | UDR | ETC |
|---|---|---|---|---|---|---|
| 01 | Рантаймы (vllm/ollama/llama.cpp) | 100% | done | — | 5 | 0 |
| 02 | pip-пакеты ML, версия Python | 100% | done | — | 5 | 0 |
| 03 | Поиск весов (.gguf/.safetensors/.bin/.pt/.pth) | 100% | done | — | 5 | 0 |
| 04 | Каталоги моделей / использование диска | 100% | done | — | 5 | 0 |
| 05 | HF-кэш | 100% | done | — | 5 | 0 |
| 06 | GPU (nvidia-smi) | 100% | done | — | 5 | 0 |
| 07 | Ресурсы (df/free) | 100% | done | — | 5 | 0 |

Сырые выводы — файлы `01-runtimes.txt` … `07-resources.txt` в этом каталоге.

## 3. Рантаймы (п. 3.1–3.2)

- `ollama` — `/usr/local/bin/ollama`, версия **0.40.16** (работает).
- `vllm` — **не найден**.
- `llama-server`, `llama-cli` (llama.cpp) — **не найдены**.

## 4. Python и ML-пакеты (п. 4.1–4.2)

- `python3` — **3.12.3** (системный).
- Среди `vllm|torch|transformers|accelerate|peft|trl|datasets|deepspeed|flash*` — **ничего не установлено**. vLLM в pip-окружении отсутствует полностью.

## 5. GPU (п. 5.1)

- Карта: **Tesla P100-PCIE-16GB**, 16384 MiB VRAM.
- Драйвер **580.178.04**, CUDA 13.0; VBIOS 86.00.52.00.02; Persistence Off.
- Занятость: 0 MiB / 0 %, 28 Вт из 250 Вт, 47 °C, процессов нет — карта свободна.

## 6. Модели и веса (п. 6.1–6.3)

- Файлов весов (`.gguf`, `.safetensors`, `.bin`, `.pt`, `.pth`) в `/mnt/array`, `/mnt/os_backup`, `/home/sarm` (глубина 4) **не найдено**.
- HF-кэша `~/.cache/huggingface` **нет**.
- `/mnt/array/models` — **13G** (веса ollama), `/mnt/array/upload` — 9.7G, `/mnt/array/infra-data` — 892M. Остальные подкаталоги (backup, cache, containers, csj001) пусты.

## 7. Ресурсы (п. 7.1)

- `/` — 98G, занято 38G, свободно 56G (40 %).
- `/mnt/array` — 7.3T, занято 166G, свободно 7.2T (3 %).
- `/mnt/backup` — 5.5T, свободно 5.4T; `/mnt/os_backup` — 1.9T, свободно 1.8T.
- RAM — 251 Gi (available 244 Gi), swap 8 Gi свободно.

## 8. Можно ли запустить vLLM

Сейчас — нет. Мешают:

1. **Нет бинаря и пакета**: `vllm` не установлен, в pip нет ни vLLM, ни torch.
2. **Нет окружения**: системный Python 3.12.3 без venv; для vLLM нужны отдельный venv и сборка/колёса под CUDA 13.
3. **Архитектурный риск (требует проверки)**: P100 — Pascal, compute capability 6.0, без tensor cores. Современный vLLM обычно требует SM ≥ 7.0; точную совместимость текущей сборки с P100 надо проверить до установки.
4. **Нет весов в формате vLLM**: safetensors/gguf/HF-кэш отсутствуют; модели есть только внутри ollama (`/mnt/array/models`, 13G).
5. **VRAM 16 GiB**: практический потолок ≈ 14B в FP16 (или квантованные веса), крупные модели не влезут.

Рабочий путь сейчас — **ollama** на Tesla P100. Установка vLLM/venv — задача YELLOW, только через change-запись в `policy/changes/`.

## 9. Файлы результата

`01-runtimes.txt`, `02-pip-ml.txt`, `03-model-files.txt`, `04-model-dirs.txt`, `05-hf-cache.txt`, `06-gpu.txt`, `07-resources.txt`, `REPORT.md`.
