# ADR-106 — Ownership ABI `qnex-uapi` и граница kernel data path / user-space fallback

- **Дата:** 2026-12-16 · **Статус:** ACCEPTED
- **Нормативная база:** `SQUFS-CANON-v1.ru.md` (C,1; G,2)

## 1. Контекст
Канон требует полноценный kernel data path через `/dev/qnex` (`qnex-uapi`), а user-space `libqnexqmem` допускает только как вспомогательный recovery fallback. На инкременте 01 запрещено подключать модуль к реальным томам.

## 2. Решение
1. **Версионированный ABI `qnex-uapi` v1.0** (`include/qnex_uapi_v1.h`):
   - структура `qnex_abi_hello` (80 Б, без неявных padding-байт): `magic="QNEX"`, `abi_major=1`, `abi_minor=0`, `struct_size`, `flags=0`, `requested_features`, `kernel_features`, `accepted_features`, `active_data_path`, `status`, `reserved[4]`;
   - ioctl `QNEX_IOC_GET_ABI` (`_IOR`) и `QNEX_IOC_NEGOTIATE` (`_IOWR`).
2. **Биты возможностей:** `QMEM_MAP` (0), `WAL_DMA` (1), `SQUFS01` (2), `GOST_STREEBOG` (3), `PQC_LINK` (4).
3. **Правила согласования (`qnex_skel_negotiate`):**
   - несовпадение `abi_major` → `-EPROTONOSUPPORT`, `active_data_path = NONE`;
   - неверные `magic`/`struct_size` → `-EINVAL`;
   - `accepted = requested & kernel_features`;
   - **`active_data_path = KERNEL` только при согласовании `QNEX_FEAT_QMEM_MAP`**, иначе `NONE`. Молчаливая подмена kernel data path пользовательским fallback запрещена.
4. **Каркас модуля `qnex_skel.c`:**
   - регистрирует только misc-устройство `/dev/qnex_skel` (0600), не создаёт блочных устройств и не выполняет дисковый I/O;
   - собирается против `linux-headers-amd64` в изолированном Podman-контейнере, **не загружается в ядро хоста**;
   - общая логика `qnex_skel_logic.h` тестируется user-space контрактным тестом `test_abi_negotiation`.
5. **Граница fallback:** user-space `libqnexqmem` допускается исключительно для офлайн-восстановления (`squfs-recover` в будущих инкрементах), не для смонтированного ввода-вывода.
6. **Лицензирование:** заморожено (G,2). Присутствует только неблокирующий `UsageMeterStub` (`allow_operation() == true` всегда, fail-open).

## 3. Последствия
- ABI готов к подключению полноценного `/dev/qnex` в следующих инкрементах без изменения контракта версии 1.

---
[КУЗНЕЦ] · [ЗАСЛОН]
