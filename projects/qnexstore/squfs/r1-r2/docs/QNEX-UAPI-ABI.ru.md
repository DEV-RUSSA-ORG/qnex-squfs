# Спецификация QNEX-UAPI v1.0 (каркас `/dev/qnex`, инкремент R1–R2-01)

## 1. Назначение и граница владения
`qnex-uapi` — версионированный контракт между ядром Linux (модуль `/dev/qnex`) и пользовательским пространством `squfs`.
- **Обязательный путь данных (mounted I/O):** только kernel data path (`QNEX_DATA_PATH_KERNEL`).
- **Пользовательский `libqnexqmem`:** исключительно офлайн-восстановление (`QNEX_DATA_PATH_USER_RECOVERY_ONLY`), **не заменяет** kernel data path при монтировании.

## 2. Структура `qnex_abi_hello` (80 Б)
| Смещение | Поле | Тип | Направление | Описание |
|---|---|---|---|---|
| 0 | `magic` | u32 | in | `0x514e4558` (`"QNEX"`) |
| 4 | `abi_major` | u16 | in | `1` |
| 6 | `abi_minor` | u16 | in | `0` |
| 8 | `struct_size` | u32 | in | `80` (`sizeof(struct qnex_abi_hello)`) |
| 12 | `flags` | u32 | in | `0` (прочие значения → `-EINVAL`) |
| 16 | `requested_features` | u64 | in | Запрашиваемая маска возможностей |
| 24 | `kernel_features` | u64 | out | Поддерживаемая ядром маска |
| 32 | `accepted_features` | u64 | out | `requested & kernel_features` |
| 40 | `active_data_path` | u32 | out | `1` (`KERNEL`) или `0` (`NONE`) |
| 44 | `status` | s32 | out | `0` или отрицательный `errno` |
| 48 | `reserved[4]` | u64[4] | out | `0` |

## 3. Возможности (feature bits)
| Бит | Макрос | Назначение | В `qnex_skel` |
|---|---|---|---|
| 0 | `QNEX_FEAT_QMEM_MAP` | Закреплённые в ядре квантовые буферы 8 КиБ | Да |
| 1 | `QNEX_FEAT_WAL_DMA` | Кольцо WAL в ядре / DMA | Нет |
| 2 | `QNEX_FEAT_SQUFS01` | Блочный слой SQUFS01 (8K/64K) | Да |
| 3 | `QNEX_FEAT_GOST_STREEBOG` | Аппаратное/ядерное ускорение Стрибога | Да |
| 4 | `QNEX_FEAT_PQC_LINK` | PQC-контекст канала в ядре | Нет |

## 4. IOCTL
- `QNEX_IOC_GET_ABI` = `_IOR('q', 0x01, struct qnex_abi_hello)` — запрос версии и масок без активации пути.
- `QNEX_IOC_NEGOTIATE` = `_IOWR('q', 0x02, struct qnex_abi_hello)` — согласование возможностей.

## 5. Правила согласования
1. `magic != "QNEX"`, `struct_size != 80` или `flags != 0` → `-EINVAL`, `active_data_path = NONE`.
2. `abi_major != 1` → `-EPROTONOSUPPORT`, `active_data_path = NONE` (молчаливая деградация запрещена).
3. `accepted_features = requested_features & kernel_features`.
4. `active_data_path = KERNEL` только если в `accepted_features` установлен `QNEX_FEAT_QMEM_MAP`; иначе `NONE`.

## 6. Безопасный каркас `qnex_skel`
- Регистрирует только misc-устройство `/dev/qnex_skel` (права `0600`).
- Не регистрирует блочных устройств, не открывает тома, не выполняет дисковый I/O.
- Собирается в изолированном Podman (`linux-headers-6.1.0-58-amd64`); в ядро хоста не загружается.
- Общая логика `kmod/qnex_skel_logic.h` проверяется контрактным тестом `test_abi_negotiation`.
