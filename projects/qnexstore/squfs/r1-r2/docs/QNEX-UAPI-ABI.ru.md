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
| 5 | `QNEX_FEAT_KERNEL_BLOCK_IO` | Синхронный блочный I/O 8K/64K через `/dev/qnex` (инкремент 02, только loop/ram/virtio) | Нет (в `qnex.ko` — да) |
| 6 | `QNEX_FEAT_EPOCH_OWNERSHIP` | Атомарный захват/передача/освобождение владения через CMPXCHG (инкремент 02) | Нет (в `qnex.ko` — да) |

## 4. IOCTL
- `QNEX_IOC_GET_ABI` = `_IOR('q', 0x01, struct qnex_abi_hello)` — запрос версии и масок без активации пути.
- `QNEX_IOC_NEGOTIATE` = `_IOWR('q', 0x02, struct qnex_abi_hello)` — согласование возможностей.

## 5. Правила согласования
1. `magic != "QNEX"`, `struct_size != 80` или `flags != 0` → `-EINVAL`, `active_data_path = NONE`.
2. `abi_major != 1` → `-EPROTONOSUPPORT`, `active_data_path = NONE` (молчаливая деградация запрещена).
3. `accepted_features = requested_features & kernel_features`.
4. `active_data_path = KERNEL` только если в `accepted_features` установлен `QNEX_FEAT_QMEM_MAP`; иначе `NONE`.

## 6. Безопасный каркас `qnex_skel` (инкремент 01)
- Регистрирует только misc-устройство `/dev/qnex_skel` (права `0600`).
- Не регистрирует блочных устройств, не открывает тома, не выполняет дисковый I/O.
- Общая логика `kmod/qnex_skel_logic.h` проверяется контрактным тестом `test_abi_negotiation`.

## 7. Расширение инкремента 02: `/dev/qnex` (`kmod/qnex.c`)
В инкременте 02 `active_data_path = KERNEL` выставляется при согласовании `QNEX_FEAT_KERNEL_BLOCK_IO` (без заявления `QNEX_FEAT_QMEM_MAP`).

| Код | IOCTL | Структура | Назначение и ошибки |
|---|---|---|---|
| `0x10` | `QNEX_IOC_ATTACH` | `qnex_attach_req` | Эксклюзивное подключение loop/ram/virtio по `blk_fd`. Прочие устройства/файлы → `-EINVAL`/`-EOPNOTSUPP`; повтор → `-EBUSY` |
| `0x11` | `QNEX_IOC_DETACH` | `qnex_stats_resp` | Отключение устройства владельцем или при свободном владении; при чужом владении → `-EBUSY` |
| `0x12` | `QNEX_IOC_ACQUIRE` | `qnex_owner_req` | Атомарный захват через `cmpxchg`; `epoch=0xffffffff` — wildcard. Занято → `-EBUSY`; привязка переданного токена через `target_owner` |
| `0x13` | `QNEX_IOC_TRANSFER` | `qnex_owner_req` | Передача владения (`QNEX_OWNER_NEW_TOKEN` или явный токен) с `epoch+1`. Старая эпоха → `-EACCES` |
| `0x14` | `QNEX_IOC_RELEASE` | `qnex_owner_req` | Освобождение владения с `epoch+1`. Не владелец → `-EACCES` |
| `0x15` | `QNEX_IOC_WRITE` | `qnex_io_req` | Запись 8192/65536 Б (8K RMW в 64K), `blkdev_issue_flush` → ACK (`ack_seq`). Старая эпоха → `-EACCES`; ошибка I/O/flush → `-EIO` без ACK |
| `0x16` | `QNEX_IOC_READ` | `qnex_io_req` | Чтение 8192/65536 Б без требования владения (для read-only verify) |
| `0x17` | `QNEX_IOC_SYNC` | `qnex_stats_resp` | `blkdev_issue_flush` устройства |
| `0x18` | `QNEX_IOC_SET_FAULT` | `qnex_fault_req` | Инъекция `WRITE_EIO` / `FLUSH_EIO` / `READ_EIO` (только тесты в ВМ) |
| `0x19` | `QNEX_IOC_HASH_STREEBOG` | `qnex_hash_req` | Стрибог-256 в ядре (`streebog_generic`), порядок RFC 6986 |
| `0x1a` | `QNEX_IOC_GET_STATS` | `qnex_stats_resp` | Счётчики `reads/writes/flushes/rejected_stale/io_errors` и сырое `owner_epoch` |

При закрытии дескриптора ядро автоматически освобождает принадлежащее ему владение с инкрементом эпохи. Подробности — `docs/ADR/ADR-107-kernel-data-path-epoch.ru.md`.

В инкременте 03 ABI v1.0 не изменялся; контрактные, негативные, многопоточные и 8×3 crash/recovery испытания повторены на ядре `6.1.176-qnex-kasan` с активными KASAN, UBSAN и lockdep (`docs/ADR/ADR-108-debug-kernel-and-8x3-wal-reset-matrix.ru.md`).
