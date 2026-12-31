# qnex-squfs

**SQUFS** — отказоустойчивая кластерная файловая система проекта QNEX: блочное устройство с
журналом WAL (групповой коммит, replay при монтировании), избыточностью на основе
GF(2)-дуплетов с кворумом 5-из-9, CAS-слоем (дедупликация), снапшотами copy-on-write и
фронтендами NFS/SMB/REST. Геометрия стрипов 8K/64K. Ядро data-path — kernel-mode, эпохная
защита конкурентного доступа.

English: SQUFS is the fault-tolerant clustered storage engine of the QNEX project — block
device with write-ahead log, GF(2) duplet-pair redundancy under a 5-of-9 quorum,
content-addressable dedup layer, copy-on-write snapshots and NFS/SMB/REST frontends.

Ветка `squfs-autonomous-r2-r6` — основная линия разработки (r2, релизный кандидат 1.0.0).
Документация — в этом репозитории:
- `docs/algorithms/ru/` — блочные алгоритмы с графикой (Mermaid) и математическим
  обоснованием: геометрия/стрипинг, WAL, erasure-кодирование, CRC, CAS, снапшоты, фронтенды;
- `docs/labs/ru/` — 5 лабораторных работ по передаче данных между клиентами
  (NFS-том, WAL/fsync, отказ узла и rebuild, снапшоты, сквозной PQC+SQUFS).

## Блочный алгоритм SQUFS

### Путь блока записи

```mermaid
flowchart LR
    A[Клиент<br/>NFS / SMB / REST] --> B[Фронтенд<br/>squfs-nfsd / squfs-smbd / squfs-rest]
    B --> C[WAL-движок<br/>слот транзакции 72 КиБ]
    C -->|PREPARED + fdatasync| C1[COMMITTED + fdatasync]
    C1 -->|ACK клиенту| A
    C1 -->|слияние квантов| D[Экстент 64 КиБ<br/>coalescing 8 x 8 КиБ]
    D -->|fdatasync| E[Область данных тома]
    D -->|APPLIED + fdatasync| C
    E --> F[Носители: NVMe / SATA-SAS / LTO<br/>выравнивание 64 КиБ]
```

### Путь чтения

```mermaid
flowchart LR
    A[Клиент] --> B[Фронтенд]
    B --> C{WAL: есть COMMITTED<br/>для этого экстента?}
    C -->|да| D[Наложить валидные кванты WAL<br/>поверх экстента]
    C -->|нет| E[Экстент 64 КиБ из области данных]
    D --> F[Проверка CRC32C + Стрибог-256<br/>каждого кванта]
    E --> F
    F -->|OK| G[Ответ клиенту]
    F -->|ошибка| H[-EIO: громкий отказ,<br/>без частичных данных]
```

### Отказ и восстановление узла (группа 2N+1)

```mermaid
flowchart TD
    A[Группа 2N+1, кворум N+1] -->|heartbeat потерян<br/>interval x miss_limit| B[Узел выбывает из кворум-view]
    B --> C{Кворум сохранён?}
    C -->|да: >= N+1 живых| D[Сервис продолжается<br/>degraded]
    C -->|нет| E[Запись запрещена<br/>до восстановления кворума]
    D -->|узел вернулся| F[Вступление по membership-эпохе<br/>fencing lease своей эпохи]
    F --> G[Re-apply / rebuild данных узла<br/>проверка по Стрибог-256]
    G --> H[Дайджесты сходятся — узел в группе]
```

### Карта блока: поля и размеры (формат тома SQUFS01)

| Поле | Размер | Примечание |
|---|---|---|
| Квант адресации/записи | 8 192 Б (8 КиБ) | единственный базовый блок |
| Экстент | 65 536 Б (64 КиБ) | ровно 8 квантов |
| Суперблок `SuperblockV1` | 2 048 Б в кванте 8 КиБ | primary @ 0, backup @ 64 КиБ |
| Слот WAL-транзакции | 72 КиБ | заголовок 8 КиБ + 8 квантов данных |
| Заголовок `WalTxnHeaderV1` | 8 КиБ | magic `SQUFSW1\0`, seq, valid_mask, CRC32C, SECDED |
| Область WAL | 512 КиБ (64 кванта) | 7 слотов по 9 квантов + 1 резервный |
| Bitmap экстентов `QNXBM01` | K квантов 8 КиБ | заголовок 128 Б + 8 064 Б битовая карта на квант |
| Таблица inode | T квантов 8 КиБ | запись 256 Б, 8 прямых указателей экстентов |
| Каталог `QNXDIR01` | кванты 8 КиБ | записи переменной длины, хэш имени Стрибог-256 |
| Минимальный размер тома | 1 179 648 Б | 640 КиБ служебных + 8 экстентов |

Подробности: [docs/algorithms/ru](docs/algorithms/ru).

## Сообщения об ошибках / Bug reports

Найденный дефект присылайте письмом (тема: краткое описание, тело: версия/ветка, шаги
воспроизведения, ожидаемое/фактическое поведение, логи):

- SQUFS: **bugs_squfs@russa.org**
- PQC (постквантовая криптография QNEX): **bugs_pqc@russa.org**

Bug reports by email, please include: branch/commit, reproduction steps, expected vs actual
behavior, logs. You will not receive automated confirmations; fixes land in this repository.

## Лицензия / License

Apache License 2.0, см. [LICENSE](LICENSE).
