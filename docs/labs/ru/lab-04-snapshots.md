# Лабораторная № 4. Снапшоты: создание, разрушение данных, откат

**Цель:** получить точку согласованности namespace, «испортить» данные после
неё и восстановить исходное состояние откатом, доказав восстановление сверкой
хэшей.

**Теория:** [snapshots-rollback.md](../../algorithms/ru/snapshots-rollback.md)
(anchors A/B `QNXSNCT1`, манифест `QNXSNP01`, WAL_TYPE_SNAPSHOT, порядок
rollback: inode/каталоги сначала, bitmap строго последней),
[cas-layer.md](../../algorithms/ru/cas-layer.md) (snapshot_pin/unpin как
COW-защита).

## Архитектура стенда

```mermaid
flowchart LR
    C[Клиент] --> F[Fs: snapshot create<br/>anchor A/B + манифест QNXSNP01]
    F --> W[WAL_TYPE_SNAPSHOT]
    W --> T["Том SQUFS01:<br/>метаданные-run снапшота<br/>+ данные (защищены CAS COW)"]
    C -->|изменить/удалить| T
    C -->|snapshot rollback| F
```

## Пошаговое выполнение

1. **Подготовка:** смонтировать том (локально или через NFS), создать
   структуру данных:

   ```bash
   mkdir -p /mnt/snap-lab/work
   for f in report.csv notes.txt; do
       head -c 65536 /dev/urandom > /mnt/snap-lab/work/$f
   done
   sha256sum /mnt/snap-lab/work/* | tee /tmp/before.sha256
   ```

2. **Снять снапшот** (точка согласованности):

   ```bash
   squfs snapshot create vol04 baseline          # (CLI зависит от сборки)
   squfs snapshot list vol04
   ```

   В списке: манифест `QNXSNP01` с именем `baseline`, временем,
   `wal_epoch` — последним подтверждённым WAL seq.

3. **«Испортить» данные** тремя способами: изменить файл, удалить файл,
   создать лишний:

   ```bash
   echo "CORRUPTED" >> /mnt/snap-lab/work/report.csv
   rm /mnt/snap-lab/work/notes.txt
   head -c 131072 /dev/urandom > /mnt/snap-lab/work/junk.tmp
   sha256sum /mnt/snap-lab/work/report.csv       # хэш изменился
   ```

4. **Проверить видимость снапшота** до отката (read-only view):

   ```bash
   squfs snapshot view vol04 baseline -- ls /work   # (команда зависит от сборки)
   # исходные report.csv и notes.txt видны, junk.tmp отсутствует
   ```

5. **Откатиться:**

   ```bash
   squfs snapshot rollback vol04 baseline
   sha256sum -c /tmp/before.sha256
   ls /mnt/snap-lab/work     # report.csv и notes.txt на месте, junk.tmp нет
   ```

6. **Проверка идемпотентности отката:** выполните шаг 5 ещё раз — образ
   остаётся byte-в-byte идентичным:

   ```bash
   sha256sum /srv/squfs/vol04.img | tee /tmp/after-rollback-1.sha256
   squfs snapshot rollback vol04 baseline
   sha256sum -c /tmp/after-rollback-1.sha256   # OK: повторный откат — no-op
   squfs verify /srv/squfs/vol04.img --json    # целостность подтверждена
   ```

## Ожидаемый результат

- Снапшот `baseline` создаётся атомарно: после команды он либо полностью
  видим через `snapshot list`, либо отсутствует («либо есть, либо нет»).
- После отката `sha256sum -c /tmp/before.sha256` — все файлы `OK`;
  `junk.tmp` отсутствует.
- Повторный откат не изменяет хэш образа; `verify` чистый.

## Контрольные вопросы

1. Почему откат применяет bitmap строго последней структурой?
2. Что происходит с данными файлов, защищённых CAS, при удалении файла после
   снапшота? Роль `snapshot_pin/unpin`.
3. Как torn-write при записи anchor безопасен (схема A/B)?

## Критерии сдачи

- Выполнены шаги 1–6; сверка хэшей до/после отката совпала.
- Продемонстрирована идемпотентность повторного отката.
- Ответы на контрольные вопросы.
