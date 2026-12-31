# Лабораторная № 1. Два клиента, общий SQUFS-том через NFS-фронтенд

**Цель:** обеспечить передачу файла между двумя клиентами через общий том
SQUFS, экспортированный по NFSv3, и доказать сквозную целостность данных
сверкой SHA-256.

**Теория:** [frontends.md](../../algorithms/ru/frontends.md) (архитектура
Front-End, filehandle 32 Б, FILE_SYNC→fdatasync),
[geometry-striping.md](../../algorithms/ru/geometry-striping.md) (квант 8 КиБ /
экстент 64 КиБ).

## Архитектура стенда

```mermaid
flowchart LR
    subgraph N1["node1 (10.0.0.11)"]
    A1[Клиент A<br/>генерирует файл]
    end
    subgraph SRV["storage (10.0.0.10)"]
    D[squfs-nfsd<br/>NFSv3 + MOUNTv3] --> T["SQUFS-том"]
    end
    subgraph N2["node2 (10.0.0.12)"]
    B1[Клиент B<br/>читает файл]
    end
    A1 -->|WRITE FILE_SYNC| D
    B1 -->|READ| D
```

## Пошаговое выполнение

1. **Подготовка тома на storage (10.0.0.10):**

   ```bash
   squfs mkimg --size 64M --inodes 256 /srv/squfs/vol01.img
   squfs-nfsd --export /srv/squfs/vol01.img --backend squfs \
       --port 2049 --bind 10.0.0.10
   ```
   (флаги запуска — параметр зависит от сборки)

2. **Монтирование на обоих клиентах** (rpcbind не требуется — порты
   передаются явно):

   ```bash
   # node1 и node2
   mount -t nfs -o proto=tcp,port=2049,mountport=2049,nolock \
       10.0.0.10:/squfs /mnt/shared
   ```

3. **Клиент A создаёт файл** детерминированным содержимым (≥ 3 экстента,
   т.е. ≥ 192 КиБ, чтобы гарантированно занять несколько экстентов 64 КиБ):

   ```bash
   # node1
   dd if=/dev/urandom of=/tmp/payload.bin bs=1M count=1
   sha256sum /tmp/payload.bin | tee /tmp/payload.sha256
   cp /tmp/payload.bin /mnt/shared/inbox/payload.bin
   sync
   ```

4. **Клиент B читает и сверяет:**

   ```bash
   # node2
   sha256sum -c /tmp/payload.sha256   # хэш передан по доверенному каналу
   ls -l /mnt/shared/inbox/payload.bin
   ```

5. **Проверка на стороне сервера** (read-only, образ не модифицируется):

   ```bash
   # storage
   squfs verify /srv/squfs/vol01.img --json
   ```

## Ожидаемый результат

- `sha256sum -c` на node2: `OK`.
- `squfs verify` — все проверки CRC32C/Стрибог-256 пройдены, ожидающих
  применения COMMITTED-транзакций нет (все APPLIED).
- `mount` на node2 дошёл до сервера без `STALE`/`BADHANDLE`.

## Контрольные вопросы

1. Почему клиенты монтируют с `nolock`? Какая модель доступа к тому при этом
   предполагается?
2. Что гарантирует FILE_SYNC-запись NFS и в какой точке протокола WAL
   выдаётся ACK?
3. Из скольких квантов и экстентов состоит файл 1 МиБ в терминах геометрии
   SQUFS?

## Критерии сдачи

- Выполнены шаги 1–5, сверка SHA-256 прошла на обоих клиентах.
- Приведён вывод `squfs verify` без ошибок целостности.
- Ответы на контрольные вопросы устны или письменно.
