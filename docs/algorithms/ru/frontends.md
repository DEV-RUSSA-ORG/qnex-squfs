# Фронтенды SQUFS: NFSv3, SMB2.1, REST, gRPC, CSI

Принцип: сетевые протоколы существуют **только на границе системы**. Внутри
доверенного контура SQUFS работает напрямую с блочным устройством; внешние
клиенты подключаются через userspace-шлюзы (Front-End), каждый из которых
экспортирует ровно один каталог и не может выйти за его пределы по построению.

```mermaid
flowchart LR
    subgraph EXT["Внешние клиенты"]
    C1[Linux / UNIX<br/>mount -t nfs]
    C2[Windows / macOS<br/>\\\\host\\share]
    C3[Приложения<br/>HTTP/JSON]
    end
    subgraph FE["Front-End шлюзы (userspace, непривилегированные)"]
    N[squfs-nfsd<br/>NFSv3 + MOUNTv3]
    S[squfs-smbd<br/>SMB2.1]
    R[squfs-rest<br/>HTTP/JSON /metrics]
    G[gRPC squfs.v1<br/>10 rpc]
    end
    X["Единый адаптер экспорта IExportFs"]
    K[SQUFS: WAL -> экстенты 64 КиБ]
    C1 --> N
    C2 --> S
    C3 --> R
    C3 --> G
    N --> X
    S --> X
    R --> K
    G --> K
    X --> K
```

Все мутирующие операции шлюзов обязаны пробрасывать инвариант ядра
«WAL → flush/fsync → ACK»: например, WRITE со стабильностью FILE_SYNC и
SMB WRITE выполняют `fdatasync` до ответа клиенту.

## NFSv3 (`squfs-nfsd`)

- Программы: NFS **prog 100003 v3** (RFC 1813) и MOUNT **prog 100005 v3**;
  XDR и ONC RPC реализованы собственным кодом (без внешних библиотек),
  record-marking по TCP; обе программы на одной паре портов TCP+UDP,
  **rpcbind не требуется** (клиент: `-o proto=tcp,port=<p>,mountport=<p>`).
- Процедуры: NULL, GETATTR, SETATTR, LOOKUP, ACCESS, READ, WRITE, CREATE,
  MKDIR, REMOVE, RMDIR, RENAME, READDIR, READDIRPLUS, FSSTAT, FSINFO,
  PATHCONF, COMMIT; MNT/UMNT/EXPORT.
- `WRITE stable=FILE_SYNC` делает `fdatasync` до ответа; DATA_SYNC/UNSTABLE —
  writeback с последующим COMMIT.
- **Filehandle 32 байта:** `{magic "SQNF"(4) | export-id(4) | inode/ключ(8) |
  generation(4) | reserved(4) | checksum(8)}`, checksum = первые 8 байт
  Стрибог-256 от первых 24 байт. Битый fh → `NFS3ERR_BADHANDLE`; протухший →
  `STALE` с повторной валидацией.
- WCC-атрибуты (pre/post_op_attr) по RFC для всех мутирующих операций;
  READDIR/READDIRPLUS постраничные (cookie = индекс записи).
- Ограничения v1: NFSv4 и NLM-блокировки не входят (клиенты монтируют с
  `nolock`, модель «один писатель на том»); READLINK/SYMLINK/MKNOD/LINK —
  `PROC_UNAVAIL`; аутентификация AUTH_NONE/AUTH_UNIX; один экспорт на
  инстанс.

Пример монтирования:

```bash
mount -t nfs -o proto=tcp,port=2049,mountport=2049,nolock \
    <host>:/squfs /mnt/shared
```

## SMB2.1 (`squfs-smbd`)

- Диалект **0x0210 (MS-SMB2)**, TCP 445 (по умолчанию; 0 = эфемерный порт),
  NetBIOS-фрейминг сессии (NBSS тип 0x00), заголовок SMB2 64 байта.
- Команды: NEGOTIATE, SESSION_SETUP (raw NTLMSSP), TREE_CONNECT, CREATE
  (все шесть диспозиций), READ, WRITE, CLOSE (`FILE_DELETE_ON_CLOSE`
  исполняется здесь), FLUSH, ECHO, QUERY_DIRECTORY, QUERY_INFO, LOGOFF,
  TREE_DISCONNECT; составные запросы ≤ 16 шагов.
- **FileId 16 байт:** `{magic "SQSB"(4) | export-id(4) | open-id(8)}`;
  неизвестный open-id → `STATUS_FILE_CLOSED`.
- **WRITE выполняет `fdatasync` до ответа** — канон-инвариант.
- Аутентификация: challenge-response NTLMSSP-обмен без проверки — любой
  authenticate отображается на гостевую сессию. По канону секреты не входят
  в контур; ни пароли, ни хэши, ни ключи нигде не хранятся.
- Ограничения v1: SPNEGO-обёртка, SMB3-диалекты, подпись и шифрование,
  oplocks/leases, CHANGE_NOTIFY, SET_INFO, IOCTL — не реализованы.

Пример подключения Windows: `\\<host>\squfs`.

## REST (`squfs-rest`)

HTTP/JSON поверх CLI-семантики `squfs`:

| Ресурс | Операции |
|---|---|
| `/v1/volumes` | mkimg, `/{name}` verify, `/namespace` (create/mkdir/link/unlink/rename/truncate/ls/stat/map), `/raw` write/read квантами 8/64 КиБ |
| `/v1/snapshots` | list / create / rm / rollback |
| `/v1/probe` | обнаружение устройств (read-only) |
| `/v1/teleport` | export/import (манифест + CAS-пейлоады) |
| `/v1/rep` | configure/join/leave/validate/epoch |
| `/metrics` | Prometheus exposition |

Встроенный мини-сервер без внешних зависимостей: ручной HTTP/1.1, лимиты
64 КиБ/16 МиБ, thread-per-connection с per-volume мьютексами.
Соответствие errno→HTTP: 400/404/409/403/507.

## gRPC (`squfs.v1/SqufsManager`)

Канонический кросс-процессный контракт (proto3): MkVolume, VerifyVolume,
ListSnapshots, CreateSnapshot, DeleteSnapshot, RollbackSnapshot, Probe,
TeleportExport, TeleportImport, RepStatus. Wire-кодек — proto3-совместимое
подмножество (varint, length-delimited, embedded messages); замена на
protoc-генерацию выполняется без изменения IDL.

## CSI / Kubernetes

Адаптер CSI v1: Identity/Controller/Node наборы, тома — образы SQUFS01,
capacity кратна 1 МиБ (минимум 2 МиБ), идемпотентность create/delete,
publish = symlink на образ после обязательного stage; через опубликованный
таргет читается живой magic `SQUFS01`.

## PQC-транспорт между узлами

Внутрикластерный транспорт защищён постквантовым согласованием ключа:

- KEM: **ML-KEM-768** (по канону); референс-сборки могут использовать
  обучающий LWE-KEM в структуре FrodoKEM с пониженными параметрами
  (n=64, n̄=8, q=2¹⁵) — не продовый уровень безопасности.
- Установление сессии (beacon PQBC): HELLO(nonce) → CHALLENGE(nonce, pk) →
  RESPONSE(ct, mac) → ACCEPT(mac); сессионные ключи KDF на Стрибог-512.
- Фрейм: `le32(len) ‖ le64(seq) ‖ ciphertext ‖ mac32`; keystream
  `S256(enc_key ‖ "PQCS" ‖ seq ‖ chunk)` по 32 Б; MAC
  `S256(mac_key ‖ "PQCF" ‖ seq ‖ ct)`; приёмник принимает строго возрастающий
  seq (anti-replay) и проверяет MAC (`-EBADMSG`).

## Источники

- ADR-112 «NFSv3 userspace-сервер squfs-nfsd».
- ADR-119 «squfs-smbd: userspace SMB2.1-сервер».
- ADR-121 «Экосистема ЭТАПА 5: REST, gRPC, метрики, CSI».
- ADR-120 «Отказоустойчивость ЭТАПА 4» — PQC-транспорт, beacon.
- Канон SQUFS-CANON-v1, блок E (криптостек, ML-KEM-768), блок G (внешний API).
