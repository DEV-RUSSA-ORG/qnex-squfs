# ADR-112 — NFSv3 userspace-сервер `squfs-nfsd`: Front-End таргета полигона (ЭТАП 3, часть 2)

- **Дата:** 2026-12-17 · **Статус:** ACCEPTED · **Ветка:** `squfs-autonomous-nfs` (agent-28)
- **Нормативная база:** `SQUFS-CANON-v1.ru.md` (G.1 — внешний интерфейс/Front-End; A.4 — Стрибог внутри контура), know-how QTAFS §1 («внешние клиенты — только Front-End шлюзы»), матрица наследования qtafs (Nfs3Server `qnexstor.cpp:1276-1785`, гейт M5)

## 1. Контекст

Полигону 20 ТБ (ЭТАП 3/7) нужен штатный способ отдать данные внешним клиентам без `nfs-kernel-server`. В qtafs это закрывал боевой `Nfs3Server` (~480 строк, RFC 1813, гейт M5: pull 35 томов seclock000 с чекпоинтами). ФС-слой SQUFS (инкремент 04) в соседней ветке ещё в разработке, поэтому экспорт строится поверх **адаптера каталога экспорта** (`IExportFs`) с двумя бэкендами: `posix` (экспорт каталога хоста — полигон и тесты сейчас) и `squfs` (заглушка `-EOPNOTSUPP`; реализацию за тем же интерфейсом подключит интегратор после мержа инкремента 04).

## 2. Решение

### 2.1. Архитектурное положение: NFSv3 = Front-End
1. NFSv3 — **только граница системы** для внешних клиентов (know-how §1; канон G.1: универсальный внешний интерфейс через версионированные адаптеры). Внутри доверенного контура данных никакого NFS не существует: движок SQUFS работает напрямую с `/dev/qnex` (инкременты 01–03).
2. NFSv3-порт не является точкой входа в контур: сервер — userspace-процесс без привилегий ядра, экспортирующий ровно один заданный каталог; traversal за пределы экспорта невозможен по построению (имена с `/` отклоняются, бэкенд работает относительными путями, symlink'и внутри экспорта не следуются — `ELOOP` → `NFS3ERR_NOTSUPP`).

### 2.2. Состав сервера (`src/squfs_nfsd.cpp`, `include/squfs_nfsd.h`)
1. **Процедуры NFSv3** (prog 100003 v3): NULL, GETATTR, SETATTR (mode/uid/gid/size/atime/mtime + ctime-guard → `NFS3ERR_NOT_SYNC`), LOOKUP, ACCESS, READ, WRITE (stable=FILE_SYNC делает `fdatasync` до ответа; DATA_SYNC/UNSTABLE — writeback с COMMIT), CREATE (UNCHECKED/GUARDED/EXCLUSIVE), MKDIR, REMOVE(12), RMDIR, RENAME, READDIR, READDIRPLUS, FSSTAT, FSINFO, PATHCONF, COMMIT. READLINK/SYMLINK/MKNOD/LINK — не реализованы (`PROC_UNAVAIL`), см. §3.
2. **MOUNTv3** (prog 100005 v3): NULL, MNT (проверка пути экспорта, выдача корневого fh, список auth-flavors), UMNT, UMNTALL, DUMP (пусто), EXPORT (одна запись — наш экспорт).
3. **XDR и ONC RPC вручную** (как qtafs, без внешних библиотек): record-marking по TCP, обе программы диспетчеризуются на одной паре портов TCP+UDP; rpcbind/portmapper **не требуется** (клиент: `-o proto=tcp,port=<p>,mountport=<p>`).
4. **Транспорт**: TCP (по умолчанию 2049, порт конфигурируем, `0` = ephemeral для тестов) и UDP (датаграммы ≤ 64 КиБ; большие ответы — только TCP); одно соединение = один поток (модель qtafs), акцепт-цикл + join-грация при останове, `SIGPIPE` игнорируется.
5. **Filehandle 32 байта**: `{magic "SQNF"(4) | export-id(4) | inode/ключ(8) | generation(4) | reserved(4) | checksum(8)}`, где checksum = первые 8 байт **Стрибог-256** от первых 24 байт (канон A.4: внутри контура только ГОСТ; реализация — `squfs::streebog256`). Битый fh → `NFS3ERR_BADHANDLE`(10001); неизвестный/протухший → `STALE`(70) с валидацией inode+путь повторным stat.
6. **WCC-атрибуты** заполняются по RFC (pre_op_attr/post_op_attr) для всех мутирующих операций; READDIR/READDIRPLUS — постраничные (cookie = индекс записи, cookieverf фиксированный, несовпадение верификера → `BAD_COOKIE`), READDIRPLUS отдаёт атрибуты и handle записей.

### 2.3. Адаптер каталога экспорта `IExportFs` (контракт для инкремента 04)
```cpp
class IExportFs {  // все методы: 0 или -errno
    stat(rel, ExportAttr*)            // file_id (inode/ключ), generation, type, mode, размеры, времена
    open(rel, O_RDONLY|O_WRONLY, mode) -> fh
    read(fh, off, buf, len) / write(fh, off, buf, len)
    flush(fh)                         // COMMIT / FILE_SYNC
    close(fh)
    create(rel, mode, exclusive)      // UNCHECKED=open-or-create, GUARDED/EXCLUSIVE=O_EXCL
    mkdir(rel, mode) / remove(rel) / rmdir(rel)
    rename(from, to) / setattr(rel, ExportSetattr{mode,uid,gid,size,atime,mtime})
    readdir(rel, vector<ExportDirent>*) // полный отсортированный листинг; сервер делит по cookie
};
```
Пути — относительные, ровно один компонент. Бэкенд `posix` — тонкая обёртка над POSIX API; бэкенд `squfs` — заглушка со `-EOPNOTSUPP` на всём (MNT → `MNT3ERR_NOTSUPP`). Замечания для интеграции — §5.

### 2.4. Демон `squfs-nfsd`
`squfs-nfsd --export <path> --backend posix|squfs --port 2049 --bind 0.0.0.0 --readonly`; SIGINT/SIGTERM — штатная остановка; `SQNFSD_TRACE=1` — трассировка RPC. Порт 2049 < 1024: на полигоне запуск от root/CAP_NET_BIND_SERVICE; тесты используют ephemeral-порт на 127.0.0.1 без root.

### 2.5. Проверка (`tests/test_nfsd.cpp`, только 127.0.0.1, без root, без внешних утилит)
Собственный минимальный NFSv3-клиент внутри теста (XDR руками, record-marking TCP). Сценарий из **50 циклов**: MNT → GETATTR → CREATE → WRITE(FILE_SYNC) → COMMIT → READ **побайтовой сверкой** с детерминированным паттерном матрицы наследования `w[k]=((s+b)<<40)^((lba+b)<<16)^k`, адаптированным побайтово (нативные u64-слова; k=off/8, lba=off/512, b=(off/65536)%32) → LOOKUP (handle согласован) → READDIRPLUS → REMOVE → GETATTR(`STALE`) → UMNT. Границы: запись на непозиционном смещении 65533 через границу 128 КиБ, odd-size хвост, чтение за EOF, SETATTR-truncate, MKDIR/RENAME/RMDIR, CREATE UNCHECKED/GUARDED (`EXIST`), ACCESS, FSSTAT/FSINFO/PATHCONF, READDIR-пейджинг по cookie (80 записей, ≥2 страниц), битый fh → `BADHANDLE`. Фазы: read-only экспорт (все мутации → `NFS3ERR_ROFS`(30)) и squfs-заглушка (MNT → `NOTSUPP`). Подключён в `tests/run-tests.sh`.

## 3. Ограничения v1 (фиксируем)
1. **NFSv4 / NFSv4.1, ACL (NFSACLprog 100227), квоты (RQUOTA)** — не входят в v1; запросы к 100227 получают `PROG_UNAVAIL` (как в qtafs).
2. **Блокировки NLM (prog 100021/100024)** — не входят в v1: SQUFS v1 — необщая ФС с единым писателем на том; клиенты монтируют с `nolock`. Возврат NLM — отдельное решение с участием арбитража эпох (ЭТАП 4).
3. READLINK/SYMLINK/MKNOD/LINK — `PROC_UNAVAIL`; symlink внутри экспорта не следуется.
4. CREATE EXCLUSIVE: верификатор создания на posix-бэкенде не персистентен (обрабатывается как GUARDED; повтор после сбоя получает `EXIST` и трактуется клиентом штатно). Персистентный verifier — к инкременту 04 (xattr/слот верификатора объекта).
5. RPCSEC_GSS / Kerberos — нет; AUTH_NONE/AUTH_UNIX (парсинг и пропуск, модель qtafs). Несколько экспортов на инстанс — нет (один `--export`, export-id=1).
6. READDIR-куки — индексы отсортированного листинга: вставки/удаления во время перелистывания сдвигают куки (cookieverf это не ловит; ограничение posix-бэкенда, для squfs-бэкенда решаемо cookie=ключа объекта).

## 4. Последствия
- Полигон получил NFSv3-совместимый вход (RFC 1813, MOUNTv3, READDIRPLUS, COMMIT) без nfs-kernel-server; код перенесён по канону (своя реализация, без GPL-кода ядра).
- Тестовый контур вырос до 12 сценариев `run-tests.sh` (было 11), все без root и внешних утилит.

## 5. Замечания для интеграции с инкрементом 04
1. Реализовать `IExportFs` поверх ФС-слоя SQUFS: `file_id` = ключ/ino объекта, `generation` = поколение объекта (настоящее, в отличие от posix-ctime); fh формат и XDR-слой менять не потребуется.
2. `create(..., exclusive)` — сохранить createverf3 (8 байт) в метаданных объекта, чтобы дожать семантику CREATE EXCLUSIVE.
3. `readdir` отдавать в стабильном порядке объекта (имя или ключ); при смене нумерации обновить логику cookie (сейчас индекс).
4. Для нескольких экспортов поднять `export-id` из опций и убрать заглушку path-проверки MNT.
5. `flush()` должен гарантировать канон-инвариант «WAL → flush/fsync → ACK» (инвариант 1): для squfs-бэкенда — проброс коммита WAL-транзакции.

---
[КУЗНЕЦ] · [ЗАСЛОН]
