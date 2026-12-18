# ADR-119 — `squfs-smbd`: userspace SMB2.1-сервер, ячейка CIFS/SMB матрицы таргетов (Этап 3)

- **Дата:** 2026-12-18 · **Статус:** ACCEPTED · **Ветка:** `squfs-autonomous-stage3`
- **Нормативная база:** `SQUFS-CANON-v1` (G.1 внешний интерфейс / Front-End; A.4 ГОСТ внутри контура; без секретов в контуре), ADR-112 (NFSv3 Front-End — архитектурный образец), ADR-117 (TSan-контур), know-how QTAFS §1 («внешние клиенты — только Front-End шлюзы»)

## 1. Контекст

Матрица таргетов полигона (Этап 3) получила ячейку NFS с `squfs-nfsd` (ADR-112). Строка матрицы «сетевые шары: NFS, CIFS, SMB» (канон) требует ячейку CIFS/SMB без samba: та же экспорт-адаптерная архитектура, тот же контракт IExportFs для будущего FS-слоя, та же userspace-модель «одно соединение — один поток». SMB2.1 (диалект 0x0210, MS-SMB2) — минимальный диалект, закрывающий современных клиентов; SMB1/CIFS устарел и не реализуется.

## 2. Решение

### 2.1. Архитектурная позиция: SMB2.1 = Front-End
1. SMB существует **только на границе системы** для внешних клиентов (канон G.1). SMB-механики внутри доверенного контура нет: сервер — непривилегированный userspace-процесс, экспортирующий ровно один каталог через `IExportFs`; выход за границу экспорта невозможен по построению (компоненты пути валидируются, `..` отклоняется, бэкенд работает с относительными путями, симлинки не следуются — `ELOOP` → `STATUS_OBJECT_PATH_NOT_FOUND`).
2. Доступ к хранилищу переиспользует **тот же адаптер IExportFs, что у NFSv3** (`squfs_nfsd.h`): бэкенд `posix` экспортирует каталог хоста сегодня; заглушка `squfs` возвращает `-EOPNOTSUPP` (`STATUS_NOT_IMPLEMENTED`), пока FS-слой инкремента 04 не встанет за теми же сигнатурами.

### 2.2. Состав сервера (`src/squfs_smbd.cpp`, `include/squfs_smbd.h`)
1. **Команды SMB2.1**: NEGOTIATE (диалекты 0x0202/0x0210, пустой security buffer — NTLMSSP начинается на SESSION_SETUP), SESSION_SETUP (конечный автомат raw NTLMSSP: NEGOTIATE → CHALLENGE `STATUS_MORE_PROCESSING_REQUIRED` → AUTHENTICATE → гость), TREE_CONNECT (одно имя шары, иначе `STATUS_BAD_NETWORK_NAME`), CREATE (все шесть диспозиций; `FILE_DIRECTORY_FILE` → mkdir; create-контексты отвечаются `STATUS_NOT_IMPLEMENTED`), READ, WRITE (fdatasync до ответа — канон-инвариант «flush → ACK»), CLOSE (`FILE_DELETE_ON_CLOSE` исполняется здесь — это путь удаления), FLUSH, ECHO, QUERY_DIRECTORY (классы 0x01/0x02/0x03/0x0C/0x25; `RESTART_SCAN`/`RETURN_SINGLE_ENTRY`/`INDEX_SPECIFIED`; индекс возобновления на дескриптор каталога), QUERY_INFO (тип FILE: BASIC/STANDARD/INTERNAL/NAME/ALL/NETWORK_OPEN), LOGOFF, TREE_DISCONNECT. Составные запросы (NextCommand) отвечаются последовательно, ≤16 шагов; неподдерживаемые команды → `STATUS_INVALID_DEVICE_REQUEST`.
2. **Проводные детали**: NetBIOS-фрейминг сессии (NBSS тип 0x00) поверх TCP 445 (по умолчанию; `0` = эфемерный для тестов); заголовок SMB2 64 байта; лейауты полей сверены с `linux-6.18 fs/smb` (ksmbd/cifs) и MS-SMB2: ответ NEGOTIATE несёт 4-байтовый NegotiateContextOffset (reserved до 3.1.1), у ответа CLOSE StructureSize 60 без FileId, у FILE_ID_BOTH_DIRECTORY_INFORMATION фиксированная часть 104 с FileId на смещении 96. Одно соединение = один поток (модель qtafs/NFSd), accept-цикл с shutdown через join, `SIGPIPE` игнорируется.
3. **16-байтовый FileId**: `{magic "SQSB"(4) | export-id(4) | open-id(8)}`; неизвестный open-id → `STATUS_FILE_CLOSED`, порча кодека → `STATUS_INVALID_HANDLE`. Состояние на открытие (путь, is_dir, delete_on_close, индекс возобновления каталога) — в защищённой мьютексом карте; сессии и деревья — тот же паттерн (счётчики session id / tree id).
4. **Диспозиции создания против IExportFs**: SUPERSEDE → remove+create; OPEN → должен существовать; CREATE → не должен существовать (`STATUS_OBJECT_NAME_COLLISION`); OPEN_IF; OVERWRITE[/_IF] → `setattr(size=0)`. `FILE_DELETE_ON_CLOSE` валидируется на CREATE (на read-only экспорте падает там же) и исполняется на CLOSE.
5. **Read-only экспорт**: любая мутирующая операция (create/supersede/overwrite/write/delete-on-close) возвращает `STATUS_MEDIA_WRITE_PROTECTED` до обращения к бэкенду — зеркало `NFS3ERR_ROFS` из ADR-112.

### 2.3. Аутентификация: только анонимный/гостевой контекст (Канон: без секретов в контуре)
1. SESSION_SETUP реализует минимальный **raw NTLMSSP-обмен**: type-1 NEGOTIATE → type-2 CHALLENGE (случайный 8-байтовый server challenge), type-3 AUTHENTICATE → **всегда принимается, отображается на гостевую сессию** (`SMB2_SESSION_FLAG_IS_GUEST`). Ни пароли, ни хэши, ни ключи нигде не хранятся и не сравниваются; пустой security buffer открывает анонимную null-сессию (`IS_GUEST|IS_NULL`). Это намеренно: по канону секреты не входят в контур, а тестовый контур не должен от них зависеть.
2. SPNEGO-обёртка, проверка NTLM-ответа, SMB-подпись и SMB3-шифрование — **ограничения v1** (§3): сервер анонсирует подпись «enabled, not required», поле подписи остаётся нулевым.

### 2.4. Демон `squfs-smbd`
`squfs-smbd --export <path> --backend posix|squfs --share squfs --port 445 --bind 0.0.0.0 --readonly`; штатная остановка по SIGINT/SIGTERM; `SQSMBD_TRACE=1` трассировка сообщений. Порт 445 < 1024: root/CAP_NET_BIND_SERVICE на полигоне; тесты — эфемерный порт на 127.0.0.1 без root.

### 2.5. Верификация (`tests/test_smbd.cpp`, только 127.0.0.1, без root и внешних инструментов)
Минимальный самодельный SMB2-клиент в тесте (NBSS-фрейминг, кодек заголовка, анонимные NTLMSSP-сообщения). **30 циклов**: свежее соединение для циклов 0–19 (NEGOTIATE → SESSION_SETUP×2 → TREE_CONNECT на цикл), повторное использование соединения для циклов 20–29 (TREE_DISCONNECT/reconnect в той же сессии) — на цикл: CREATE (action CREATED; повторный CREATE → COLLISION) → WRITE по невыровненному смещению 65533 (пересекает границу 128 КиБ) + нечётный head-чанк → READ **byte-exact** против паттерна inheritance-матрицы → QUERY_INFO FILE_ALL_INFORMATION (eof, attrs, file id) → MKDIR через CREATE + мультикомпонентный create внутри → QUERY_DIRECTORY (обход ID_BOTH с пейджингом, RESTART_SCAN/single-entry/index-resume, фильтр `*.dat` подкаталога) → CLOSE → удаление через CREATE(DELETE_ON_CLOSE)+CLOSE → OPEN доказывает NOT_FOUND. Негативы: порча FileId → INVALID_HANDLE / неизвестный id → FILE_CLOSED, `..` → OBJECT_NAME_INVALID, write по дескриптору каталога → FILE_IS_A_DIRECTORY, read/query_dir по файловому дескриптору → INVALID_PARAMETER, чужая шара → BAD_NETWORK_NAME, буфер 8 байт → BUFFER_OVERFLOW, неизвестная команда 0x00FF → INVALID_DEVICE_REQUEST, чтение за EOF → STATUS_END_OF_FILE. **Пейджинг на 60 файлах** (≥2 страниц, класс DIRECTORY_INFORMATION, фильтр `page*`). Фазы: read-only экспорт (мутации → MEDIA_WRITE_PROTECTED) и заглушка squfs (CREATE → NOT_IMPLEMENTED). **Конкурентная фаза**: 4 потока × 25 итераций create/write/read/delete по разным соединениям — рабочая нагрузка гонок. Подключён в `tests/run-tests.sh`.

## 3. Ограничения v1 (фиксированный объём)
1. **SPNEGO / GSSAPI-обёртка** — только raw NTLMSSP-токены; клиентам Windows с SPNEGO нужна обёртка (кодек type-1/2/3 на месте).
2. **NTLM-аутентификация** — challenge выдаётся, но не проверяется: любой authenticate становится гостем. Интеграция с учётками или ключевая аутентификация — отдельное решение с политикой обращения с секретами.
3. **SMB-подпись / шифрование, диалекты SMB3.x** — не согласуются; поле подписи нулевое.
4. **Oplocks/leases, durable-дескрипторы, CHANGE_NOTIFY, SET_INFO, IOCTL, LOCK диапазонов** — `STATUS_INVALID_DEVICE_REQUEST` / `STATUS_NOT_IMPLEMENTED`; модель «один писатель на том» как в ADR-112 §3.2.
5. **Create-контексты** (расширения SMB2.1) — отклоняются `STATUS_NOT_IMPLEMENTED`.
6. **QUERY_INFO**: только тип FILE; FILESYSTEM/SECURITY/QUOTA → `STATUS_NOT_IMPLEMENTED`.
7. Индекс возобновления QUERY_DIRECTORY привязан к дескриптору, листинг — отсортированный порядок бэкенда; конкурентные мутации при пейджинге могут сдвигать индексы (тот же posix-кавест, что ADR-112 §3.6).

## 4. Последствия
- Ячейка CIFS/SMB матрицы таргетов закрыта userspace-шлюзом SMB2.1 на общем с NFS экспорт-адаптере — без samba, без модулей ядра, с тем же контрактом интеграции для FS-слоя инкремента 04.
- Тестовый контур вырос до 13 сценариев `run-tests.sh` (было 12); `test_smbd` добавлен в TSan-контур (фактически многопоточен по критерию ADR-117 §3.1: accept-цикл + потоки соединений по общему сессионному состоянию).
- Front-End таргета теперь покрывает NFSv3 (ADR-112), iSCSI (ADR-111) и SMB2.1 (этот ADR).

## 5. Заметки интеграции для инкремента 04
Тот же контракт, что ADR-112 §5 — реализовать `IExportFs` поверх FS-слоя SQUFS; `file_id` = ключ/ino объекта с реальной генерацией; `flush()` обязан гарантировать инвариант «WAL → flush/fsync → ACK». Кодек SMB не зависит от бэкенда.

---
[KUZNETS] · [ZASLON]
