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

## Сообщения об ошибках / Bug reports

Найденный дефект присылайте письмом (тема: краткое описание, тело: версия/ветка, шаги
воспроизведения, ожидаемое/фактическое поведение, логи):

- SQUFS: **bugs_squfs@russa.org**
- PQC (постквантовая криптография QNEX): **bugs_pqc@russa.org**

Bug reports by email, please include: branch/commit, reproduction steps, expected vs actual
behavior, logs. You will not receive automated confirmations; fixes land in this repository.

## Лицензия / License

Apache License 2.0, см. [LICENSE](LICENSE).
