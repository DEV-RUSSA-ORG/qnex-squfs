# Provenance SQUFS 1.0.0

- **Дата фиксации:** 2026-12-31 (UTC)
- **Исполнитель:** КУЗНЕЦ Разума Улья (субагент devpc000; нагрузка ai.lan, транзит ai.lan-hub)
- **Волна:** SQUFS-REL-2026-12-31 · **Claim:** /swarm/queue/claims/SQUFS-REL-2026-12-31
- **Тег:** squfs-1.0.0 (аннотированный, на коммите артефактов этого дерева; hash тега — в отчёте волны и выводе `git tag -v`/show)

## Входы (канонические хэши)

| Артефакт | Значение |
|---|---|
| База релизной линии r2-r6 | 98fc073de155e007dbbc0f2cde8f3c7e7d2714cc |
| Вершина stage7 (22 коммита) | 84c242c (ветка squfs-autonomous-stage7) |
| Релизный merge stage7→r2-r6 | a4c830bdb0d211b83e73fc094e95b8cd75d7d25b (коммит этой волны) |
| Аудиторская ветка release-audit | fd4f9a8 — код предком релизной линии (вошёл через stage7 1c2b1c5); использована как чек-лист |
| Коммит артефактов 1.0.0 | (этот коммит) |
| Канон-репозиторий | /mnt/array/qnex/squfs-auto/squfs.git (не модифицировался) |
| Рабочий клон | /mnt/array/qnex/squfs-rel |
| Публичный mirror | /mnt/array/qnex/squfs-auto/pub/qnex-squfs.git → github.com/DEV-RUSSA-ORG/qnex-squfs |

## Среда гейтов (ai.lan)

- Хост: ai.lan (32 vCPU, 2×NUMA, /mnt/array 6.8 ТБ), пользователь sarm, без root.
- Builder-образ: localhost/squfs-r1r2-builder:debian12 (Debian 12, g++ 12.2, protobuf 3.21.12, grpc++ 1.51.1).
- kmod-ВМ: QEMU -enable-kvm, kernel 6.1.176-qnex-debug (KASAN/UBSAN/lockdep, vm/kernel-debug.config), 2 загрузки, SysRq-b между фазами.
- Логи: /tmp/squfs-rel-gate.log (unit+build), /tmp/squfs-rel-tsan.log (TSan), /mnt/array/qnex/squfs-rel/work-qmem-vm/logs/serial.log (kmod ВМ), /mnt/array/qnex/squfs-rel-logs/evo-smoke-rel-selftest.log (ISO self-test 21/21).

## Связанные внешние артефакты

| Артефакт | Хэш/путь |
|---|---|
| ISO qnex-os-v0.12.1-evo-squfs | sha256 56301d20782d1973f0fed615ba511384abeb1c46cffdd5a0e6b381a7d388359a (agent-15; self-test 21/21 перепроверен волной SQUFS-REL) |
| Отчёт флота (D1/D2, матрица) | /swarm/queue/reports/fleet-evo-2026-12-31.md (agent-16) |
| ADR гейтов | /swarm/decisions/ADR-2026-12-30-001-pqc-squfs-import.md (волна В4) |

## Фиксация

- Скан секретов дельты pub-mirror (токены и внутренние подсети RFC1918): 0 находок (отчёт волны).
- История pub-mirror очищена filter-repo (cutlist.txt + backups/); трансплантация релизной линии: rebase --onto pub-base с сохранением merge-коммита; конфликты путей cutlist разрешены исключением (политика pub).
- Оригинальный squfs.git и ветки канона не изменялись; работа выполнялась в клоне squfs-rel/.
