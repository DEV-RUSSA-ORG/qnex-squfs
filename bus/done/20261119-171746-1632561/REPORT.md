# Отчёт по приказу Роя 20261119-171746-1632561

| Поле | Значение |
|---|---|
| id | 20261119-171746-1632561 |
| target | ai.lan |
| issuer | sme@devpc000 |
| priority | normal |
| Исполнитель | sarm (rootless, без sudo) |
| Узел | ai.lan |
| Дата выполнения | 2026-11-19 |
| Итоговый статус | ВЫПОЛНЕН, GREEN, STOPPED.md не создавался |

## 1. Проверки окружения

1.1. `df -h /mnt/array` — `/dev/sdb`, размер 7.3T, занято 166G, свободно 7.2T, 3%.

1.2. `podman unshare cat /proc/self/uid_map` — rc=0, карта пользователей:
```
0 1000 1
1 100000 65536
```
`/etc/subuid` и `/etc/subgid`: `sarm:100000:65536`.

1.3. `podman run --rm docker.io/library/alpine:3.20 echo CONTAINER_OK` — rc=0, вывод `CONTAINER_OK`. Образ скачан (config `sha256:bf8527eb…`, слой `sha256:25f1d6b1…`).

Версии: podman 4.9.3 (`/usr/bin/podman`), buildah 1.33.7 (image-spec 1.1.0-rc.5, runtime-spec 1.1.0) (`/usr/bin/buildah`).

Права: все проверки выполнены от `sarm`, sudo не применялся; расширений сверх whitelist `/etc/sudoers.d/90-swarm-zerling` не потребовалось.

## 2. Каталоги стенда

`mkdir -p` выполнено (вывод `MKDIR_OK`). Владелец `sarm:sarm`, права `drwxrwxr-x` (775).

```
/mnt/array/qnex/
├── os-build/
│   ├── rootfs/
│   ├── images/
│   ├── scripts/
│   └── manifests/
├── containers/
│   ├── dockerfiles/
│   └── images/
├── llm/
│   ├── models/
│   ├── datasets/
│   ├── checkpoints/
│   └── vllm-configs/
├── tools/
└── docs/
```

## 3. README.md

Создан `/mnt/array/qnex/README.md` (3361 байт, русский): назначение стенда, назначение подразделов `os-build/{rootfs,images,scripts,manifests}` и `containers/{dockerfiles,images}`, `llm/{models,datasets,checkpoints,vllm-configs}`, `tools`, `docs`; правила работы (только `sarm`, без sudo; YELLOW — через change-запись; RED запрещён; секреты не хранятся); ссылка на STAND-MANIFEST.md.

## 4. STAND-MANIFEST.md

Создан `/swarm/bus/done/20261119-171746-1632561/STAND-MANIFEST.md` (2210 байт): дерево каталогов, свободное место на `/mnt/array` (7.2T из 7.3T), версии podman 4.9.3 / buildah 1.33.7, результат проверки контейнера (`CONTAINER_OK`, rc=0), ограничения (сверх rootless-режима и запрета на хранение секретов не выявлено).

## 5. Классификация операций

Все операции приказа — GREEN: чтение состояния, создание каталогов и файлов внутри `/mnt/array/qnex`, запуск rootless-контейнера. YELLOW-операций не выполнялось, change-записи в `/swarm/policy/changes/` не требуются и не создавались. RED-операций не выполнялось, `STOPPED.md` не создавался.

## 6. Созданные артефакты

- `/mnt/array/qnex/` и 12 подкаталогов — см. п.2.
- `/mnt/array/qnex/README.md`
- `/swarm/bus/done/20261119-171746-1632561/STAND-MANIFEST.md`
- `/swarm/bus/done/20261119-171746-1632561/REPORT.md` (настоящий файл)

## 7. Открытые вопросы

Нет. Приказ выполнен полностью.
