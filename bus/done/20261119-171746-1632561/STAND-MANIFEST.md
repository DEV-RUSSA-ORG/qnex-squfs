# STAND-MANIFEST — /mnt/array/qnex (узел ai.lan)

id: 20261119-171746-1632561
target: ai.lan
issuer: sme@devpc000
Дата: 2026-11-19
Пользователь: sarm (sudo не использовался)

## 1. Дерево каталогов

```
/mnt/array/qnex
├── README.md
├── os-build
│   ├── rootfs
│   ├── images
│   ├── scripts
│   └── manifests
├── containers
│   ├── dockerfiles
│   └── images
├── llm
│   ├── models
│   ├── datasets
│   ├── checkpoints
│   └── vllm-configs
├── tools
└── docs
```

Владелец: `sarm:sarm`, права `drwxrwxr-x` (775).

## 2. Свободное место на /mnt/array

```
Filesystem      Size  Used Avail Use% Mounted on
/dev/sdb        7.3T  166G  7.2T   3% /mnt/array
```

## 3. Версии инструментов

| Инструмент | Версия | Путь |
|---|---|---|
| podman | 4.9.3 | /usr/bin/podman |
| buildah | 1.33.7 (image-spec 1.1.0-rc.5, runtime-spec 1.1.0) | /usr/bin/buildah |

## 4. Rootless-окружение

`podman unshare cat /proc/self/uid_map` → rc=0:

```
         0       1000          1
         1     100000      65536
```

`/etc/subuid` и `/etc/subgid`: `sarm:100000:65536`.

## 5. Проверка контейнера

```
podman run --rm docker.io/library/alpine:3.20 echo CONTAINER_OK
```

Результат: **успешно**, rc=0, вывод `CONTAINER_OK`.
Образ скачан: config `sha256:bf8527eb…`, слой `sha256:25f1d6b1…`.

## 6. Ограничения

- Работа только от пользователя `sarm`, без sudo (whitelist `/etc/sudoers.d/90-swarm-zerling` не использовался).
- Rootless podman: контейнеры работают в user namespace `sarm` (uid 0 → 1000, subuid 100000+).
- Файлы стенда не должны содержать секретов (ключи, токены, пароли).
- Операции уровня YELLOW — только через change-запись в `/swarm/policy/changes/`; RED — запрещены.
- Прочих ограничений не выявлено.
