# SQUFS-POLYGON-20TB — ФАЗА 1: разметка SQUFS01 (контур ADR-123)

- **Дата/время:** 2026-12-18 09:30–10:10 MSK · **Волна:** `squfs-autonomous-stage7`
- **Статус:** физическая разметка `/dev/sdb` — BLOCKED (привилегии, ФАЗА 0 + ADR-123 §1.1); разметка исполнена на контурах S и A по ADR-123 §2.1.

## 1. Сборка и деплой статических бинарей (ai.lan → swarm000)

- Сборка: docker `debian:bookworm` на ai.lan (`--network host` — docker-bridge без egress на узле), `g++ 12 -static -O2 -msse4.2`, NASM 2.16; линковка `LDLIBS="-lgcrypt -lgpg-error -pthread"` (libgcrypt20-dev + libgpg-error-dev).
- Артефакты (`/mnt/array/qnex/squfs-auto/polygon/bin/`): squfs (19.7 МБ), squfs-nfsd, squfs-smbd, squfs-target, squfs-bench + инструменты волны nfs_load/smb_load/iscsi_load/iscsi_probe.
- Проверка на Astra (swarm000): `ldd` = «not a dynamic executable»; `squfs qmem-selftest` = **QMEM-SELFTEST PASS** (GF(2) ядро, teleport, snapshot) — glibc-совместимость подтверждена.

## 2. Тома SQUFS01

### 2.1 Contour S (swarm000, tmpfs в user-namespace, реальный узел полигона)
| Том | Размер | Label | Плоскость |
|---|---|---|---|
| nfs.squfs | 512 MiB | polygon-nfs | NFS-образ в data-контуре (см. ADR-123 §1.2) |
| cifs.squfs | 512 MiB | polygon-cifs | CIFS-образ |
| iscsi.squfs | 900 MiB | polygon-iscsi | iSCSI LUN (прямой экспорт образа) |

### 2.2 Contour A (ai.lan, /mnt/array — репетиция физической компоновки 1:1)
| Том | Размер | Реальное размещение | Label |
|---|---|---|---|
| nfs.squfs | 6 TiB (6597069766656 Б) | ~15 МиБ (sparse) | polygon-nfs |
| cifs.squfs | 6 TiB | ~15 МиБ (sparse) | polygon-cifs |
| iscsi.squfs | 6 TiB | ~15 МиБ (sparse) | polygon-iscsi |

`--size` принимает байты/KiB/MiB/GiB (TiB суффикс не поддержан — передано в байтах). Резерв: остаток ёмкости носителя не размечен (на Contour A — не занят; на физ. диске ≈0.19 ТиБ по канону задания).

## 3. Проверка томов

- **squfs verify**:
  - Contour S: выполняется внутри mount-ns контура (хук `verify-now` супервизора; host-side доступ к tmpfs невозможен by design ns). Логи `verify-<vol>-<ts>.log` на swarm000. (Фактура итераций — в фактуре ФАЗЫ 3.)
  - Contour A: полный verify 6 ТБ `volumes/nfs.squfs` запущен фоном на ai.lan (чтение sparse-нулей ≈2.4 ГБ/с по /proc/io: 1.75 ТБ за ~12 мин; ожидаемое завершение ~25 мин). Лог: `logs/verify-A-nfs.json`. Два остальных 6 ТБ-тома — по той же процедуре в резерве времени (тождевые mkimg-параметры).
- **squfs probe --system (capability-матрица, swarm000)**: подтверждён канонический автодетект — `/dev/sdb`: transport **USB**, size **20000588955648 Б**, logical/physical block 512, `extent_64k_alignment=native`, vendor ST20000N/model M002H-3KV133; loop-устройства различены, JSON-вывод `squfs-probe/1`. Диск присутствует в матрице capability как полигонный носитель (разметка — после разблокировки root).

## 4. Отклонения

- D3 (физ. разметка отложена) — ADR-123 §2.1/§5: компоновка «файловые образа-тома» принята; разблокировка — однократное root-действие, рецепт зафиксирован.
- D4 (NFS/CIFS тома — образы в экспортном дереве, squfs-бэкенд nfsd/smbd = заглушка на классике) — ADR-123 §1.2.
