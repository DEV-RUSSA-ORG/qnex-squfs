# SQUFS-POLYGON-20TB — ФАЗА 2: таргеты на swarm000 + smoke E2E с ai.lan

- **Дата/время:** 2026-12-18 09:50–10:05 MSK · **Волна:** `squfs-autonomous-stage7`
- **Контур:** Contour S (реальный узел swarm000, user-namespace, ADR-123 §2.1)

## 1. Поднятие таргетов (swarm000, без root)

- Окружение: `unshare -Urm --propagation private` (userns root + изолированная mount-ns, mount propagation private — tmpfs не пропагируется в хост); tmpfs 2500 МБ на `/tmp/squfs-poly`.
- Тома SQUFS01 (mkimg на swarm000 статическим бинарём с ai.lan — гарантия glibc-совместимости Astra подтверждена: `ldd` = «not a dynamic executable», `squfs qmem-selftest` = QMEM-SELFTEST PASS):
  - `polygon-nfs` 512 МиБ, `polygon-cifs` 512 МиБ, `polygon-iscsi` 900 МиБ (8K-квант/64K-экстент, rev1).
- Таргеты (bind только <swarm000-lan-ip>, непривилегированные порты — отклонение D1, штатные 2049/445/3260 без root недоступны):
  - `squfs-nfsd` → <swarm000-lan-ip>:**22049**, export `/tmp/squfs-poly/export/nfs` (posix), SQNFSD-READY;
  - `squfs-smbd` → <swarm000-lan-ip>:**21445**, share `polygon`, export `.../export/cifs`, SQSMBD-READY;
  - `squfs-target` → iscsi://<swarm000-lan-ip>:**23260**, backend `.../img/iscsi.squfs` (SQUFS01-том как LUN, 1 843 200 блоков), SQUFS-TARGET-READY.

### 1.1 Найдено на узле (не трогано)

- Корневая systemd-служба `qtafs-nfs-20tb.service` (`/root/qnexstore-e4/bin/qnexstor nfsd`, порты 12049/12050, с Dec 15) — чужой контур; порты 12xxx обойдены (наши 22xxx/21xxx/23xxx).
- `unshare -Urm` подтверждён как рабочий непривилегированный механизм (ФАЗА 0).

## 2. Транспорт генераторы→таргеты (отклонение D5)

Прямого L3-пути ai.lan ↔ swarm000 **нет** (ai.lan маршрутизирует <site-lan-subnet>/24 в шлюз <mgmt-gw-ip> — 100% потерь; у ai.lan нет интерфейса в <site-lan-subnet>/24). Принято: **обратный SSH-туннель swarm000→ai.lan** (`ssh -N -R 127.0.0.1:22049/21445/23260 → <swarm000-lan-ip>:*`, keepalive 15 с, авто-рестарт; loopback-only биндинг на ai.lan — наружу не открывается). Для доверия ключ `sarm@swarm000` добавлен в `authorized_keys` ai.lan (зафиксировано; обратимо). Данные через devpc000 не проходят.

## 3. Клиентский инструментарий волны (`polygon/`)

На ai.lan отсутствуют mount.nfs/mount.cifs/smbclient; iscsiadm требует root. Созданы самодельные инструменты (образцы — hand-rolled клиенты тестов r2-r6):

| Инструмент | Назначение | Примечания |
|---|---|---|
| `nfs_load` | NFSv3 (ONC RPC/XDR): MNT/LOOKUP/CREATE/WRITE/READ, профили seq/append/rand/backup, `--verify` | Багфиксы волны: createmode3=UNCHECKED в CREATE; pre_op_attr = 24 Б (size+mtime+ctime); частичные WRITE/READ — циклы до полного размера |
| `smb_load` | SMB2.1: negotiate/anon-session/tree-connect/CREATE/READ/WRITE, те же профили | anonymous NTLMSSP, как в test_smbd |
| `iscsi_load` | user-space RFC 3720 initiator: login/WRITE10/READ10/SYNCHRONIZE, окна LBA | root не нужен |
| `iscsi_probe` | smoke: login→READ CAPACITY→WRITE/READ byte-compare→SYNC→logout | 512-Б блоки |
| `matrix.py` | оркестратор 512×3×4 | 12 конкурентных ячеек, агрегат итерации |

## 4. Smoke E2E (ai.lan → 127.0.0.1:22xxx → туннель → таргеты swarm000)

| Плоскость | Инструмент | Объём | Проверка | Результат |
|---|---|---|---|---|
| iSCSI | iscsi_probe, cycles=3 | 12 KiB (3 окна × 4 KiB) | byte-compare | **PASS, errors=0, mismatches=0, rc=0** |
| NFS | nfs_load seq, 2 потока × 3 точки, блок 1 MiB | 25 MiB (wr 12.5 + rd 12.5) | `--verify` матричным паттерном | **PASS, errors=0, mismatches=0, rc=0** |
| CIFS | smb_load seq, 2 потока × 3 точки, блок 1 MiB | 25 MiB | `--verify` | **PASS, errors=0, mismatches=0, rc=0** |

Скорости одиночных потоков через туннель: NFS ≈1.0 МБ/с, SMB ≈0.89 МБ/с, iSCSI-пробник <0.1 с на цикл — порядок ожидаем для 1 TCP SSH-канала + userspace-протоколов на 2 vCPU; критерий канона ≥46 МБ/с — про совокупный поток матрицы (ФАЗА 3), не про одиночный поток.

## 5. Вывод фазы

ФАЗА 2 DONE: три таргет-плоскости (NFSv3+MOUNT, SMB2.1, iSCSI) работают на реальном узле полигона; E2E smoke с ai.lan как клиентом — байт-в-байт по всем трём плоскостям. Переход к ФАЗЕ 3 (стресс-матрица, ≥3 итерации перестроек).
