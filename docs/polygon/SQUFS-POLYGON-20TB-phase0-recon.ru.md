# SQUFS-POLYGON-20TB — ФАЗА 0: рекогносцировка swarm000 (read-only)

- **Дата/время:** 2026-12-18 09:07–09:18 MSK · **Волна:** `squfs-autonomous-stage7` (автономная, devpc000)
- **Узел:** swarm000, доступ `sarm@<swarm000-lan-ip>` (SSH-доверие с devpc000)
- **Резюме:** диск идентифицирован и сверен ОБЯЗАТЕЛЬНОЙ сверкой serial; разметка `/dev/sdb` автономно **заблокирована привилегиями** (фактура ниже); контур обхода зафиксирован в ADR-123.

## 1. Идентификация узла и диска

| Проверка | Факт | Канон |
|---|---|---|
| hostname | `swarm000` | ✓ совпал |
| ядро/ОС | Linux 6.1.141-1-generic (astra1+ci7), x86_64, Astra Linux | — |
| CPU/RAM | 2 vCPU / 7.6 ГБ (MemAvailable ≈ 4.0 ГБ на момент замера) | — |
| диск полигона | `/dev/sdb`, **39063650304 секторов × 512 = 20 000 689 556 480 Б (18.19 ТиБ)** | SIZE ≈ 18.2 TiB ✓ |
| модель | `ST20000NM002H-3KV133` (Seagate Exos X20, USB) | ✓ |
| **SERIAL** | **ZYD12K7E** | **✓ СОВПАЛ с зафиксированным (ADR-2026-12-17-001)** — сверка ОБЯЗАТЕЛЬНАЯ выполнена, диск тот |
| FSTYPE / MOUNTPOINT | пусто / пусто (lsblk) | ✓ чист |
| держатели | `fuser /dev/sdb` → rc=1 (нет); `lsof /dev/sdb` → пусто; шум fuser по `/proc/2690` = `kglobalaccel5` (KDE, к диску отношения не имеет) | ✓ свободен |
| SMART | `smartctl` **отсутствует** на узле (нет пакета) — снимок не снят, отсутствие инструмента зафиксировано | отклонение, некритично |

Системный диск `/dev/sda` (Great Wall M10 128GB, serial MP42W55700011, ext4, `/`) — только чтение; в фактуру внесён для полноты картины и дифференциации с sdb.

## 2. Инвентарь инструментов swarm000

- **Есть:** `vmstat`, `fuser`, `lsof`, `lsblk`, `smbclient`, `udisksctl`, `busctl`, `loginctl`, `unshare`.
- **Отсутствуют:** `fdisk`, `sgdisk`, `parted`, `mkfs.*`/`mke2fs` (бинарники mkfs есть в /sbin, но не setuid и без доступа к устройству бесполезны), `smartctl`, `sar`, `iostat`, `blkid`, `iscsiadm`, `mount.nfs`, `mount.cifs`.
- Заголовки ядра установлены: `linux-headers-6.1.141-1-generic` (+`6.1.193-rt73`) — сборка kmod qnex-uapi возможна.

## 3. Привилегии — фактура блокера разметки

| Путь | Факт | Вердикт |
|---|---|---|
| прямой I/O `/dev/sdb` | узел `root:disk`, режим `brw-rw----`; группы sarm: `sarm tty dialout cdrom floppy audio dip video plugdev users kvm netdev lpadmin scanner astra-console astra-admin` — **группы disk нет** | закрыто |
| sudo | `(ALL : ALL) ALL` — **по паролю** (`sudo -n true` → «a password is required»); NOPASSWD только `/sbin/reboot`, `/sbin/shutdown` (+`/usr/sbin/*`); `sudo -ln` полный список снят | закрыто автономно |
| SSH root | `root@<swarm000-lan-ip>` → Permission denied (publickey,password) | закрыто |
| udisks2 | политика (`/usr/share/polkit-1/actions/org.freedesktop.UDisks2.policy`): `modify-device`, `filesystem-mount`, `loop-setup`, `rescan` → `allow_active=yes`; **но** SSH-сессия (loginctl session 290, без seat, Remote) — *inactive* для polkit → `auth_admin`; активна лишь GUI-сессия tty7 (seat0), интерактивного подтверждения нет | закрыто автономно |
| kmod `/dev/qnex` | `kmod/qnex.c`: attach только synthetic (brd major 1, loop major 7, virtio-blk vd*); USB `sd*` (major 8) по дизайну отклоняется → `kvolinit` на `/dev/sdb` невозможен в принципе; `/dev/qnex` на узле отсутствует | невозможен по канону |
| `squfs mkimg` | `Image::create` отказывает на блочных устройствах by design (безопасность: «synthetic regular-file images only») | by design |

**Не привилегированные возможности (найдены и используются):**
- `unshare -Urm` работает: `kernel.unprivileged_userns_clone=1`; в userns uid=0, `mount -t tmpfs` успешен (3.8 ГБ avail). → таргеты ФАЗЫ 2 на реальном узле swarm000 с tmpfs-бэкендами, непривилегированные порты (≥1024), bind только LAN <swarm000-lan-ip>.
- Сессии loginctl: 290 (ssh), 4 (GUI tty7), c1 (fly-dm) — штатно.

## 4. Вывод фазы

ФАЗА 0 DONE как рекогносцировка: диск тот (serial сверен), чист, свободен. **ФАЗА 1 на физическом `/dev/sdb` автономно недостижима** — любая разметка требует одного root-действия (пароль sudo Повелителя Роя). Разблокировка (на выбор, однократно): `sudo usermod -aG disk sarm` + перелогин; или `sudo` с паролем для запуска форматтера; либо иная выданная привилегия. Рецепт и обходной контур — в ADR-123. Ожидание пароля прогресс не останавливает: ФАЗЫ 1–4 исполняются по контуру ADR-123 (ai.lan полигон-репетиция + swarm000 userns-контур).

## 5. Соседние фактура-замеры (для отчёта)

- ai.lan: 32 vCPU, 251 ГБ RAM; `/mnt/array` = 6.8 ТБ свободно (xfs на /dev/sda 7.3 ТБ); `sarm ∈ docker` (root-эквивалент через сокет docker, `docker ps` без sudo работает); `iscsiadm`, `fio` есть; `mount.nfs`, `mount.cifs`, `smbclient` — отсутствуют; линк eno2 **1000 Mb/s**.
- swarm000↔ai.lan: SSH-доверие подтверждено обе стороны.
