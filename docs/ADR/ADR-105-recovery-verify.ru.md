# ADR-105 — Recovery, read-only verify и read-only probe

- **Дата:** 2026-12-16 · **Статус:** ACCEPTED
- **Нормативная база:** `SQUFS-CANON-v1.ru.md` (A,4; B,1; инвариант 3)

## 1. Контекст
Восстановление и диагностика должны работать автономно (без LLM, KMS, GPU и лицензионного сервера), а проверка и обнаружение устройств не должны изменять носители.

## 2. Решение
1. **Superblock failover:** при повреждении primary используется backup с выставлением `used_backup=true` и кодом возврата `2` (degraded). При повреждении обоих — отказ открытия (`-EIO`/`-EINVAL`).
2. **`squfs verify <image> [--json]`:**
   - открывает образ строго через `open_ro` (`O_RDONLY`), не выполняет replay и не пишет на диск;
   - проверяет оба суперблока, геометрию, все 7 слотов WAL (заголовки, CRC32C, SECDED, Стрибог-256 квантов и экстента, ожидающие применения `COMMITTED`), сканирует непустые экстенты/кванты;
   - выводит версионированный JSON `squfs-verify/1`;
   - неизменность образа контролируется тестом сравнением Стрибог-512 всего файла до и после проверки.
3. **`squfs-probe` (`squfs probe`):**
   - JSON `squfs-probe/1` + capability matrix для `SATA, SAS, NVMe, LTO, iSCSI, FC, Gluster, Ceph, NFS, CIFS_SMB`;
   - источники только read-only: `stat()`/`O_RDONLY` для `--image`, чтение `/sys/block` и `/proc/self/mountinfo`;
   - неизвестные параметры помечаются `unknown`, неподдерживаемые — `unsupported`;
   - автоматическое назначение в пул запрещено (`auto_assign=false`, `pool_assignment="none"`, `roles="unassigned"`).

## 3. Последствия
- Recovery и verify не зависят от внешних сервисов.
- Probe безопасен для запуска на любой системе без риска модификации устройств.

---
