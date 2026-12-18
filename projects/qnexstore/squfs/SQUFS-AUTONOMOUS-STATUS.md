# SQUFS-AUTONOMOUS-STATUS — сводка автономных волн

**Ветка:** `squfs-autonomous-stage7` (worktree `/home/sme/squfs-wt-stage7`, база `98fc073`) · **Push:** запрещён · **Обновлено:** 2026-12-18 09:18 MSK

## Текущая волна: ЭТАП 7 — приёмка SQUFS 1.0.0, полигон 20 ТБ (swarm000 + ai.lan)

| Фаза | Состояние | Фактура |
|---|---|---|
| 0 — рекогносцировка | **DONE** | `docs/polygon/SQUFS-POLYGON-20TB-phase0-recon.ru.md`: serial **ZYD12K7E** сверен ✓, 18.19 ТиБ, чист, свободен; smartctl отсутствует (зафиксировано) |
| 1 — разметка SQUFS01 | **BLOCKED→контур ADR-123 (частично: тома Contour S созданы)** | разметка `/dev/sdb` требует root (sudo по паролю; sarm∉disk; udisks2 auth_admin для SSH-сессии; kmod synthetic-only; mkimg refuse-block by design). Разблокировка: однократное root-действие (рецепт в ADR-123). Исполняется репетиция: статические бинари + тома на ai.lan, на swarm000 — userns/tmpfs-контур |
| 2 — таргеты + smoke | **DONE** | `docs/polygon/SQUFS-POLYGON-20TB-phase2-targets-smoke.ru.md`: 3 таргета на swarm000 (22049/21445/23260, bind LAN), обратный SSH-туннель swarm000→ai.lan (D5), smoke NFS/SMB/iSCSI — PASS байт-в-байт; найдена чужая служба qtafs-nfs-20tb (не тронута) |
| 3 — стресс 512×3×3 | pending | ≥3 итерации перестроек; канон ≥46 МБ/с совокупного полезного потока (переизмерение на реальном блочном пути — ADR-122 §2.4 ожидало ЭТАП 7) |
| 4 — сравнение с классикой | pending | NFS-kernel на swarm000 требует root — заблокировано тем же стендом; контур на ai.lan (docker) +/или ограниченный tmpfs-контур; ADR-123 |
| 5 — приёмка | pending | сводный отчёт `docs/SQUFS-POLYGON-20TB-report.ru.md`, ADR-123 (ru/en), обновление этого файла |

## Ключевые блокеры (требуют Повелителя Роя)

1. **root на swarm000** (пароль sudo или `usermod -aG disk sarm`) — единственное, что отделяет от разметки физического 20 ТБ диска. Всё остальное волна исполняет сама.

## История волн (кратко)

- stage2…stage6 — см. git-лог веток `squfs-autonomous-stage*` (r2-r6 интегрированы в `98fc073`: 54/54 гейта + TSan runs=10, NFS userspace + smbd + iSCSI target + tiering/backends + rep/PQC — по отчётам в `projects/qnexstore/squfs/r1-r2/docs/`).
