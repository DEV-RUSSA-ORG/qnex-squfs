# Акты приёмки подсистем этапа №4 (2026-12-06)

## АКТ-1: n8n-оркестрация (×2)
Факт (2026-12-06): контейнеры qnex-n8n (127.0.0.1:5679) и qnex-n8n-2 (127.0.0.1:5680) — Up 12 часов;
owner создан, API-ключи (600, 16 scopes), workflow «QNEX: контекст и здоровье qnex.ai» и
«QNEX alpha4.2 deterministic verification» импортированы (неактивны до настройки credentials).
Чужой n8n automaton:5678 не затронут (отдельный приказ на миграцию). Результат: ПРИНЯТО (install+config).

## АКТ-2: TLS qnexai.org
Факт: Let's Encrypt (certbot --nginx), 443 + redirect 80→443, https healthz=200 (2026-12-05);
бэкап конфига nginx до TLS сохранён. FE-2 (ai.russa.org) — TLS отклонён владельцем (в28).
Результат: ПРИНЯТО.

## АКТ-3: Корпус qnex.ai
Факт: documents.jsonl — 228 чанков (рост с 216 за счёт таймера roj-rc2-corpus, часовой);
vectors.jsonl (2.69MB, nomic-embed-text 768d) доставлен на оба FE таймером (валидация RC=0);
E2E-ретривал PASS ×2 (2026-12-05). Результат: ПРИНЯТО (эксплуатация непрерывная).

## АКТ-4: Фоновые таймеры
Факт (2026-12-06): ai.lan — qnex-alpha42-measure.timer (ежедневно 04:20 UTC, следующий через 2ч),
qnex-trainer, zerling×2; devpc000 — 19 таймеров Роя (telemetry/mind/archive/evo-guard/rc2-corpus/...),
последние отработки штатные. Результат: ПРИНЯТО.

## АКТ-5: OpenClaw (install-only, в34)
Факт: образ qnex-openclaw:2026.6.35 (BUILD_RC=0), контейнер Up 36 мин (restart unless-stopped),
[gateway] ready, связь контейнер→шим healthz=200; изоляция: tools.profile=minimal, единственный
provider qnex→шим, update.checkOnStart=false, каналов нет, ключ env 600. Открыто к этапу №6:
state/agents EACCES-косметика, allow/deny-матрица, hooks, активация агента. Результат: ПРИНЯТО
в объёме install-only (решение владельца в34).

## АКТ-6: QNEX AI Gateway
См. CHG-2026-12-06-GATEWAY (/swarm/policy/evo/2026-12-06-gateway-deploy.md): версии v0.1–v0.5,
SHA-256 манифест 19 файлов, откат, проверки. Результат: ПРИНЯТО как сервис; приёмка кода —
после ревью evidence-ZIP (в43: Python-прототип).
