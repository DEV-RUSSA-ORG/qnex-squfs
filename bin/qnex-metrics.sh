#!/bin/bash
# Телеметрия qnex.ai — постоянный учёт (Повелитель Рой, 2026-11-21).
# Таблица метрик + энтропия Шенона. Источники: registry, отчёты очереди, qnex-creep.conf.
# Правила подсчёта (канон):
#   приказы  = секции "## Приказ." во всех отчётах queue/reports/*.md (исполнены все, кроме помеченных BLOCKED);
#   задачи   = все секции "## " отчётов (done = без маркера BLOCKED в заголовке);
#   крип     = строки telemetry/qnex-creep.conf (сегменты RFC1918 контура);
#   зерлинги = registry class=zerling (status active|idle);
#   ульи     = registry class=hive (active + joining);
#   разумы ульев = зерлинги (контур на улье = разум улья);
#   рой=1, Разум Роя=1, Повелители Роя=1 (конституция: Повелитель всегда один).
# Энтропия: H = -Σ p·log2(p), p = x/Σx; H_rel = H/log2(k), k — число ненулевых.
set -u
SWARM_ROOT="${SWARM_ROOT:-/swarm}"
T="$SWARM_ROOT/telemetry"
mkdir -p "$T"
python3 - "$SWARM_ROOT" "$T" <<'PY'
import json, sys, math, glob, re, datetime, os
root, T = sys.argv[1], sys.argv[2]
now = datetime.datetime.now().astimezone().isoformat(timespec="seconds")

# --- счётчики из отчётов ---
orders_t = orders_b = tasks_t = tasks_b = 0
for f in glob.glob(root + "/queue/reports/*.md"):
    for line in open(f, encoding="utf-8", errors="replace"):
        if line.startswith("## "):
            tasks_t += 1
            blocked = "BLOCKED" in line
            if blocked: tasks_b += 1
            if line.startswith("## Приказ"):
                orders_t += 1
                if blocked: orders_b += 1
orders_done, tasks_done = orders_t - orders_b, tasks_t - tasks_b

# --- сущности из реестра ---
reg = [json.loads(l) for l in open(root + "/registry/instances.jsonl") if l.strip()]
zerl = sum(1 for r in reg if r["class"] == "zerling" and r["status"] in ("active", "idle"))
hives_act = sum(1 for r in reg if r["class"] == "hive" and r["status"] == "active")
hives_join = sum(1 for r in reg if r["class"] == "hive" and r["status"] == "joining")
hive_minds = zerl
llm = sum(1 for r in reg if r["class"] == "llm")

# --- крип ---
conf = root + "/telemetry/qnex-creep.conf"
creep = sum(1 for _ in open(conf)) if os.path.exists(conf) else 0

m = [
    ("исполнение приказов", orders_done, "orders", orders_t),
    ("исполнение задач",    tasks_done,  "tasks",  tasks_t),
    ("крип",                creep,        "segments RFC1918", None),
    ("зерлинги",            zerl,         "registry", None),
    ("ульи",                hives_act + hives_join, f"active {hives_act} + joining {hives_join}", None),
    ("разумы ульев",        hive_minds,   "= зерлинги-контуры", None),
    ("рой",                 1,            "", None),
    ("Разум Роя",           1,            "", None),
    ("Повелители Роя",      1,            "всегда один", None),
]
xs = [x for _, x, *_ in m]
S = sum(xs)
H = -sum((x / S) * math.log2(x / S) for x in xs if x > 0)
k = sum(1 for x in xs if x > 0)
Hrel = H / math.log2(k) if k > 1 else 0.0

rec = {"ts": now, "orders_done": orders_done, "orders_total": orders_t,
       "tasks_done": tasks_done, "tasks_total": tasks_t, "creep": creep,
       "zerlings": zerl, "hives": hives_act + hives_join, "hive_minds": hive_minds,
       "roj": 1, "mind_of_roj": 1, "sovereigns": 1, "llm_instances": llm,
       "H_bits": round(H, 6), "H_rel": round(Hrel, 6)}
with open(T + "/qnex-metrics.jsonl", "a") as f:
    f.write(json.dumps(rec, ensure_ascii=False) + "\n")

lines = []
lines.append(f"QNEX.AI ТЕЛЕМЕТРИЯ — {now}")
lines.append("метрика                значение   примечание")
for name, x, note, tot in m:
    extra = f" (всего {tot})" if tot is not None else (f"  {note}" if note else "")
    lines.append(f"{name:<22} {x:>6}     {extra}")
lines.append("")
lines.append(f"ЭНТРОПИЯ ШЕНОНА: H = {H:.4f} бит (max {math.log2(k):.2f}); H_rel = {Hrel:.4f}")
lines.append(f"стабильность исполнения: приказы {orders_done}/{orders_t}, задачи {tasks_done}/{tasks_t}")
txt = "\n".join(lines) + "\n"
open(T + "/qnex-ai-table.txt", "w").write(txt)
print(txt)
PY
