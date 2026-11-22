#!/bin/bash
# SEC-2: регистратор галлюцинаций Г-NNN (Повелитель Рой, 2026-11-21).
# Использование: halluc-register.sh <class> <detector> <source> <описание...>
# Обновляет 4 представления графа (JSON канон, MD, CSV, GraphML) + telemetry/hallucinations.jsonl.
set -u
SWARM_ROOT="${SWARM_ROOT:-/swarm}"
CLASS="${1:?class}"; DET="${2:?detector}"; SRC="${3:?source}"; shift 3
DESC="$*"
GDIR="/csj001/projects/QNEX/tasks/A0000/graph/hallucinations-graph"
mkdir -p "$GDIR"
TS="$(date -Iseconds)"
J="$SWARM_ROOT/telemetry/hallucinations.jsonl"; mkdir -p "$SWARM_ROOT/telemetry"

# следующий номер
N=0
[ -f "$GDIR/hallucinations.json" ] && N=$(python3 -c "
import json
d=json.load(open('$GDIR/hallucinations.json'))
print(max((int(g['id'].split('-')[1]) for g in d['hallucinations'] if g['id'].startswith('Г-')), default=0))" 2>/dev/null || echo 0)
N=$((N+1))
ID="Г-$(printf '%03d' "$N")"

printf '{"ts":"%s","id":"%s","class":"%s","detector":"%s","source":"%s","desc":"%s","status":"open"}\n' \
  "$TS" "$ID" "$CLASS" "$DET" "$SRC" "$DESC" >> "$J"

python3 - "$GDIR" "$ID" "$CLASS" "$DET" "$SRC" "$DESC" "$TS" <<'PY'
import json, os, sys, csv, re
gd, gid, gclass, det, src, desc, ts = sys.argv[1:8]
jpath = os.path.join(gd, "hallucinations.json")
data = {"hallucinations": []}
if os.path.exists(jpath):
    data = json.load(open(jpath))
data["hallucinations"].append({"id": gid, "class": gclass, "detector": det,
                               "source": src, "desc": desc, "ts": ts, "status": "open"})
json.dump(data, open(jpath, "w"), ensure_ascii=False, indent=1)
# CSV nodes
csvpath = os.path.join(gd, "nodes.csv")
if not os.path.exists(csvpath):
    open(csvpath, "w").write("id,class,detector,source,status,ts,desc\n")
with open(csvpath, "a", newline="") as f:
    csv.writer(f).writerow([gid, gclass, det, src, "open", ts, desc])
# MD знаковый (первый символ — спецзнак: 🚨)
mdpath = os.path.join(gd, "hallucinations.md")
if not os.path.exists(mdpath):
    open(mdpath, "w").write("# Галлюцинации Роя (знаковый граф; 🚨 узел, 🔗 связь, ✅ resolved)\n")
sign = {"Г-адрес": "🖥", "Г-объём": "📄", "Г-факт": "🚨", "Г-семантика": "🧠", "Г-индукция": "🔗"}.get(gclass, "🚨")
with open(mdpath, "a") as f:
    f.write(f"{sign} {gid} [{gclass}] det={det} src={src} — {desc} (open, {ts})\n")
# GraphML
gmlpath = os.path.join(gd, "hallucinations.graphml")
if not os.path.exists(gmlpath):
    open(gmlpath, "w").write('<?xml version="1.0"?>\n<graphml><graph id="hall" edgedefault="directed">\n'
                             '<key id="c" for="node" attr.name="class" attr.type="string"/>\n'
                             '<key id="s" for="node" attr.name="status" attr.type="string"/>\n')
with open(gmlpath, "a") as f:
    esc = desc.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")[:60]
    f.write(f'<node id="{gid}"><data key="c">{gclass}</data><data key="s">open</data></node>\n')
print(f"registered {gid} [{gclass}] {desc[:60]}")
PY
