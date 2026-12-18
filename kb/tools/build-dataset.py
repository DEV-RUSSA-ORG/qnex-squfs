#!/usr/bin/env python3
# build-dataset.py — АРХИВАРИУС: сбор dataset_v1.jsonl (instruction/context/response)
# из канона Роя, CHG, отчётов очереди и кодовой базы QNEX (llm/tools).
# Этап редукции секретов — обязателен (плейсхолдеры); финальный гейт — secret-scan.py (ЗАСЛОН).
import json, os, re, sys, glob

OUT = "/swarm/kb/dataset_v1.jsonl"
pairs = []

def redact(t):
    t = re.sub(r"\b(?:172\.16|10\.66|178\.76|168\.113|89\.125|152\.228|82\.47)(?:\.\d+)+", "<REDACTED_NET>", t)
    t = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<REDACTED_IP>", t)
    t = re.sub(r"-----BEGIN [A-Z ]*PRIVATE-KEY-----.*?-----END [A-Z ]*PRIVATE-KEY-----", "<REDACTED_KEY>", t, flags=re.S)
    t = re.sub(r"ssh-(?:ed25519|rsa|ecdsa)\s+[A-Za-z0-9+/=]{40,}", "<REDACTED_KEY>", t)
    t = re.sub(r"omni_[0-9a-f]{32}", "<REDACTED_TOKEN>", t)
    t = re.sub(r"AKIA[0-9A-Z]{16}", "<REDACTED_TOKEN>", t)
    t = re.sub(r"(?i)(password|passwd|pwd|secret)(\s*[=:]\s*)\S+", r"\1\2<REDACTED_SECRET>", t)
    t = re.sub(r"Bearer\s+[A-Za-z0-9._\-]{20,}", "Bearer <REDACTED_TOKEN>", t)
    return t

def add(instr, ctx, resp, src):
    instr, ctx, resp = redact(instr).strip(), redact(ctx).strip(), redact(resp).strip()
    if len(resp) < 40 or len(instr) < 10:
        return
    pairs.append({"instruction": instr[:500], "context": ctx[:1000],
                  "response": resp[:4000], "source": src})

# 1) Персоналии: секции канона
canon = open("/swarm/personas/PERSONAS.md").read()
for m in re.finditer(r"### (\S+) \(([^)]+)\)\n\*\*Миссия:\*\* (.+?)(?=\n###|\n## |\Z)", canon, re.S):
    name, funcs, body = m.group(1), m.group(2), m.group(3)
    add(f"Опиши миссию, зону ответственности и правила персоналии {name} ({funcs}) в Коллективе Роя",
        f"PERSONAS.md §1.1", body, f"personas:{name}")

# 2) Скиллы: описание и тело
for p in glob.glob("/swarm/skills/*/SKILL.md"):
    s = open(p).read()
    nm = os.path.basename(os.path.dirname(p))
    mm = re.search(r"description:\s*(.+)", s)
    desc = mm.group(1).strip() if mm else nm
    body = re.sub(r"^---.*?---\s*", "", s, flags=re.S)[:3000]
    add(f"Когда и как применять скилл {nm} Коллектива Роя?", desc, body, f"skill:{nm}")

# 3) CHG-записи: суть решений
for p in sorted(glob.glob("/swarm/policy/changes/CHG-*.md")):
    s = open(p).read()
    cid = os.path.basename(p)[:-3]
    mm = re.search(r"^# .+?—\s*(.+)", s)
    title = mm.group(1).strip() if mm else cid
    ess = "\n".join(s.splitlines()[2:18])
    add(f"Что меняет {cid} и какова суть решения?", title, ess, f"chg:{cid}")

# 4) Отчёты очереди: что сделано по этапам
for p in glob.glob("/swarm/queue/reports/2026-12-*.md"):
    s = open(p).read()
    for m in re.finditer(r"^## (.+)$", s, re.M):
        sec = m.group(1)
        start = m.end()
        nxt = s.find("\n## ", start)
        body = s[start:nxt if nxt > 0 else len(s)][:2500]
        add(f"Что сделано по этапу «{sec}» (отчёт очереди Роя)?", os.path.basename(p), body, f"report:{sec[:40]}")

# 5) Кодовая база QNEX: назначение модулей docs/llm
for p in sorted(glob.glob("/csj001/projects/QNEX/docs/llm/*")):
    if not p.endswith((".c", ".h", ".py", ".sh")):
        continue
    try:
        head = open(p, errors="replace").read()[:1200]
    except OSError:
        continue
    lines = [l for l in head.splitlines() if l.strip().startswith(("#", "//", "/*", "*"))][:12]
    if lines:
        add(f"Что делает модуль {os.path.basename(p)} кодовой базы QNEX и какие у него ключевые особенности?",
            os.path.basename(p), "\n".join(lines), f"code:{os.path.basename(p)}")

# 6) Инструменты docs/tools
for p in sorted(glob.glob("/csj001/projects/QNEX/docs/tools/*")):
    if not os.path.isfile(p):
        continue
    try:
        head = open(p, errors="replace").read()[:900]
    except OSError:
        continue
    lines = [l for l in head.splitlines() if l.strip().startswith(("#", "//"))][:8]
    if lines:
        add(f"Для чего предназначен инструмент {os.path.basename(p)} и как им пользоваться?",
            os.path.basename(p), "\n".join(lines), f"tool:{os.path.basename(p)}")

with open(OUT, "w") as f:
    for r in pairs:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")

doms = {}
for r in pairs:
    d = r["source"].split(":")[0]
    doms[d] = doms.get(d, 0) + 1
print("DATASET-INFO pairs=%d bytes=%d domains=%s" % (len(pairs), os.path.getsize(OUT), doms))
print("RESULT", "PASS" if len(pairs) >= 100 else "FAIL")
