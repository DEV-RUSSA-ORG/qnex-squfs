#!/bin/bash
# SEC-3: аудитор ошибок эволюции K_QNEX (read-only). Повелитель Рой, 2026-11-21.
# Метрики: SP^n-сверка, слоты/битые ссылки, печать K_QNEX, журнальные доли, карантин-дельта.
set -u
SWARM_ROOT="${SWARM_ROOT:-/swarm}"
EV="/csj001/projects/QNEX/qnex_ai/evolution"
ST="$EV/var/state"
T="$SWARM_ROOT/telemetry"; mkdir -p "$T"
PREV="$T/.evo-guard-prev.json"
SEAL_REF="6e750f40"   # префикс sha256 слота K_QNEX, эпоха 1 (INTEGRATION §6)

python3 - "$ST" "$T" "$PREV" "$SEAL_REF" <<'PY'
import json, sys, os, subprocess, datetime
st, T, prev_p, seal_ref = sys.argv[1:5]
ts = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
jpath = os.path.join(st, "journal.jsonl")
findings = []

# --- журнал ---
lines = []
try:
    with open(jpath, errors="replace") as f:
        lines = [l for l in f if l.strip()]
except FileNotFoundError:
    lines = []
seq = 0; spn_last = ""
win = lines[-500:]
acts = {"PUBLISHED": 0, "SPAWNED": 0, "CULLED": 0, "QUARANTINED": 0}
for l in win:
    try:
        r = json.loads(l)
        seq = max(seq, int(r.get("seq", 0)))
        spn_last = r.get("spn_acc", spn_last)
        a = r.get("action")
        if a in acts: acts[a] += 1
    except Exception: pass
culled_ratio = round(acts["CULLED"] / max(1, acts["PUBLISHED"] + acts["CULLED"]), 3)

# --- SP^n сверка ---
verify = "na"
acc_path = os.path.join(st, "spn_accumulator")
if os.path.exists(acc_path) and spn_last:
    try:
        acc = open(acc_path, errors="replace").read().strip().lower().replace("0x", "")[-16:]
        verify = "ok" if spn_last.endswith(acc) or acc.endswith(spn_last[-16:]) else "mismatch"
    except Exception: verify = "na"
if verify == "mismatch":
    findings.append("E-целостность: SP^n аккумулятор != журнал")

# --- слоты ---
slots_dir = os.path.join(st, "slots")
slots = broken = 0
if os.path.isdir(slots_dir):
    for s in os.listdir(slots_dir):
        p = os.path.join(slots_dir, s)
        slots += 1
        if os.path.islink(p) and not os.path.exists(os.path.realpath(p)): broken += 1
if broken: findings.append(f"E-целостность: битых слотов {broken}")

# --- печать K_QNEX ---
sealed = "na"
kq = os.path.join(slots_dir, "K_QNEX")
if os.path.islink(kq) or os.path.exists(kq):
    try:
        h = subprocess.run(["sha256sum", os.path.realpath(kq)], capture_output=True, text=True, timeout=10)
        sealed = "ok" if h.stdout.strip().startswith(seal_ref) else "err"
    except Exception: sealed = "na"
if sealed == "err": findings.append("E-печать: хеш K_QNEX != эталон эпохи 1")

# --- карантин ---
qdir = os.path.join(st, "quarantine")
q_count = len(os.listdir(qdir)) if os.path.isdir(qdir) else 0
q_delta = 0
if os.path.exists(prev_p):
    try: q_delta = q_count - json.load(open(prev_p)).get("q", 0)
    except Exception: pass
if q_delta >= 3: findings.append(f"E-шторм: Δquarantine +{q_delta} за окно")
if culled_ratio > 0.5: findings.append(f"E-отравление: доля CULLED {culled_ratio}")

json.dump({"q": q_count}, open(prev_p, "w"))
rec = {"ts": ts, "seq": seq, "verify": verify, "slots": slots, "broken": broken,
       "q_count": q_count, "q_delta": q_delta, "culled_ratio": culled_ratio,
       "sealed": sealed, "spn": spn_last[-16:], "findings": findings}
with open(os.path.join(T, "evo-errors.jsonl"), "a") as f:
    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
crit = 1 if (verify == "mismatch" or sealed == "err") else 0
print(f"ts={ts[11:16]} seq={seq} verify={verify} slots={slots} broken={broken} "
      f"q={q_count} dq={q_delta:+d} culled={culled_ratio} sealed={sealed} crit={crit}")
for x in findings: print("  !", x)
PY
