#!/usr/bin/env python3
# l0-qubit-swarm.py — Р3: кубитные метрики N×N роя QNEX OS (цель №2 «размножение»).
# Источник: serial-логи VM $RUN/creep*.log — строки listener'а
#   "LINK-RX seq=... payload=ALIVE <sender> seq=<n> t=... OWN-ACQUIRED".
# Метрики: p_alive узла (доля ALIVE от него, усреднённая по приёмникам),
#   амплитуды a=sqrt(p), b=sqrt(1-p) (канон qubits.jsonl),
#   entanglement пары = p(A→B)*p(B→A) (коррелированная живость, симметрично).
# Хост-инструмент (в образ QNEX OS не входит). usage: l0-qubit-swarm.py [run_dir] [out.jsonl]
import json, sys, glob, re, math, os, datetime

RUN = sys.argv[1] if len(sys.argv) > 1 else "/csj001/projects/QNEX/os-build/qnexos/run"
OUT = sys.argv[2] if len(sys.argv) > 2 else "/swarm/telemetry/qubits-swarm.jsonl"

RX = re.compile(r"LINK-RX seq=\d+ payload=ALIVE (\S+) seq=(\d+)")
FRESH_SEC = 600  # учитываем только логи, изменённые за последние 10 минут (текущий рой)

# received[receiver][sender] = множество inner-seq
received = {}
senders_maxseq = {}
nodes = set()
now = datetime.datetime.now().timestamp()
for logf in sorted(glob.glob(os.path.join(RUN, "creep*.log"))):
    if now - os.path.getmtime(logf) > FRESH_SEC:
        continue  # протухший лог прошлого запуска
    recv = os.path.basename(logf)[:-4]
    nodes.add(recv)
    for line in open(logf, encoding="utf-8", errors="replace"):
        m = RX.search(line)
        if not m:
            continue
        sender, sseq = m.group(1), int(m.group(2))
        nodes.add(sender)
        received.setdefault(recv, {}).setdefault(sender, set()).add(sseq)
        if sseq > senders_maxseq.get(sender, -1):
            senders_maxseq[sender] = sseq

nodes = sorted(nodes)
N = len(nodes)
if N == 0:
    print("QUBIT-SWARM: нет данных (логи пусты)"); sys.exit(1)

# p_alive_pair[recv][sender] = |получено| / max_seq отправителя
def pair_p(recv, sender):
    exp = senders_maxseq.get(sender, 0)
    if exp <= 0:
        return 0.0
    got = len(received.get(recv, {}).get(sender, set()))
    return min(1.0, got / exp)

# p_alive узла = среднее по приёмникам (кроме себя)
p_alive = {}
for s in nodes:
    vals = [pair_p(r, s) for r in nodes if r != s]
    p_alive[s] = sum(vals) / len(vals) if vals else 0.0

# entanglement пары (симметричное сцепление живости)
ent = {}
for i, a in enumerate(nodes):
    for b in nodes[i + 1:]:
        ent[f"{a}⊗{b}"] = round(pair_p(a, b) * pair_p(b, a), 4)

ts = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
rec = {
    "ts": ts, "N": N, "nodes": nodes,
    "p_alive": {n: round(p_alive[n], 4) for n in nodes},
    "amplitudes": {n: [round(math.sqrt(p_alive[n]), 4), round(math.sqrt(1 - p_alive[n]), 4)] for n in nodes},
    "entanglement": ent,
}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "a", encoding="utf-8") as f:
    f.write(json.dumps(rec, ensure_ascii=False) + "\n")

# сводка
alive = sum(1 for n in nodes if p_alive[n] >= 0.5)
print(f"QUBIT-SWARM-OK N={N} alive(>=0.5)={alive} ts={ts}")
print("p_alive: " + " ".join(f"{n}={p_alive[n]:.2f}" for n in nodes))
ent_vals = list(ent.values())
if ent_vals:
    print(f"entanglement: min={min(ent_vals):.3f} max={max(ent_vals):.3f} "
          f"mean={sum(ent_vals)/len(ent_vals):.3f} pairs={len(ent_vals)}")
