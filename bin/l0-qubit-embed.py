#!/usr/bin/env python3
# l0-qubit-embed.py — Р5: GPU-эмбеддинги состояний роя (цель №2, обязательное условие).
# Берёт последнюю запись qubits-swarm.jsonl (Р3), строит канонический текст состояния,
# эмбеддит через ollama nomic-embed-text на ai.lan (GPU, доступ по SSH), пишет qubits-embed.jsonl.
# Хост-инструмент (в образ QNEX OS не входит). usage: l0-qubit-embed.py [swarm.jsonl] [out.jsonl]
import json, sys, subprocess, datetime, os

SRC = sys.argv[1] if len(sys.argv) > 1 else "/swarm/telemetry/qubits-swarm.jsonl"
OUT = sys.argv[2] if len(sys.argv) > 2 else "/swarm/telemetry/qubits-embed.jsonl"
MODEL = "nomic-embed-text"

if not os.path.exists(SRC):
    print("QUBIT-EMBED: нет", SRC); sys.exit(1)
last = None
for line in open(SRC, encoding="utf-8"):
    if line.strip():
        last = line
if not last:
    print("QUBIT-EMBED: пустой", SRC); sys.exit(1)
rec = json.loads(last)

pa = rec["p_alive"]
ent = rec["entanglement"]
pa_mean = sum(pa.values()) / len(pa) if pa else 0.0
ent_mean = sum(ent.values()) / len(ent) if ent else 0.0
alive = sum(1 for v in pa.values() if v >= 0.5)
nodes_str = ",".join(f"{n}:{pa[n]:.2f}" for n in rec["nodes"])
text = (f"QNEX swarm state N={rec['N']} alive={alive} "
        f"p_alive_mean={pa_mean:.4f} entanglement_mean={ent_mean:.4f} "
        f"nodes={nodes_str}")

payload = json.dumps({"model": MODEL, "prompt": text})
try:
    p = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "ai.lan",
         "curl", "-s", "-m", "60", "127.0.0.1:11434/api/embeddings", "-d", "@-"],
        input=payload, capture_output=True, text=True, timeout=90)
    emb = json.loads(p.stdout)["embedding"]
except Exception as e:
    print("QUBIT-EMBED-FAIL:", type(e).__name__, str(e)[:200]); sys.exit(1)

ts = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
out = {"ts": ts, "N": rec["N"], "alive": alive, "model": MODEL,
       "dim": len(emb), "state_text": text, "embedding": emb}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "a", encoding="utf-8") as f:
    f.write(json.dumps(out, ensure_ascii=False) + "\n")
print(f"QUBIT-EMBED-OK N={rec['N']} alive={alive} dim={len(emb)} model={MODEL} ts={ts}")
print("state:", text[:160])
print("embed[0:6]:", [round(x, 4) for x in emb[:6]])
