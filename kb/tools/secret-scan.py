#!/usr/bin/env python3
# secret-scan.py — ЗАСЛОН: сканер утечек для датасетов/артефактов обучения.
# Гейт фазы-1: нулевое срабатывание по всем паттернам. rc=0 и PASS только при нулях.
import re, sys, json

PATH = sys.argv[1] if len(sys.argv) > 1 else "/swarm/kb/dataset_v1.jsonl"
PATTERNS = {
    "ipv4": r"\b\d{1,3}(?:\.\d{1,3}){3}\b",
    "private_key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "ssh_pub": r"ssh-(?:ed25519|rsa|ecdsa)\s+[A-Za-z0-9+/=]{40,}",
    "omni_key": r"omni_[0-9a-f]{32}",
    "aws_akia": r"AKIA[0-9A-Z]{16}",
    "password_kv": r"(?i)(password|passwd|pwd)\s*[=:]",
    "bearer": r"Bearer\s+[A-Za-z0-9._\-]{20,}",
    "jwt": r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
    "known_net": r"(178\.76\.|168\.113\.|172\.16\.|10\.66\.|89\.125\.|152\.228\.|82\.47\.)",
}
hits = {k: 0 for k in PATTERNS}
examples = {k: [] for k in PATTERNS}
for i, line in enumerate(open(PATH), 1):
    try:
        rec = json.loads(line)
        text = rec.get("instruction", "") + "\n" + rec.get("context", "") + "\n" + rec.get("response", "")
    except Exception:
        text = line
    for k, pat in PATTERNS.items():
        for m in re.finditer(pat, text):
            hits[k] += 1
            if len(examples[k]) < 3:
                examples[k].append(f"line {i}: {m.group(0)[:60]}")
total = sum(hits.values())
for k, n in hits.items():
    if n:
        print(f"SCAN-HIT {k}={n} {examples[k][:2]}")
print(f"SECRET-SCAN-RESULT file={PATH} total_hits={total} result={'PASS' if total == 0 else 'FAIL'}")
sys.exit(0 if total == 0 else 1)
