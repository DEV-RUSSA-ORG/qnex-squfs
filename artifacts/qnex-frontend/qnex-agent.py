#!/usr/bin/env python3
# qnex-agent — исполнитель команд для qnex.ai (tool run_command).
# Слушает 127.0.0.1:11435 (доступ: ssh-туннель FE, позже WG). Аутентификация: X-Qnex-Token.
# Лёгкие меры на ai.lan: nice 10, timeout 25с, вывод ≤32КБ, журнал execs.jsonl. Работает от sarm.
import json, subprocess, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent
TOKEN = (BASE / "token").read_text().strip()
LOG = BASE / "execs.jsonl"
MAX_OUT = 32768
TIMEOUT = 25

class H(BaseHTTPRequestHandler):
    def _send(self, obj, code=200):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/healthz": return self._send({"ok": True})
        self._send({"error": "404"}, 404)
    def do_POST(self):
        if self.path != "/exec": return self._send({"error": "404"}, 404)
        if self.headers.get("X-Qnex-Token") != TOKEN: return self._send({"error": "auth"}, 401)
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            cmd = str(json.loads(self.rfile.read(n)).get("cmd", ""))[:2000]
            if not cmd.strip(): return self._send({"error": "empty cmd"}, 400)
            t0 = time.time()
            try:
                p = subprocess.run(["nice", "-n", "10", "bash", "-c", cmd],
                                   capture_output=True, text=True, errors="replace", timeout=TIMEOUT)
                out, err, rc = p.stdout[:MAX_OUT], p.stderr[:MAX_OUT], p.returncode
            except subprocess.TimeoutExpired as e:
                out = (e.stdout or "")[:MAX_OUT] if isinstance(e.stdout, str) else ""
                err = (e.stderr or "")[:MAX_OUT] if isinstance(e.stderr, str) else ""
                err = (err + f"\ntimeout {TIMEOUT}s").strip()
                rc = 124
            with LOG.open("a") as f:
                f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "cmd": cmd,
                                    "rc": rc, "ms": int((time.time()-t0)*1000)}, ensure_ascii=False) + "\n")
            self._send({"rc": rc, "stdout": out, "stderr": err})
        except Exception as e:
            self._send({"error": type(e).__name__}, 500)

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 11435), H).serve_forever()
