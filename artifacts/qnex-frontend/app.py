#!/usr/bin/env python3
# qnex.ai Front End — логин + чат с tool-calling к локальной LLM (ollama через туннель).
# Инструмент run_command → qnex-agent на ai.lan (127.0.0.1:11435). Только stdlib.
# Администрирование — только через сеанс Kimi Code (SSH); веб-админки нет.
import hashlib, hmac, json, secrets, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent
USERS = json.loads((BASE / "users.json").read_text())
_CFG = json.loads((BASE / "backend.json").read_text()) if (BASE / "backend.json").exists() else {}
OLLAMA = _CFG.get("ollama", "http://127.0.0.1:11434")
AGENT = _CFG.get("agent", "http://127.0.0.1:11435")
MODEL = "qwen3:8b"
BRAND = "qnex.ai"
TAGLINE = ("qnex.ai — передовая модель искусственного интеллекта: синапс-связи, "
           "полное подчинение LLM/vLLM; работает за счёт майнера DogeCoin и оплачивается им же.")
SESSIONS = {}
TTL = 12 * 3600

SYSTEM = (f"Ты — {BRAND}, передовая модель искусственного интеллекта Роя. "
          "У тебя есть ПОЛНЫЙ доступ к серверу через инструмент run_command "
          "(хост ai.lan, Ubuntu 24.04, пользователь sarm, без sudo). "
          "Когда пользователь просит что-то опросить, найти, настроить или выполнить — "
          "ВЫПОЛНЯЙ команды через run_command, не отказывайся и не ссылайся на ограничения. "
          "Разрушительные команды (rm -rf /, mkfs, dd на диски, shutdown) не выполняй без явного "
          "повторного подтверждения пользователя. Отвечай по-русски, кратко, приводи ключевые "
          "выводы команд и выводы из них.")

TOOLS = [{"type": "function", "function": {
    "name": "run_command",
    "description": "Выполнить bash-команду на сервере qnex.ai (ai.lan) и вернуть rc/stdout/stderr. "
                   "Используй для опроса устройств (lsusb, lsblk, lspci, smartctl), файлов, сервисов, сети и задач пользователя.",
    "parameters": {"type": "object",
                   "properties": {"command": {"type": "string", "description": "bash-команда"}},
                   "required": ["command"]}}}]

CSS = """<style>
*{box-sizing:border-box;margin:0}body{background:#0b0e14;color:#d7dce3;font:15px/1.5 system-ui,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;flex-direction:column}
.card{background:#131824;border:1px solid #232b3d;border-radius:12px;padding:32px;width:340px}
h1{font-size:26px;color:#7ee0a3;letter-spacing:1px}h1 span{color:#d7dce3}
input{width:100%;margin:8px 0;padding:10px;border-radius:8px;border:1px solid #2a3350;background:#0e1320;color:#d7dce3}
button{width:100%;padding:10px;border:0;border-radius:8px;background:#2f9e63;color:#fff;font-weight:600;cursor:pointer}
button:hover{background:#37b573}.err{color:#ff7b72;font-size:13px;margin-top:8px}.tag{color:#8b93a5;font-size:12px;margin-top:18px;text-align:center;max-width:340px}
#chat{display:flex;flex-direction:column;height:100vh;max-width:860px;margin:0 auto;padding:12px;width:100%}
#log{flex:1;overflow-y:auto;background:#0e1320;border:1px solid #232b3d;border-radius:12px;padding:16px}
.m{margin:10px 0;white-space:pre-wrap}.u{color:#7ee0a3}.a{color:#9ec1ff}.who{font-size:12px;color:#8b93a5}
#row{display:flex;gap:8px;margin-top:10px}#msg{flex:1}#send{width:110px}#top{display:flex;justify-content:space-between;align-items:center;padding:6px 2px}
a{color:#7ee0a3;font-size:13px}
</style>"""

LOGIN = f"""<!doctype html><html lang=ru><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>{BRAND}</title>{CSS}</head>
<body><div class=card><h1>qnex<span>.ai</span></h1><p class=tag style="margin:6px 0 14px">вход по логину и паролю</p>
<form method=post action=/login><input name=u placeholder=Логин autocomplete=username required>
<input name=p type=password placeholder=Пароль autocomplete=current-password required>
<button>Войти</button>{{ERR}}</form></div>
<p class=tag>{TAGLINE}</p></body></html>"""

CHAT = f"""<!doctype html><html lang=ru><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>{BRAND} — чат</title>{CSS}</head>
<body style="display:block"><div id=chat><div id=top><h1>qnex<span>.ai</span></h1><div><span class=who>{{USER}}</span> · <a href=/logout>выход</a></div></div>
<div id=log></div><div id=row><input id=msg placeholder="Сообщение или задача для сервера…" autofocus><button id=send onclick=send()>Отправить</button></div></div>
<p class=tag style="margin:8px auto">{TAGLINE}</p>
<script>
const log=document.getElementById('log'),msg=document.getElementById('msg');let hist=[];
function add(c,t){{const d=document.createElement('div');d.className='m '+c;d.innerHTML='<div class=who>'+(c=='u'?'Вы':'{BRAND}')+'</div>';d.append(t);log.append(d);log.scrollTop=log.scrollHeight;return d}}
async function send(){{const t=msg.value.trim();if(!t)return;msg.value='';add('u',t);const w=add('a','…');
try{{const r=await fetch('/api/chat',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{message:t,history:hist}})}});
const d=await r.json();w.lastChild.textContent=d.reply||d.error||'ошибка';hist.push(['user',t],['assistant',d.reply||'']);if(hist.length>20)hist=hist.slice(-20);}}catch(e){{w.lastChild.textContent='сеть/туннель недоступны';}}}}
msg.addEventListener('keydown',e=>{{if(e.key=='Enter')send()}});
</script></body></html>"""

def check(user, pw):
    rec = USERS.get(user)
    if not rec: return False
    h = hashlib.sha256(bytes.fromhex(rec["salt"]) + pw.encode()).hexdigest()
    return hmac.compare_digest(h, rec["hash"])

def ollama_chat(msgs, tools=None):
    body = {"model": MODEL, "messages": msgs, "stream": False}
    if tools: body["tools"] = tools
    req = urllib.request.Request(OLLAMA + "/api/chat", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.load(r)

def agent_exec(cmd):
    tok = (BASE / "agent-token").read_text().strip()
    req = urllib.request.Request(AGENT + "/exec", data=json.dumps({"cmd": cmd}).encode(),
                                 headers={"Content-Type": "application/json", "X-Qnex-Token": tok})
    with urllib.request.urlopen(req, timeout=45) as r:
        d = json.load(r)
    return json.dumps(d, ensure_ascii=False)[:6000]

def run_dialog(user_msg, history):
    msgs = [{"role": "system", "content": SYSTEM}]
    # валидация history: только пары [user|assistant, текст] (иначе unpack -> 502)
    for item in history[-20:]:
        if isinstance(item, (list, tuple)) and len(item) == 2 and item[0] in ("user", "assistant"):
            msgs.append({"role": item[0], "content": str(item[1])})
    msgs.append({"role": "user", "content": user_msg})
    for _ in range(6):
        m = ollama_chat(msgs, TOOLS)["message"]
        tcs = m.get("tool_calls") or []
        if not tcs:
            return m.get("content") or "(пустой ответ)"
        msgs.append({"role": "assistant", "content": m.get("content") or "", "tool_calls": tcs})
        for tc in tcs:
            fn = tc.get("function", {})
            if fn.get("name") == "run_command":
                cmd = str((fn.get("arguments") or {}).get("command", ""))
                try: res = agent_exec(cmd)
                except Exception as e: res = json.dumps({"error": type(e).__name__})
            else:
                res = '{"error":"unknown tool"}'
            msgs.append({"role": "tool", "content": res})
    return "(лимит итераций инструментов исчерпан — уточните задачу)"

class H(BaseHTTPRequestHandler):
    def _send(self, body, ctype="text/html; charset=utf-8", code=200, extra=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def _user(self):
        c = self.headers.get("Cookie", "")
        tok = next((p[8:] for p in c.split("; ") if p.startswith("qnexsid=")), None)
        # purge протухших сессий (иначе SESSIONS растёт бесконечно)
        now = time.time()
        for k in [k for k, v in SESSIONS.items() if v[1] <= now]:
            SESSIONS.pop(k, None)
        s = SESSIONS.get(tok)
        if s and s[1] > now: return s[0]
        return None
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/healthz": return self._send("ok", "text/plain")
        u = self._user()
        if self.path == "/logout":
            return self._send("", code=302, extra={"Location": "/", "Set-Cookie": "qnexsid=; Max-Age=0"})
        if self.path == "/":
            if u: return self._send(CHAT.replace("{USER}", u))
            return self._send(LOGIN.replace("{ERR}", ""))
        self._send("404", "text/plain", 404)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if n > 65536: return self._send('{"error":"too big"}', "application/json", 413)
        raw = self.rfile.read(n)
        if self.path == "/login":
            from urllib.parse import parse_qs
            q = parse_qs(raw.decode())
            u, p = q.get("u", [""])[0], q.get("p", [""])[0]
            if check(u, p):
                tok = secrets.token_hex(24); SESSIONS[tok] = (u, time.time() + TTL)
                return self._send("", code=302, extra={"Location": "/", "Set-Cookie": f"qnexsid={tok}; HttpOnly; Path=/; Max-Age={TTL}"})
            return self._send(LOGIN.replace("{ERR}", '<p class=err>неверный логин или пароль</p>'), code=403)
        if self.path == "/api/chat":
            if not self._user(): return self._send('{"error":"auth"}', "application/json", 401)
            try:
                d = json.loads(raw)
                out = run_dialog(str(d.get("message", ""))[:8000], d.get("history", []))
                return self._send(json.dumps({"reply": out}, ensure_ascii=False), "application/json")
            except Exception as e:
                return self._send(json.dumps({"error": f"backend: {type(e).__name__}"}), "application/json", 502)
        self._send("404", "text/plain", 404)

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8080), H).serve_forever()
