#!/usr/bin/env python3
# qnex.ai Front End v2 — консоль: роли (read / write), закрытая регистрация (admin-TOTP),
# истории чатов per-user, ретривал из корпуса RC-2 (nomic-embed), tool-calling для write.
# Только stdlib. Администрирование — через сеанс Kimi Code; /admin — создание учёток по TOTP Повелителя.
import base64, hashlib, hmac, json, math, re, secrets, struct, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

BASE = Path(__file__).resolve().parent
HIST = BASE / "history"; HIST.mkdir(exist_ok=True)
USERS_FILE = BASE / "users.json"
_CFG = json.loads((BASE / "backend.json").read_text()) if (BASE / "backend.json").exists() else {}
OLLAMA = _CFG.get("ollama", "http://127.0.0.1:11434")
AGENT = _CFG.get("agent", "http://127.0.0.1:11435")
MODEL = "qwen3:8b"
BRAND = "qnex.ai"
TAGLINE = ("qnex.ai — передовая модель искусственного интеллекта: синапс-связи, "
           "полное подчинение LLM/vLLM; работает за счёт майнера DogeCoin и оплачивается им же.")
SESSIONS = {}
TTL = 12 * 3600

def load_users(): return json.loads(USERS_FILE.read_text())
def load_context():
    try: return (BASE / "context.md").read_text()[:9000]
    except OSError: return "(сводка не доставлена; ищи через run_command в /swarm/context/)"

VECTORS = []
def load_vectors():
    global VECTORS
    p = BASE / "vectors.jsonl"
    if not p.exists(): return
    VECTORS = [json.loads(l) for l in p.read_text().splitlines() if l.strip()]

def embed(text):
    req = urllib.request.Request(OLLAMA + "/api/embed",
        data=json.dumps({"model": "nomic-embed-text", "input": text[:4000]}).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)["embeddings"][0]

def retrieve(query, k=3, thr=0.55):
    if not VECTORS: return []
    try: q = embed(query)
    except Exception: return []
    def cos(a, b):
        s = sum(x*y for x, y in zip(a, b)); na = math.sqrt(sum(x*x for x in a)); nb = math.sqrt(sum(x*x for x in b))
        return s / (na * nb + 1e-9)
    scored = sorted(((cos(q, v["vec"]), v) for v in VECTORS), key=lambda t: -t[0])
    return [(sc, v) for sc, v in scored[:k] if sc >= thr]

def totp_ok(secret_b32, code, window=1):
    try: key = base64.b32decode(secret_b32.upper().replace(" ", ""))
    except Exception: return False
    ctr = int(time.time()) // 30
    for w in range(-window, window + 1):
        msg = struct.pack(">Q", ctr + w)
        h = hmac.new(key, msg, hashlib.sha1).digest()
        o = h[19] & 0xF
        val = (struct.unpack(">I", h[o:o+4])[0] & 0x7FFFFFFF) % 1000000
        if hmac.compare_digest(f"{val:06d}", code.strip()): return True
    return False

SYSTEM = (f"Ты — {BRAND}, передовая модель искусственного интеллекта Роя. "
          "Отвечай по-русски, кратко и по делу. "
          "На вопросы о проекте отвечай по СВОДКЕ и РЕЛЕВАНТНЫМ ЗНАНИЯМ ниже; для деталей ищи через "
          "run_command в /swarm/context/ (STATUS.md, REPORT.md, KNOWLEDGE.md, EVOLUTION-4.md) и "
          "/swarm/const/ — НЕ переспрашивай пользователя, где лежит информация. "
          "Если команда вернула rc!=0 или пусто — исправь (кавычки, точные пути) и повтори, до 3 раз. "
          "Разрушительные команды (rm -rf /, mkfs, dd, shutdown) — только после явного повторного "
          "подтверждения пользователя.")
ROLE_NOTE = {
    "write": "У тебя ПОЛНЫЙ доступ к серверу через run_command (ai.lan, sarm, без sudo): выполняй команды по запросу.",
    "read": "Режим READ-ONLY: инструмент run_command недоступен; на просьбы выполнить команду отвечай, что требуется роль write (выдаёт Повелитель).",
    "guest": ("Режим ГОСТЬ (публичный, read-only). Темы ответов — ТОЛЬКО проект QNEX: что есть QNEX, "
              "QNEX OS, qnex.ai (локальная LLM Роя), этапы и статусы разработки, стенд, технологии и "
              "материалы проекта. Опирайся на сводку и релевантные знания корпуса; не выдумывай факты. "
              "На любые вопросы вне этих тем — вежливый отказ и перечень доступных тем. "
              "Инструменты исполнения недоступны; на просьбы что-либо запустить — отказ: гостевой доступ только для чтения."),
}
TOOLS = [{"type": "function", "function": {
    "name": "run_command",
    "description": "Выполнить bash-команду на сервере qnex.ai (ai.lan) и вернуть rc/stdout/stderr.",
    "parameters": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}}}]

CSS = """<style>
*{box-sizing:border-box;margin:0}body{background:#0b0e14;color:#d7dce3;font:15px/1.5 system-ui,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;flex-direction:column}
.card{background:#131824;border:1px solid #232b3d;border-radius:12px;padding:32px;width:360px}
h1{font-size:26px;color:#7ee0a3;letter-spacing:1px}h1 span{color:#d7dce3}
input,select{width:100%;margin:8px 0;padding:10px;border-radius:8px;border:1px solid #2a3350;background:#0e1320;color:#d7dce3}
button{width:100%;padding:10px;border:0;border-radius:8px;background:#2f9e63;color:#fff;font-weight:600;cursor:pointer}
button:hover{background:#37b573}.err{color:#ff7b72;font-size:13px;margin-top:8px}.ok{color:#7ee0a3;font-size:13px;margin-top:8px}
.tag{color:#8b93a5;font-size:12px;margin-top:18px;text-align:center;max-width:360px}
#chat{display:flex;flex-direction:column;height:100vh;max-width:860px;margin:0 auto;padding:12px;width:100%}
#log{flex:1;overflow-y:auto;background:#0e1320;border:1px solid #232b3d;border-radius:12px;padding:16px}
.m{margin:10px 0;white-space:pre-wrap}.u{color:#7ee0a3}.a{color:#9ec1ff}.who{font-size:12px;color:#8b93a5}
#row{display:flex;gap:8px;margin-top:10px}#msg{flex:1}#send{width:110px}#top{display:flex;justify-content:space-between;align-items:center;padding:6px 2px}
a{color:#7ee0a3;font-size:13px}
</style>"""

def page_login(err=""):
    return f"""<!doctype html><html lang=ru><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>{BRAND}</title>{CSS}</head>
<body><div class=card><h1>qnex<span>.ai</span></h1><p class=tag style="margin:6px 0 14px">вход по логину и паролю · регистрация закрыта</p>
<form method=post action=/login><input name=u placeholder=Логин autocomplete=username required>
<input name=p type=password placeholder=Пароль autocomplete=current-password required>
<button>Войти</button>{err}</form></div>
<p class=tag>{TAGLINE}</p></body></html>"""

def page_admin(err="", ok=""):
    return f"""<!doctype html><html lang=ru><head><meta charset=utf-8><title>{BRAND} — создание пользователя</title>{CSS}</head>
<body><div class=card><h1>qnex<span>.ai</span></h1><p class=tag style="margin:6px 0 14px">создание пользователя (только Повелитель, 2FA)</p>
<form method=post action=/admin><input name=u placeholder="Логин нового пользователя" required>
<input name=p type=password placeholder="Пароль" required>
<select name=role><option value=read>read (чтение проекта)</option><option value=write>write+execute</option></select>
<input name=totp placeholder="Код Google Authenticator" inputmode=numeric required>
<button>Создать</button>{err}{ok}</form><p class=tag><a href=/>← ко входу</a></p></div></body></html>"""

def page_chat(user, role, history):
    rows = "".join(
        f"<div class='m {'u' if r == 'user' else 'a'}'><div class=who>{'Вы' if r == 'user' else BRAND}</div>{c}</div>"
        for r, c in history[-20:])
    return f"""<!doctype html><html lang=ru><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>{BRAND} — чат</title>{CSS}</head>
<body style="display:block"><div id=chat><div id=top><h1>qnex<span>.ai</span></h1><div><span class=who>{user} · {role}</span> · <a href=/logout>выход</a></div></div>
<div id=log>{rows}</div><div id=row><input id=msg placeholder="Сообщение или задача…" autofocus><button id=send onclick=send()>Отправить</button></div></div>
<p class=tag style="margin:8px auto">{TAGLINE}</p>
<script>
const log=document.getElementById('log'),msg=document.getElementById('msg');log.scrollTop=log.scrollHeight;
function add(c,t){{const d=document.createElement('div');d.className='m '+c;d.innerHTML='<div class=who>'+(c=='u'?'Вы':'{BRAND}')+'</div>';d.append(t);log.append(d);log.scrollTop=log.scrollHeight;return d}}
async function send(){{const t=msg.value.trim();if(!t)return;msg.value='';add('u',t);const w=add('a','…');
try{{const r=await fetch('/api/chat',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{message:t}})}});
const d=await r.json();w.lastChild.textContent=d.reply||d.error||'ошибка';}}catch(e){{w.lastChild.textContent='сеть недоступна';}}}}
msg.addEventListener('keydown',e=>{{if(e.key=='Enter')send()}});
</script></body></html>"""

def hist_load(user):
    p = HIST / f"{user}.json"
    try: return json.loads(p.read_text())
    except Exception: return []

def hist_save(user, h):
    (HIST / f"{user}.json").write_text(json.dumps(h[-40:], ensure_ascii=False))

def check(user, pw):
    rec = load_users().get(user)
    if not rec: return None
    h = hashlib.sha256(bytes.fromhex(rec["salt"]) + pw.encode()).hexdigest()
    return rec.get("role", "read") if hmac.compare_digest(h, rec["hash"]) else None

def ollama_chat(msgs, tools=None):
    body = {"model": MODEL, "messages": msgs, "stream": False}
    if tools: body["tools"] = tools
    req = urllib.request.Request(OLLAMA + "/api/chat", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r: return json.load(r)

def agent_exec(cmd):
    tok = (BASE / "agent-token").read_text().strip()
    req = urllib.request.Request(AGENT + "/exec", data=json.dumps({"cmd": cmd}).encode(),
                                 headers={"Content-Type": "application/json", "X-Qnex-Token": tok})
    with urllib.request.urlopen(req, timeout=45) as r: d = json.load(r)
    return json.dumps(d, ensure_ascii=False)[:6000]

GUEST_TOPICS = re.compile(
    r"qnex|кьюнекс|рой|swarm|синапс|зерлинг|улей|улья|этап|эволюц|разработ|стенд|gateway|гейтве|"
    r"omniroute|омни|ollama|оллама|модел|llm|vllm|домен|creep|крип|wg|wireguard|туннел|бэкап|backup|"
    r"архив|rc2|alpha|альфа|минерал|miner|токен|doge|doge|майнер|posix|кубит|квант|pqc|постквант|"
    r"тор\b|iso|изо|образ|front|фронт|frontend|хост|сервер|devpc|ai\.lan|hub|хаб|russa|qnexai|"
    r"отчёт|отчет|статус|knowledge|корпус|ретрив|обучен|lora|embed|n8n|openclaw|tls|dns|доступ|"
    r"пользовател|безопасн|шим|shim|маршрут|политик|класс|сесси|контекст|токен|аттестац|гостайн|"
    r"секрет|шифрован|крипто|подпис|владен|повелител|разум|нидус|матриц|домен|posix|usb|rs-232|"
    r"fc|hba|nvme|gpu|p100|телеметр|метрик|энтропи|шенон", re.IGNORECASE)

GUEST_REFUSAL = ("Гостевой доступ ограничен темами проекта QNEX. Доступные темы: что есть QNEX; "
                 "QNEX OS; qnex.ai (локальная LLM Роя); этапы и статусы разработки; стенд и "
                 "технологии проекта; аттестация и безопасность. Задайте вопрос по одной из этих тем.")

def run_dialog(user_msg, history, role):
    if role == "guest" and not GUEST_TOPICS.search(user_msg):
        return GUEST_REFUSAL
    sys = SYSTEM + "\n" + ROLE_NOTE.get(role, ROLE_NOTE["read"]) + "\n\nСВОДКА СОСТОЯНИЯ ПРОЕКТА:\n" + load_context()
    rel = retrieve(user_msg)
    if rel:
        sys += "\n\nРЕЛЕВАНТНЫЕ ЗНАНИЯ ИЗ КОРПУСА RC-2:\n" + "\n---\n".join(
            f"[{v['source']}/{v['section'][:60]}] {v['text'][:900]}" for _, v in rel)
    msgs = [{"role": "system", "content": sys}]
    msgs += [{"role": r, "content": c} for r, c in history][-20:]
    msgs.append({"role": "user", "content": user_msg})
    tools = TOOLS if role == "write" else None
    for _ in range(6):
        m = ollama_chat(msgs, tools)["message"]
        tcs = m.get("tool_calls") or []
        if not tcs: return m.get("content") or "(пустой ответ)"
        msgs.append({"role": "assistant", "content": m.get("content") or "", "tool_calls": tcs})
        for tc in tcs:
            fn = tc.get("function", {})
            if fn.get("name") == "run_command" and role == "write":
                try: res = agent_exec(str((fn.get("arguments") or {}).get("command", "")))
                except Exception as e: res = json.dumps({"error": type(e).__name__})
            else:
                res = '{"error":"tool not permitted"}'
            msgs.append({"role": "tool", "content": res})
    return "(лимит итераций инструментов исчерпан)"

class H(BaseHTTPRequestHandler):
    def _send(self, body, ctype="text/html; charset=utf-8", code=200, extra=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def _sess(self):
        c = self.headers.get("Cookie", "")
        tok = next((p[8:] for p in c.split("; ") if p.startswith("qnexsid=")), None)
        s = SESSIONS.get(tok)
        return s if s and s[2] > time.time() else None
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/healthz": return self._send("ok", "text/plain")
        s = self._sess()
        if self.path == "/logout":
            return self._send("", code=302, extra={"Location": "/", "Set-Cookie": "qnexsid=; Max-Age=0"})
        if self.path == "/admin": return self._send(page_admin())
        if self.path == "/":
            if s: return self._send(page_chat(s[0], s[1], hist_load(s[0])))
            return self._send(page_login())
        self._send("404", "text/plain", 404)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if n > 65536: return self._send('{"error":"too big"}', "application/json", 413)
        raw = self.rfile.read(n)
        if self.path == "/login":
            q = parse_qs(raw.decode())
            u, p = q.get("u", [""])[0], q.get("p", [""])[0]
            role = check(u, p)
            if role:
                tok = secrets.token_hex(24); SESSIONS[tok] = (u, role, time.time() + TTL)
                return self._send("", code=302, extra={"Location": "/", "Set-Cookie": f"qnexsid={tok}; HttpOnly; Path=/; Max-Age={TTL}"})
            return self._send(page_login('<p class=err>неверный логин или пароль</p>'), code=403)
        if self.path == "/admin":
            q = parse_qs(raw.decode())
            u, p, role, code = (q.get(k, [""])[0] for k in ("u", "p", "role", "totp"))
            try: secret = (BASE / "admin-totp.secret").read_text().strip()
            except OSError: return self._send(page_admin('<p class=err>admin-TOTP не инициализирован</p>'), code=500)
            if not totp_ok(secret, code):
                return self._send(page_admin('<p class=err>неверный код 2FA</p>'), code=403)
            if not u or not p or not u.replace("_", "").replace("-", "").isalnum():
                return self._send(page_admin('<p class=err>логин/пароль некорректны</p>'), code=400)
            users = load_users()
            if u in users: return self._send(page_admin('<p class=err>пользователь существует</p>'), code=409)
            salt = secrets.token_bytes(16)
            users[u] = {"salt": salt.hex(), "hash": hashlib.sha256(salt + p.encode()).hexdigest(),
                        "role": "write" if role == "write" else "read"}
            USERS_FILE.write_text(json.dumps(users, indent=1))
            return self._send(page_admin(ok=f'<p class=ok>создан: {u} ({users[u]["role"]})</p>'))
        if self.path == "/api/chat":
            s = self._sess()
            if not s: return self._send('{"error":"auth"}', "application/json", 401)
            try:
                d = json.loads(raw)
                msg = str(d.get("message", ""))[:8000]
                h = hist_load(s[0])
                out = run_dialog(msg, h, s[1])
                h += [["user", msg], ["assistant", out]]
                hist_save(s[0], h)
                return self._send(json.dumps({"reply": out}, ensure_ascii=False), "application/json")
            except Exception as e:
                return self._send(json.dumps({"error": f"backend: {type(e).__name__}"}), "application/json", 502)
        self._send("404", "text/plain", 404)

if __name__ == "__main__":
    load_vectors()
    ThreadingHTTPServer(("127.0.0.1", 8080), H).serve_forever()
