"""AIDA Control Panel — a single web UI to change *everything*.

A zero-framework control panel served from the standard library so it runs
with nothing but Python installed. It reads and writes:

  • runtime settings   → config/settings.yaml
  • agent capabilities → config/agents.yaml
  • model registry     → config/models.yaml
  • souls (personas)   → souls/*.md
  • skills (abilities)  → skills/*.md
  • shared memory      → ~/.aida/alex/memory.jsonl

Run it:
    python -m alex.control_panel
then open http://127.0.0.1:8770

Every YAML write is validated by parsing it first; an invalid edit is
rejected with an error instead of corrupting the file.
"""
from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import yaml

from .agent import Alex
from .memory import Memory
from .skills import SkillBook
from .soul import Soul

_AGENTS: dict[str, Alex] = {}


def _agent(name: str) -> Alex:
    if name not in _AGENTS:
        _AGENTS[name] = Alex.awaken(name)
    return _AGENTS[name]

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config"
SOULS = ROOT / "souls"
SKILLS = ROOT / "skills"

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")


def _safe_name(name: str) -> str:
    name = (name or "").strip().lower()
    if not _NAME_RE.match(name):
        raise ValueError("name must be lowercase letters/numbers/-/_ and start alphanumeric")
    return name


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.exists() else ""


def collect_state() -> dict:
    souls = []
    if SOULS.exists():
        for p in sorted(SOULS.glob("*.md")):
            souls.append({"name": p.stem, "content": _read(p)})
    skills = []
    if SKILLS.exists():
        for p in sorted(SKILLS.glob("*.md")):
            skills.append({"name": p.stem, "content": _read(p)})

    mem = Memory()
    facts = [
        {"id": f.id, "text": f.text, "agent": f.agent, "tags": f.tags, "ts": f.ts}
        for f in reversed(mem._facts)  # newest first
    ]

    agents_raw = _read(CONFIG / "agents.yaml")
    try:
        agents_parsed = yaml.safe_load(agents_raw) or {}
    except yaml.YAMLError:
        agents_parsed = {}

    return {
        "settings_raw": _read(CONFIG / "settings.yaml"),
        "agents_raw": agents_raw,
        "agents": agents_parsed.get("agents", {}),
        "models_raw": _read(CONFIG / "models.yaml"),
        "souls": souls,
        "skills": skills,
        "memory": facts,
    }


def _validate_yaml(text: str) -> None:
    yaml.safe_load(text)  # raises yaml.YAMLError on bad input


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # quiet
        pass

    # ── helpers ───────────────────────────────────────────────────────────
    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code: int = 200) -> None:
        self._send(code, json.dumps(obj).encode("utf-8"), "application/json")

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if not length:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    # ── routes ────────────────────────────────────────────────────────────
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
        elif path == "/api/state":
            self._json(collect_state())
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            data = self._body()
            if path == "/api/chat":
                self._chat(data)
            elif path == "/api/save-config":
                self._save_config(data)
            elif path == "/api/save-soul":
                self._save_doc(SOULS, data)
            elif path == "/api/save-skill":
                self._save_doc(SKILLS, data)
            elif path == "/api/memory-add":
                self._memory_add(data)
            elif path == "/api/memory-delete":
                self._memory_delete(data)
            else:
                self._json({"error": "unknown route"}, 404)
        except (ValueError, yaml.YAMLError) as exc:
            self._json({"error": str(exc)}, 400)
        except Exception as exc:  # noqa: BLE001
            self._json({"error": f"{exc.__class__.__name__}: {exc}"}, 500)

    # ── handlers ──────────────────────────────────────────────────────────
    def _chat(self, data: dict) -> None:
        message = (data.get("message") or "").strip()
        soul = data.get("soul") or "aida"
        if not message:
            raise ValueError("message is empty")
        turn = _agent(soul).turn(message)
        self._json({
            "ok": True,
            "response": turn.response,
            "mode": turn.mode,
            "skill": turn.skill.name if turn.skill else None,
            "allowed": turn.allowed,
            "memories": [f.text for f in turn.memories],
        })

    def _save_config(self, data: dict) -> None:
        which = data.get("which")
        text = data.get("text", "")
        target = {
            "settings": CONFIG / "settings.yaml",
            "agents": CONFIG / "agents.yaml",
            "models": CONFIG / "models.yaml",
        }.get(which)
        if target is None:
            raise ValueError(f"unknown config '{which}'")
        _validate_yaml(text)  # reject invalid YAML before writing
        target.write_text(text, encoding="utf-8")
        self._json({"ok": True, "saved": str(target.relative_to(ROOT))})

    def _save_doc(self, folder: Path, data: dict) -> None:
        name = _safe_name(data.get("name", ""))
        content = data.get("content", "")
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{name}.md").write_text(content, encoding="utf-8")
        self._json({"ok": True, "saved": f"{folder.name}/{name}.md"})

    def _memory_add(self, data: dict) -> None:
        text = (data.get("text") or "").strip()
        if not text:
            raise ValueError("memory text is empty")
        tags = [t.strip() for t in (data.get("tags") or "").split(",") if t.strip()]
        fact = Memory().remember(text, agent=data.get("agent", "panel"), tags=tags)
        self._json({"ok": True, "id": fact.id})

    def _memory_delete(self, data: dict) -> None:
        target_id = data.get("id")
        mem = Memory()
        kept = [f for f in mem._facts if f.id != target_id]
        with mem.path.open("w", encoding="utf-8") as fh:
            for f in kept:
                fh.write(json.dumps(f.__dict__) + "\n")
        self._json({"ok": True, "remaining": len(kept)})


def serve(host: str = "127.0.0.1", port: int = 8770) -> None:
    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"AIDA Control Panel → http://{host}:{port}  (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


# The whole front-end, inlined so there is nothing else to serve or build.
PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AIDA Control Panel</title>
<style>
  :root{--bg:#0c0f17;--panel:#141925;--line:#243049;--ink:#e7ecf5;--mut:#8b97ad;
        --acc:#5b8cff;--ok:#37d399;--bad:#ff6b6b;--chip:#1d2435;}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 ui-sans-serif,system-ui,Segoe UI,Roboto}
  header{padding:18px 22px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:14px}
  header h1{font-size:18px;margin:0;font-weight:650}
  header .dot{width:10px;height:10px;border-radius:50%;background:var(--ok);box-shadow:0 0 10px var(--ok)}
  .tabs{display:flex;gap:4px;padding:10px 16px;border-bottom:1px solid var(--line);flex-wrap:wrap}
  .tab{padding:8px 14px;border-radius:8px;color:var(--mut);cursor:pointer;user-select:none}
  .tab.on{background:var(--chip);color:var(--ink)}
  main{padding:22px;max-width:1000px;margin:0 auto}
  .view{display:none}.view.on{display:block}
  h2{font-size:15px;color:var(--mut);font-weight:600;margin:0 0 12px;text-transform:uppercase;letter-spacing:.04em}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px}
  label{display:block;color:var(--mut);font-size:12px;margin:10px 0 4px}
  input,textarea,select{width:100%;background:#0a0d15;border:1px solid var(--line);color:var(--ink);
        border-radius:8px;padding:9px 11px;font:13px ui-monospace,Consolas,monospace}
  textarea{min-height:280px;resize:vertical}
  .row{display:flex;gap:10px;flex-wrap:wrap;align-items:end}
  .row>*{flex:1}
  button{background:var(--acc);color:#fff;border:0;border-radius:8px;padding:9px 16px;cursor:pointer;font-weight:600}
  button.ghost{background:var(--chip);color:var(--ink)}
  button.danger{background:transparent;color:var(--bad);border:1px solid var(--bad);padding:5px 10px;font-size:12px}
  .muted{color:var(--mut)}
  .chip{display:inline-block;background:var(--chip);border:1px solid var(--line);border-radius:20px;
        padding:2px 10px;margin:2px;font-size:12px}
  .agent{border-top:1px solid var(--line);padding:14px 0}
  .agent h3{margin:0 0 2px;font-size:14px}
  .can{color:var(--ok)} .cannot{color:var(--bad)}
  .fact{display:flex;justify-content:space-between;gap:10px;border-top:1px solid var(--line);padding:10px 0}
  .toast{position:fixed;right:18px;bottom:18px;background:var(--panel);border:1px solid var(--line);
        border-left:3px solid var(--ok);padding:12px 16px;border-radius:8px;opacity:0;transition:.2s;pointer-events:none}
  .toast.show{opacity:1}.toast.err{border-left-color:var(--bad)}
  .hint{font-size:12px;color:var(--mut);margin-top:6px}
</style></head>
<body>
<header><span class="dot"></span><h1>AIDA Control Panel</h1>
  <span class="muted" id="sub">change everything · the Pantheon</span></header>
<div class="tabs" id="tabs"></div>
<main>
  <div class="view" id="v-settings"><h2>Runtime settings · config/settings.yaml</h2>
    <div class="card"><textarea id="settings-raw"></textarea>
      <div class="hint">daemon host/port, Ollama URL, privacy policy, budget, local_first…</div>
      <p><button onclick="saveConfig('settings','settings-raw')">Save settings</button></p></div></div>

  <div class="view" id="v-agents"><h2>Agents &amp; capabilities · config/agents.yaml</h2>
    <div class="card" id="agents-summary"></div>
    <div class="card"><label>Raw editor (default-deny — every ability must be in <b>can</b>)</label>
      <textarea id="agents-raw"></textarea>
      <p><button onclick="saveConfig('agents','agents-raw')">Save capabilities</button></p></div></div>

  <div class="view" id="v-souls"><h2>Souls · personas</h2>
    <div class="card"><div class="row">
      <div style="flex:2"><label>Edit soul</label><select id="soul-pick"></select></div>
      <div><label>or new name</label><input id="soul-new" placeholder="hermes"></div>
      <div style="flex:0 0 auto"><button class="ghost" onclick="newDoc('soul')">New</button></div></div>
      <label>File content (front-matter + system prompt)</label>
      <textarea id="soul-body"></textarea>
      <p><button onclick="saveDoc('soul')">Save soul</button></p></div></div>

  <div class="view" id="v-skills"><h2>Skills · abilities</h2>
    <div class="card"><div class="row">
      <div style="flex:2"><label>Edit skill</label><select id="skill-pick"></select></div>
      <div><label>or new name</label><input id="skill-new" placeholder="summarise"></div>
      <div style="flex:0 0 auto"><button class="ghost" onclick="newDoc('skill')">New</button></div></div>
      <label>File content (front-matter: triggers, capability + instructions)</label>
      <textarea id="skill-body"></textarea>
      <p><button onclick="saveDoc('skill')">Save skill</button></p></div></div>

  <div class="view" id="v-memory"><h2>Shared memory</h2>
    <div class="card"><div class="row">
      <div style="flex:3"><label>New fact</label><input id="mem-text" placeholder="The user prefers dark mode."></div>
      <div><label>tags (comma)</label><input id="mem-tags" placeholder="preference,ui"></div>
      <div style="flex:0 0 auto"><button onclick="addMem()">Remember</button></div></div></div>
    <div class="card" id="mem-list"></div></div>

  <div class="view" id="v-models"><h2>Model registry · config/models.yaml</h2>
    <div class="card"><textarea id="models-raw"></textarea>
      <div class="hint">Disk budget &lt; 12 GB. Edit providers, skills, requirements, starter/cloud flags.</div>
      <p><button onclick="saveConfig('models','models-raw')">Save models</button></p></div></div>
</main>
<div class="toast" id="toast"></div>
<script>
const TABS=[["settings","Settings"],["agents","Agents"],["souls","Souls"],
            ["skills","Skills"],["memory","Memory"],["models","Models"]];
let STATE={};
function toast(msg,err){const t=document.getElementById('toast');t.textContent=msg;
  t.className='toast show'+(err?' err':'');setTimeout(()=>t.className='toast',2200);}
function show(id){document.querySelectorAll('.view').forEach(v=>v.classList.remove('on'));
  document.getElementById('v-'+id).classList.add('on');
  document.querySelectorAll('.tab').forEach(t=>t.classList.toggle('on',t.dataset.id===id));}
function buildTabs(){const c=document.getElementById('tabs');
  TABS.forEach(([id,label])=>{const d=document.createElement('div');d.className='tab';
    d.dataset.id=id;d.textContent=label;d.onclick=()=>show(id);c.appendChild(d);});}
async function load(){STATE=await (await fetch('/api/state')).json();render();}
function render(){
  document.getElementById('settings-raw').value=STATE.settings_raw||'';
  document.getElementById('agents-raw').value=STATE.agents_raw||'';
  document.getElementById('models-raw').value=STATE.models_raw||'';
  // agents summary
  let h='';for(const[name,d]of Object.entries(STATE.agents||{})){
    const can=(d.capabilities?.can||[]).map(c=>`<span class="chip can">+ ${c}</span>`).join('');
    const cannot=(d.capabilities?.cannot||[]).map(c=>`<span class="chip cannot">– ${c}</span>`).join('');
    h+=`<div class="agent"><h3>${name}</h3><div class="muted">${d.description||''}</div>
        <div style="margin-top:6px">${can} ${cannot}</div></div>`;}
  document.getElementById('agents-summary').innerHTML=h||'<span class="muted">no agents</span>';
  // souls + skills pickers
  fillPick('soul',STATE.souls);fillPick('skill',STATE.skills);
  // memory
  let m='';(STATE.memory||[]).forEach(f=>{
    const tags=(f.tags||[]).map(t=>`<span class="chip">${t}</span>`).join('');
    m+=`<div class="fact"><div><div>${escapeHtml(f.text)}</div>
        <div class="muted" style="font-size:12px">${f.agent} · ${tags||'no tags'}</div></div>
        <button class="danger" onclick="delMem('${f.id}')">delete</button></div>`;});
  document.getElementById('mem-list').innerHTML=m||'<span class="muted">no memories yet</span>';
}
function fillPick(kind,items){const sel=document.getElementById(kind+'-pick');
  sel.innerHTML='';(items||[]).forEach(it=>{const o=document.createElement('option');
    o.value=it.name;o.textContent=it.name;sel.appendChild(o);});
  sel.onchange=()=>{const it=(items||[]).find(x=>x.name===sel.value);
    document.getElementById(kind+'-body').value=it?it.content:'';};
  sel.onchange();}
function newDoc(kind){const name=document.getElementById(kind+'-new').value.trim();
  if(!name){toast('enter a name',true);return;}
  const tmpl=kind==='soul'
    ?`---\nname: ${name}\ntitle: \nvoice: \nvalues: []\n---\nYou are ${name}...`
    :`---\nname: ${name}\ndescription: \ntriggers: []\ncapability: \n---\nWhen invoked, ...`;
  document.getElementById(kind+'-body').value=tmpl;}
async function post(url,body){const r=await fetch(url,{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const j=await r.json();if(!r.ok||j.error){toast(j.error||'error',true);return null;}return j;}
async function saveConfig(which,area){const text=document.getElementById(area).value;
  const j=await post('/api/save-config',{which,text});if(j){toast('saved '+j.saved);load();}}
async function saveDoc(kind){const sel=document.getElementById(kind+'-pick');
  const newName=document.getElementById(kind+'-new').value.trim();
  const name=newName||sel.value;const content=document.getElementById(kind+'-body').value;
  const j=await post('/api/save-'+kind,{name,content});
  if(j){toast('saved '+j.saved);document.getElementById(kind+'-new').value='';load();}}
async function addMem(){const text=document.getElementById('mem-text').value;
  const tags=document.getElementById('mem-tags').value;
  const j=await post('/api/memory-add',{text,tags});
  if(j){document.getElementById('mem-text').value='';document.getElementById('mem-tags').value='';
    toast('remembered');load();}}
async function delMem(id){const j=await post('/api/memory-delete',{id});if(j){toast('deleted');load();}}
function escapeHtml(s){return (s||'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));}
buildTabs();show('settings');load();
</script>
</body></html>"""


if __name__ == "__main__":
    serve()
