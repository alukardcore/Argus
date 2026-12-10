"""Local API + web GUI. Binds to 127.0.0.1 only; password login, session cookie (HttpOnly, SameSite=Strict) plus per-session header token on every API call."""
import secrets, hashlib, json
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from argus.api import auth
from fastapi.concurrency import run_in_threadpool
from argus.eyes.mail import analyze
from argus.eyes import hash as H
from argus.eyes.uptime import check
from argus.eyes.net import scan
from argus.eyes.secrets import scan as secrets_scan
from argus.core import scope, audit

MAX_BYTES = 5_000_000
app = FastAPI(title="Argus", docs_url=None, redoc_url=None)

@app.middleware("http")
async def headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp

LOGIN = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Argus login</title>
<style>:root{color-scheme:dark light}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#10161d;color:#e6ebf0;font:15px "Segoe UI",system-ui,sans-serif}
form{background:#18212b;border:1px solid #2a3745;border-radius:10px;padding:28px;width:min(340px,90vw)}h1{margin:0 0 4px;font:600 26px Georgia,serif}p{margin:0 0 14px;color:#8fa1b3}
input{width:100%;padding:9px;border-radius:6px;border:1px solid #2a3745;background:#10161d;color:inherit}button{margin-top:12px;width:100%;padding:10px;border:0;border-radius:6px;background:#8ab4ff;color:#0b1220;font-weight:600;cursor:pointer}
#e{color:#ff7b72;min-height:1.4em;margin-top:8px}:focus-visible{outline:2px solid #8ab4ff;outline-offset:2px}</style></head><body>
<form id="f"><h1>Argus</h1><p>A hundred eyes on everything you own.</p><label for="p">Password</label><input id="p" type="password" autocomplete="current-password" autofocus><button>Log in</button><div id="e" role="alert"></div></form>
<script>document.getElementById("f").onsubmit=async e=>{e.preventDefault();const r=await fetch("/api/login",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({password:document.getElementById("p").value})});
if(r.ok)location.reload();else document.getElementById("e").textContent=(await r.json().catch(()=>({}))).detail||"Login failed"}</script></body></html>"""

@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    t = request.cookies.get("argus_session")
    return PAGE.replace("__TOKEN__", t) if auth.valid(t) else LOGIN

@app.post("/api/login")
async def login(request: Request):
    ip = request.client.host if request.client else "?"
    if not auth.has_password(): raise HTTPException(400, "No password set yet. Run `argus serve` in a terminal first.")
    if auth.throttled(ip): raise HTTPException(429, "Too many attempts. Wait a minute.")
    if not await run_in_threadpool(auth.check_password, (await request.json()).get("password", "")):
        auth.fail(ip); audit.record("gui.login_failed"); raise HTTPException(401, "Wrong password")
    t = auth.new_session(); audit.record("gui.login")
    r = JSONResponse({"ok": True}); r.set_cookie("argus_session", t, httponly=True, samesite="strict", max_age=8 * 3600, path="/"); return r

@app.post("/api/logout")
async def logout(request: Request):
    need(request); auth.SESSIONS.pop(request.cookies.get("argus_session"), None)
    r = JSONResponse({"ok": True}); r.delete_cookie("argus_session"); return r

def need(request):
    c = request.cookies.get("argus_session")
    if not auth.valid(c) or not secrets.compare_digest(request.headers.get("x-argus-token", ""), c): raise HTTPException(401, "Please log in again.")

async def call(fn, *a):
    try: return await run_in_threadpool(fn, *a)
    except PermissionError as e: raise HTTPException(403, str(e))
    except (OSError, ValueError, KeyError, RuntimeError) as e: raise HTTPException(400, str(e))

@app.post("/api/mail/analyze")
async def mail_analyze(request: Request):
    need(request); raw = await request.body()
    if not raw.strip() or len(raw) > MAX_BYTES: raise HTTPException(400, "Paste headers or a message (max 5 MB).")
    return (await call(analyze, raw, request.query_params.get("live") == "1")).to_dict()

@app.post("/api/hash/identify")
async def hash_identify(request: Request):
    need(request); return {"possible_types": H.identify((await request.json()).get("hash", ""))}

@app.post("/api/hash/file")
async def hash_file(request: Request):
    need(request); raw = await request.body()
    if len(raw) > 100_000_000: raise HTTPException(400, "File too large for the GUI (100 MB). Use the CLI.")
    return {"size": len(raw), **{a: hashlib.new(a, raw).hexdigest() for a in ("sha256", "sha512", "sha3_256")}}

@app.post("/api/hash/verify")
async def hash_verify(request: Request):
    need(request); b = await request.json()
    def go():
        r = H.verify(b["dir"], json.load(open(b["baseline"]))); audit.record("hash.verify", dir=b["dir"]); return r
    return await call(go)

@app.post("/api/uptime/check")
async def uptime(request: Request):
    need(request); return (await call(check, (await request.json())["url"])).to_dict()

@app.post("/api/net/scan")
async def net(request: Request):
    need(request); b = await request.json()
    return (await call(scan, b["host"], b.get("ports", "top"))).to_dict()

@app.post("/api/secrets/scan")
async def secrets_api(request: Request):
    need(request); return (await call(secrets_scan, (await request.json())["path"])).to_dict()

RUN = {}
def _runners():
    if not RUN:
        from argus.eyes.web import scan as w; from argus.eyes.cert import check as c, inventory as i
        from argus.eyes.logs import analyze as l; from argus.eyes.config import audit_file as f; from argus.eyes.jwt import inspect as j
        from argus.eyes.domain import posture as dp, typosquat as dt; from argus.eyes.sshkeys import audit_file as sk
        RUN.update(domain_posture=dp, domain_typosquat=dt, sshkeys=sk, web=w, cert=c, cert_inventory=i, logs=l, config=f, jwt=j)
    return RUN

@app.post("/api/run")
async def run_eye(request: Request):
    need(request); b = await request.json(); fn = _runners().get(b.get("eye"))
    if not fn: raise HTTPException(400, "Unknown tool")
    return (await call(fn, *b.get("args", []))).to_dict()

@app.post("/api/targets")
async def targets_add(request: Request):
    need(request); b = await request.json()
    if not b.get("confirm"): raise HTTPException(400, "Tick the box to confirm you own this target or have written permission.")
    scope.add(b["host"]); return {"authorized": scope.targets()}

@app.post("/api/targets/list")
async def targets_list(request: Request):
    need(request); return {"authorized": scope.targets()}

def run(port=8787, reset=False):
    import getpass, uvicorn
    while reset or not auth.has_password():
        try:
            p1 = getpass.getpass("Choose a password for the Argus web GUI (10+ characters): ")
            if p1 != getpass.getpass("Repeat it: "): print("Passwords differ."); continue
            auth.set_password(p1); break
        except ValueError as e: print(e)
    print(f"\nArgus is running at http://127.0.0.1:{port}/  (local only; log in with your GUI password)\n")
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Argus</title>
<style>
:root{--bg:#10161d;--panel:#18212b;--line:#2a3745;--ink:#e6ebf0;--mute:#8fa1b3;--iris:#8ab4ff;
--high:#ff7b72;--medium:#e3b341;--low:#7ee0a1;--info:#8fa1b3;color-scheme:dark}
@media(prefers-color-scheme:light){:root{--bg:#f3f5f8;--panel:#fff;--line:#d5dce4;--ink:#17202a;--mute:#5a6b7c;--iris:#2f5fd0;--high:#c4352b;--medium:#9a6a00;--low:#1a7f45;--info:#5a6b7c;color-scheme:light}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 "Segoe UI",system-ui,sans-serif}
header{padding:24px 32px 0}h1{margin:0;font:600 28px Georgia,serif}p.t{margin:4px 0 0;color:var(--mute)}
nav{display:flex;gap:6px;flex-wrap:wrap;padding:16px 32px 0}nav button{background:none;color:var(--mute);border:1px solid var(--line);margin:0}
nav button.on{background:var(--iris);color:#0b1220;border-color:var(--iris)}
main{display:grid;grid-template-columns:minmax(280px,1fr) minmax(320px,1.4fr);gap:24px;padding:20px 32px 40px}
@media(max-width:820px){main{grid-template-columns:1fr;padding:16px}nav,header{padding-left:16px;padding-right:16px}}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px;margin-bottom:16px}
h2{margin:0 0 10px;font-size:16px}label{display:block;color:var(--mute);margin:8px 0 2px;font-size:13px}
input[type=text],textarea{width:100%;background:var(--bg);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:8px;font:13px ui-monospace,Consolas,monospace}
textarea{height:260px;resize:vertical}
button{margin-top:10px;background:var(--iris);color:#0b1220;border:0;border-radius:6px;padding:9px 18px;font-weight:600;cursor:pointer}
button:focus-visible,input:focus-visible,textarea:focus-visible{outline:2px solid var(--iris);outline-offset:2px}
.verdict{font:600 26px Georgia,serif}.score{color:var(--mute)}
dl{display:grid;grid-template-columns:130px 1fr;gap:4px 12px;margin:14px 0}dt{color:var(--mute)}dd{margin:0;word-break:break-all}
.f{border-left:3px solid var(--info);padding:6px 10px;margin:8px 0;background:var(--bg);border-radius:0 6px 6px 0}
.f.high{border-color:var(--high)}.f.medium{border-color:var(--medium)}.f.low{border-color:var(--low)}
.f small{display:block;color:var(--mute)}.err{color:var(--high)}li{word-break:break-all}
</style></head><body>
<header><h1>Argus</h1><p class="t">A hundred eyes on everything you own. Runs locally; never opens links from emails.</p></header>
<nav id="nav"></nav><main><section id="forms"></section><section class="panel" id="out"><h2>Result</h2><p class="score">Run a tool to see results here.</p></section></main>
<script>
const T="__TOKEN__",$=id=>document.getElementById(id);
const el=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e};
async function api(p,b,raw){const r=await fetch(p,{method:"POST",headers:{"x-argus-token":T,"content-type":raw?"application/octet-stream":"application/json"},body:raw?b:JSON.stringify(b)});
 const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.detail||r.statusText);return j}
const TABS={
 mail:{t:"Mail Eye",a:[{n:"Analyze an email",f:[["src","Paste headers or full source","area"],["live","Live DNS checks: SPF, DKIM, DMARC (needs dnspython)","check"]],go:v=>api(v.live?"/api/mail/analyze?live=1":"/api/mail/analyze",v.src,1)}]},
 hash:{t:"Hash Eye",a:[
  {n:"Identify a hash",f:[["h","Hash string"]],go:v=>api("/api/hash/identify",{hash:v.h})},
  {n:"Hash a file",f:[["file","Choose a file (max 100 MB)","file"]],go:async v=>api("/api/hash/file",await v.file.arrayBuffer(),1)},
  {n:"Verify a folder against a baseline",f:[["dir","Folder path"],["b","Baseline JSON path (from argus hash baseline)"]],go:v=>api("/api/hash/verify",{dir:v.dir,baseline:v.b})}]},
 uptime:{t:"Uptime Eye",a:[{n:"Check a site you own",f:[["url","https://yourdomain.com"]],go:v=>api("/api/uptime/check",{url:v.url})}]},
 net:{t:"Net Eye",a:[{n:"Scan ports (TCP connect, detection only)",f:[["host","Host (must be authorized first)"],["ports","Ports: top, 1-1024, or 22,80,443"]],go:v=>api("/api/net/scan",{host:v.host,ports:v.ports||"top"})}]},
 domain:{t:"Domain Eye",a:[{n:"Email and DNS security posture (needs dnspython)",f:[["d","yourdomain.com"]],go:v=>api("/api/run",{eye:"domain_posture",args:[v.d]})},{n:"Find lookalike domains",f:[["d","yourdomain.com"]],go:v=>api("/api/run",{eye:"domain_typosquat",args:[v.d]})}]},
 sshkeys:{t:"SSH Keys",a:[{n:"Audit an authorized_keys file",f:[["p","File path"]],go:v=>api("/api/run",{eye:"sshkeys",args:[v.p]})}]},
 web:{t:"Web Eye",a:[{n:"Audit a site you own",f:[["u","https://yourdomain.com"]],go:v=>api("/api/run",{eye:"web",args:[v.u]})}]},
 cert:{t:"Cert Eye",a:[{n:"Inspect a certificate",f:[["h","Host (authorized)"]],go:v=>api("/api/run",{eye:"cert",args:[v.h]})},{n:"Inventory of all authorized targets",f:[],go:()=>api("/api/run",{eye:"cert_inventory",args:[]})}]},
 logs:{t:"Log Eye",a:[{n:"Analyze an SSH or web access log",f:[["p","Log file path"]],go:v=>api("/api/run",{eye:"logs",args:[v.p]})}]},
 config:{t:"Config Eye",a:[{n:"Audit sshd_config or nginx.conf",f:[["p","Config file path"]],go:v=>api("/api/run",{eye:"config",args:[v.p]})}]},
 jwt:{t:"JWT Eye",a:[{n:"Inspect a token (signature not verified)",f:[["t","Paste token","area"]],go:v=>api("/api/run",{eye:"jwt",args:[v.t]})}]},
 secrets:{t:"Secret Eye",a:[{n:"Scan a folder for leaked secrets (values are redacted)",f:[["path","Folder path"]],go:v=>api("/api/secrets/scan",{path:v.path})}]},
 scope:{t:"Scope Guard",a:[{n:"Authorize a target",f:[["host","Domain or IP you own"],["ok","I own this or have written permission","check"]],go:v=>api("/api/targets",{host:v.host,confirm:v.ok})},{n:"List authorized targets",f:[],go:()=>api("/api/targets/list",{})}]}};
function line(x){return x&&typeof x==="object"?Object.values(x).filter(v=>v!==null&&v!=="").map(v=>Array.isArray(v)?v.join(","):v).join("  ·  "):String(x)}
function kv(o){const dl=el("dl");for(const[k,v]of Object.entries(o)){dl.append(el("dt",0,k.replace(/_/g," ")),el("dd",0,Array.isArray(v)?(v.length?v.map(line).join("; "):"none"):typeof v==="object"&&v?line(v):String(v??"-")))}return dl}
function show(d){const o=$("out");o.replaceChildren(el("h2",0,"Result"));
 if(d.findings){o.append(el("div","verdict",d.verdict[0].toUpperCase()+d.verdict.slice(1)),el("div","score","Risk score "+d.score+" of 100"),kv(d.summary));
  if(d.data.authentication&&Object.keys(d.data.authentication).length)o.append(kv({authentication:Object.entries(d.data.authentication).map(([k,v])=>k+"="+v).join(", ")}));
  o.append(el("h2",0,"Findings"));if(!d.findings.length)o.append(el("p","score","No issues found."));
  d.findings.forEach(f=>{const x=el("div","f "+f.severity,f.title);x.append(el("small",0,f.detail));o.append(x)});
  for(const[k,v]of Object.entries(d.data)){if(!Array.isArray(v)||!v.length)continue;o.append(el("h2",0,k.replace(/_/g," ")));const u=el("ol");v.forEach(i=>u.append(el("li",0,line(i))));o.append(u)}}
 else o.append(kv(d))}
function tab(k){document.querySelectorAll("nav button").forEach(b=>b.classList.toggle("on",b.dataset.k===k));const F=$("forms");F.replaceChildren();
 TABS[k].a.forEach(a=>{const p=el("div","panel");p.append(el("h2",0,a.n));const ins={};
  a.f.forEach(([id,lab,ty])=>{const l=el("label",0,lab);const i=ty==="area"?el("textarea"):el("input");
   if(!ty)i.type="text";else if(ty==="file")i.type="file";else if(ty==="check")i.type="checkbox";i.id="f_"+id;i.spellcheck=false;l.htmlFor=i.id;ins[id]=i;p.append(l,i)});
  const b=el("button",0,"Run"),e=el("span","err");b.onclick=async()=>{e.textContent="";const v={};for(const[id,i]of Object.entries(ins))v[id]=i.type==="file"?i.files[0]:i.type==="checkbox"?i.checked:i.value;
   try{if(ins.file&&!v.file)throw new Error("Choose a file first");b.disabled=true;show(await a.go(v))}catch(x){e.textContent=" "+x.message}b.disabled=false};
  p.append(b,e);F.append(p)})}
Object.entries(TABS).forEach(([k,v])=>{const b=el("button",0,v.t);b.dataset.k=k;b.onclick=()=>tab(k);$("nav").append(b)});const lo=el("button",0,"Log out");lo.onclick=async()=>{try{await api("/api/logout",{})}catch(e){}location.reload()};$("nav").append(lo);tab("mail");
</script></body></html>"""
