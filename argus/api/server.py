"""Local API + web GUI. Binds to 127.0.0.1 only; every API call needs the startup token."""
import secrets
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse
from argus.eyes.mail import analyze

TOKEN = secrets.token_urlsafe(24)
MAX_BYTES = 5_000_000
app = FastAPI(title="Argus", docs_url=None, redoc_url=None)

@app.middleware("http")
async def headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp

@app.get("/", response_class=HTMLResponse)
def index(token: str = ""):
    if not secrets.compare_digest(token, TOKEN):
        raise HTTPException(401, "Open the full URL printed in the terminal (it includes the access token).")
    return PAGE.replace("__TOKEN__", TOKEN)

@app.post("/api/mail/analyze")
async def mail_analyze(request: Request):
    if not secrets.compare_digest(request.headers.get("x-argus-token", ""), TOKEN):
        raise HTTPException(401, "Bad token")
    raw = await request.body()
    if not raw.strip() or len(raw) > MAX_BYTES:
        raise HTTPException(400, "Paste headers or a message (max 5 MB).")
    return analyze(raw).to_dict()

def run(port=8787):
    import uvicorn
    print(f"\nArgus is running. Open:\n  http://127.0.0.1:{port}/?token={TOKEN}\n")
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Argus</title>
<style>
:root{--bg:#10161d;--panel:#18212b;--line:#2a3745;--ink:#e6ebf0;--mute:#8fa1b3;--iris:#8ab4ff;
--high:#ff7b72;--medium:#e3b341;--low:#7ee0a1;--info:#8fa1b3;color-scheme:dark}
@media(prefers-color-scheme:light){:root{--bg:#f3f5f8;--panel:#fff;--line:#d5dce4;--ink:#17202a;--mute:#5a6b7c;--iris:#2f5fd0;--high:#c4352b;--medium:#9a6a00;--low:#1a7f45;--info:#5a6b7c;color-scheme:light}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 "Segoe UI",system-ui,sans-serif}
header{padding:28px 32px 8px}h1{margin:0;font:600 28px Georgia,serif}h1 span{color:var(--iris)}
header p{margin:4px 0 0;color:var(--mute)}
main{display:grid;grid-template-columns:minmax(280px,1fr) minmax(320px,1.4fr);gap:24px;padding:20px 32px 40px}
@media(max-width:820px){main{grid-template-columns:1fr;padding:16px}}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px}
h2{margin:0 0 10px;font-size:16px}textarea{width:100%;height:340px;background:var(--bg);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:10px;font:13px ui-monospace,Consolas,monospace;resize:vertical}
button{margin-top:10px;background:var(--iris);color:#0b1220;border:0;border-radius:6px;padding:9px 18px;font-weight:600;cursor:pointer}
button:focus-visible,textarea:focus-visible{outline:2px solid var(--iris);outline-offset:2px}
.verdict{font:600 26px Georgia,serif}.score{color:var(--mute)}
dl{display:grid;grid-template-columns:110px 1fr;gap:4px 12px;margin:14px 0}dt{color:var(--mute)}dd{margin:0;word-break:break-all}
.f{border-left:3px solid var(--info);padding:6px 10px;margin:8px 0;background:var(--bg);border-radius:0 6px 6px 0}
.f.high{border-color:var(--high)}.f.medium{border-color:var(--medium)}.f.low{border-color:var(--low)}
.f small{display:block;color:var(--mute)}ol{padding-left:20px}.err{color:var(--high)}
</style></head><body>
<header><h1>Argus <span>Mail Eye</span></h1><p>A hundred eyes on everything you own. Analysis runs locally and never opens links.</p></header>
<main><section class="panel"><h2>Paste email headers or the full source</h2>
<textarea id="in" aria-label="Email source" spellcheck="false"></textarea>
<button id="go">Analyze email</button> <span id="err" class="err"></span></section>
<section class="panel" id="out"><h2>Result</h2><p class="score">Paste a message and select Analyze email.</p></section></main>
<script>
const T="__TOKEN__",$=id=>document.getElementById(id);
const el=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e};
$("go").onclick=async()=>{$("err").textContent="";
 try{const r=await fetch("/api/mail/analyze",{method:"POST",headers:{"x-argus-token":T},body:$("in").value});
  if(!r.ok)throw new Error((await r.json()).detail||r.statusText);render(await r.json())}
 catch(e){$("err").textContent=e.message}};
function render(d){const o=$("out");o.replaceChildren(el("h2",0,"Result"));
 o.append(el("div","verdict",d.verdict[0].toUpperCase()+d.verdict.slice(1)),el("div","score","Risk score "+d.score+" of 100"));
 const dl=el("dl");for(const k of["from","reply_to","return_path","subject","origin_ip"]){dl.append(el("dt",0,k.replace("_"," ")),el("dd",0,d.summary[k]||"-"))}
 const a=Object.entries(d.data.authentication).map(([k,v])=>k.toUpperCase()+" "+v).join(", ")||"none recorded";
 dl.append(el("dt",0,"auth"),el("dd",0,a));o.append(dl,el("h2",0,"Findings"));
 if(!d.findings.length)o.append(el("p","score","No issues found."));
 d.findings.forEach(f=>{const x=el("div","f "+f.severity,f.title);x.append(el("small",0,f.detail));o.append(x)});
 o.append(el("h2",0,"Route, oldest hop first"));const ol=el("ol");
 d.data.route.forEach(h=>ol.append(el("li",0,(h.from||"?")+" to "+(h.by||"?")+" "+h.ips.join(" ")+(h.delay_s!=null?"  (+"+h.delay_s+"s)":""))));
 o.append(ol);
 if(d.data.urls.length){o.append(el("h2",0,"Links (defanged)"));const u=el("ul");d.data.urls.forEach(x=>u.append(el("li",0,x)));o.append(u)}}
</script></body></html>"""
