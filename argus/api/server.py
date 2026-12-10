"""Local API + web GUI. Binds to 127.0.0.1 only; password login, session cookie (HttpOnly, SameSite=Strict) plus per-session header token on every API call."""
import secrets, hashlib, json
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from pathlib import Path
from argus.api import auth
from fastapi.concurrency import run_in_threadpool
from argus.eyes.mail import analyze
from argus.eyes import hash as H
from argus.eyes.uptime import check
from argus.eyes.net import scan
from argus.eyes.secrets import scan as secrets_scan
from argus.core import scope, audit

MAX_BYTES = 5_000_000
HERE = Path(__file__).parent
PAGE = (HERE / "index.html").read_text(encoding="utf-8")
LOGIN = (HERE / "login.html").read_text(encoding="utf-8")
app = FastAPI(title="Argus", docs_url=None, redoc_url=None)

@app.middleware("http")
async def headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp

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
