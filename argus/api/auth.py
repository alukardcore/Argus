"""GUI authentication: scrypt-hashed password, server-side sessions, login throttling."""
import hashlib, hmac, json, os, secrets, time
from argus.core.store import home
SESSIONS, FAILS = {}, {}
def _f(): return home() / "gui.json"
def _h(pw, salt): return hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
def has_password(): return _f().exists()
def set_password(pw):
    if len(pw) < 10: raise ValueError("Password must be at least 10 characters")
    salt = os.urandom(16); _f().write_text(json.dumps({"salt": salt.hex(), "hash": _h(pw, salt).hex()}))
    try: os.chmod(_f(), 0o600)
    except OSError: pass
    SESSIONS.clear()
def check_password(pw):
    d = json.loads(_f().read_text()); return hmac.compare_digest(_h(pw, bytes.fromhex(d["salt"])).hex(), d["hash"])
def new_session(): t = secrets.token_urlsafe(32); SESSIONS[t] = time.time() + 8 * 3600; return t
def valid(t):
    if t and SESSIONS.get(t, 0) > time.time(): return True
    SESSIONS.pop(t, None); return False
def throttled(ip):
    now = time.time(); FAILS[ip] = [x for x in FAILS.get(ip, []) if now - x < 60]; return len(FAILS[ip]) >= 5
def fail(ip): FAILS.setdefault(ip, []).append(time.time())
