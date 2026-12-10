"""Web Eye: passive audit of a site you own: cookies, disclosure, CORS, mixed content, third-party scripts, exposed files."""
import urllib.request, urllib.error
from html.parser import HTMLParser
from urllib.parse import urlparse
from argus.core import scope, audit
from argus.core.result import Finding, Result
EXPOSED = {"/.git/HEAD": lambda b: b.startswith("ref:"), "/.env": lambda b: "=" in b and "<html" not in b.lower()[:300],
 "/.DS_Store": lambda b: "Bud1" in b[:16], "/phpinfo.php": lambda b: "phpinfo()" in b,
 "/server-status": lambda b: "Apache Server Status" in b, "/backup.zip": lambda b: b.startswith("PK"),
 "/wp-config.php.bak": lambda b: "DB_PASSWORD" in b}
class _P(HTMLParser):
    def __init__(self): super().__init__(); self.scripts, self.res = [], []
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script" and a.get("src"): self.scripts.append((a["src"], bool(a.get("integrity"))))
        for k in ("src", "href"):
            if a.get(k) and tag in ("script", "img", "iframe", "link"): self.res.append(a[k])
def _get(url, limit=1_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": "Argus-WebEye/0.5"})
    try: r = urllib.request.urlopen(req, timeout=10)
    except urllib.error.HTTPError as e: r = e
    return r.status if hasattr(r, "status") else r.code, r.headers, r.read(limit).decode("utf-8", "replace")
def scan(url) -> Result:
    if "://" not in url: url = "https://" + url
    u = urlparse(url); scope.require(u.hostname); audit.record("web.scan", url=url)
    status, h, body = _get(url); F = []
    for c in h.get_all("Set-Cookie") or []:
        name, *attrs = [x.strip().lower() for x in c.split(";")]
        name = name.split("=")[0]
        if u.scheme == "https" and "secure" not in attrs: F.append(Finding("medium", f"Cookie '{name}' lacks Secure", "", 8))
        if "httponly" not in attrs: F.append(Finding("low", f"Cookie '{name}' lacks HttpOnly", "", 4))
        if not any(x.startswith("samesite") for x in attrs): F.append(Finding("low", f"Cookie '{name}' lacks SameSite", "", 3))
    srv = h.get("Server", "")
    if any(ch.isdigit() for ch in srv) and "/" in srv: F.append(Finding("low", "Server version disclosed", srv, 4))
    if h.get("X-Powered-By"): F.append(Finding("low", "X-Powered-By discloses technology", h["X-Powered-By"], 4))
    if h.get("Access-Control-Allow-Origin") == "*":
        cred = str(h.get("Access-Control-Allow-Credentials", "")).lower() == "true"
        F.append(Finding("high" if cred else "low", "CORS allows any origin" + (" with credentials" if cred else ""), "", 25 if cred else 3))
    p = _P(); p.feed(body)
    if u.scheme == "https":
        mixed = [r for r in p.res if r.startswith("http://")]
        if mixed: F.append(Finding("medium", f"Mixed content: {len(mixed)} insecure resource(s)", mixed[0], 10))
    third = [(s, i) for s, i in p.scripts if urlparse(s).hostname and urlparse(s).hostname != u.hostname]
    for s, i in third[:5]:
        if not i: F.append(Finding("low", "Third-party script without Subresource Integrity", s, 5))
    base = f"{u.scheme}://{u.netloc}"; exposed = []
    for path, ok in EXPOSED.items():
        try:
            st, _, b = _get(base + path, 4096)
            if st == 200 and ok(b): exposed.append(path); F.append(Finding("high", f"Exposed file: {path}", "Publicly readable. Remove it and rotate anything it contained.", 40))
        except Exception: pass
    r = Result(eye="web", findings=F); r.summary = {"url": url, "status": status, "third_party_scripts": len(third), "exposed_files": len(exposed)}
    r.data = {"third_party": [s for s, _ in third]}
    return r.finish()
