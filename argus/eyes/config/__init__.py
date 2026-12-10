"""Config Eye: audit sshd_config and nginx configs against hardening baselines."""
import re
from argus.core import audit as _audit
from argus.core.result import Finding, Result
def _int(v, d):
    try: return int(re.match(r"\d+", v).group())
    except Exception: return d
def _sshd(text):
    cfg = {}
    for line in text.splitlines():
        p = line.split(None, 1)
        if len(p) == 2 and not p[0].startswith("#"): cfg.setdefault(p[0].lower(), p[1].strip().lower())   # first value wins in sshd
    g = lambda k, d: cfg.get(k, d)
    R = [(g("permitrootlogin", "prohibit-password") == "yes", "high", "Root login over SSH is allowed", 25),
         (g("passwordauthentication", "yes") == "yes", "medium", "Password authentication enabled (prefer keys)", 15),
         (g("permitemptypasswords", "no") == "yes", "high", "Empty passwords allowed", 30),
         (g("pubkeyauthentication", "yes") == "no", "medium", "Public-key authentication disabled", 10),
         (g("permituserenvironment", "no") == "yes", "medium", "PermitUserEnvironment enabled", 10),
         (g("x11forwarding", "no") == "yes", "low", "X11 forwarding enabled", 5),
         (_int(g("maxauthtries", "6"), 6) > 4, "low", "MaxAuthTries above 4", 5),
         (_int(g("logingracetime", "120"), 120) > 60, "low", "LoginGraceTime above 60 seconds", 3),
         ("1" in g("protocol", "2").split(","), "high", "SSH protocol 1 enabled", 30),
         (bool(re.search(r"cbc|3des|arcfour|blowfish", g("ciphers", ""))), "medium", "Weak ciphers configured", 10),
         (bool(re.search(r"md5|-96", g("macs", ""))), "medium", "Weak MACs configured", 10)]
    return [Finding(s, t, "", p) for bad, s, t, p in R if bad]
def _nginx(text):
    t = re.sub(r"#.*", "", text); F = []
    if not re.search(r"server_tokens\s+off", t): F.append(Finding("low", "server_tokens not set to off", "Leaks nginx version.", 4))
    for d in re.findall(r"ssl_protocols([^;]*);", t):
        if re.search(r"SSLv\d|TLSv1(?![.\d])|TLSv1\.1", d): F.append(Finding("high", "Obsolete TLS/SSL protocols enabled", d.strip(), 20))
    if re.search(r"autoindex\s+on", t): F.append(Finding("medium", "Directory listing (autoindex) enabled", "", 10))
    if "ssl" in t and "Strict-Transport-Security" not in t: F.append(Finding("low", "No HSTS header configured", "", 5))
    return F
def audit_file(path) -> Result:
    text = open(path, errors="replace").read(); _audit.record("config.audit", file=path)
    kind = "nginx" if re.search(r"\b(server|http)\s*\{", text) else "sshd"
    r = Result(eye="config", findings=_nginx(text) if kind == "nginx" else _sshd(text))
    r.summary = {"file": path, "detected": kind}; return r.finish()
