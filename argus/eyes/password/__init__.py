"""Password Eye: strength estimate, secure generator, optional breach check (k-anonymity: only 5 hash chars leave your machine)."""
import hashlib, math, re, secrets, string, urllib.request
from argus.core.result import Finding, Result
COMMON = {"password", "123456", "12345678", "qwerty", "abc123", "letmein", "admin", "welcome", "iloveyou", "monkey", "dragon", "football",
          "password1", "123456789", "111111", "sunshine", "master", "login", "princess", "qwerty123", "passw0rd", "1q2w3e4r", "trustno1", "000000"}
def breach_count(pw):
    h = hashlib.sha1(pw.encode()).hexdigest().upper(); pre, suf = h[:5], h[5:]
    req = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{pre}", headers={"Add-Padding": "true", "User-Agent": "Argus"})
    for line in urllib.request.urlopen(req, timeout=10).read().decode().splitlines():
        s, _, n = line.partition(":")
        if s == suf: return int(n)
    return 0
def strength(pw, breach=False) -> Result:
    pool = sum(n for rx, n in ((r"[a-z]", 26), (r"[A-Z]", 26), (r"\d", 10), (r"[^\w\s]", 33)) if re.search(rx, pw))
    bits = round(len(pw) * math.log2(pool)) if pool else 0
    F = []
    if pw.lower() in COMMON: F.append(Finding("high", "Extremely common password", "", 60))
    if len(pw) < 12: F.append(Finding("medium", "Shorter than 12 characters", "", 20))
    if re.search(r"(.)\1{2,}", pw): F.append(Finding("low", "Repeated characters", "", 10))
    if re.search(r"(?i)abc|bcd|cde|123|234|345|456|567|678|789|qwe|asd|zxc", pw): F.append(Finding("low", "Keyboard or alphabet sequence", "", 10))
    if re.search(r"(19|20)\d\d", pw): F.append(Finding("low", "Contains a year", "", 5))
    if bits < 50: F.append(Finding("medium", "Low estimated entropy", f"{bits} bits", 20))
    n = None
    if breach:
        try:
            n = breach_count(pw)
            if n: F.append(Finding("high", "Found in known data breaches", f"{n} times. Never use it again.", 60))
        except Exception as e: F.append(Finding("info", "Breach lookup failed", type(e).__name__, 0))
    r = Result(eye="password", findings=F).finish()
    r.verdict = "very weak" if r.score >= 60 else "weak" if r.score >= 30 else "fair" if r.score >= 10 else "strong"
    r.summary = {"length": len(pw), "estimated_entropy_bits": bits, "breach_count": n}; return r
def generate(length=20):
    sets = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*()-_=+[]{}"]
    while True:
        pw = "".join(secrets.choice("".join(sets)) for _ in range(max(length, 12)))
        if all(any(c in s for c in pw) for s in sets): return pw
