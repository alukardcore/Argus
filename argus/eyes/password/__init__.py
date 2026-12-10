"""Password Eye: strength estimate, secure generator, optional breach check (k-anonymity: only 5 hash chars leave your machine)."""
import hashlib, math, os, re, secrets, string, urllib.request
try: from zxcvbn import zxcvbn as _zx
except ImportError: _zx = None
from argus.core.result import Finding, Result
COMMON = {"password", "123456", "12345678", "qwerty", "abc123", "letmein", "admin", "welcome", "iloveyou", "monkey", "dragon", "football",
          "password1", "123456789", "111111", "sunshine", "master", "login", "princess", "qwerty123", "passw0rd", "1q2w3e4r", "trustno1", "000000"}
WORDS = set("password welcome summer winter spring autumn fall monday tuesday friday sunday january february march april june july august september october november december admin login master secret dragon shadow monkey football baseball soccer hockey sunshine princess iloveyou freedom whatever letmein trustno hello charlie michael jessica daniel ashley jordan thomas hunter ranger buster batman superman flower love lover family people computer internet windows server system qwerty azerty google apple orange banana cheese coffee pepper cookie mustang yankees tigger killer test guest user root".split())
LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "l", "0": "o", "$": "s", "5": "s", "7": "t", "!": "i", "|": "l"})
def _dict_findings(pw):
    base = re.sub(r"[^a-z]", "", pw.lower().translate(LEET))
    if base in WORDS: return [Finding("high", "A common word with digits or symbol substitutions", "Attackers try these first.", 40)]
    if any(w in base for w in WORDS if len(w) >= 5): return [Finding("medium", "Contains a common word", "", 25)]
    return []
def breach_count(pw):
    h = hashlib.sha1(pw.encode()).hexdigest().upper(); pre, suf = h[:5], h[5:]
    req = urllib.request.Request(f"{os.environ.get('ARGUS_HIBP_URL', 'https://api.pwnedpasswords.com')}/range/{pre}", headers={"Add-Padding": "true", "User-Agent": "Argus"})
    for line in urllib.request.urlopen(req, timeout=10).read().decode().splitlines():
        s, _, n = line.partition(":")
        if s == suf: return int(n)
    return 0
def _zx_result(pw, breach):
    z = _zx(pw[:72]); F = [Finding("high" if z["score"] < 2 else "medium", z["feedback"]["warning"] or "Guessable pattern", "; ".join(z["feedback"]["suggestions"]), 0)] if z["score"] < 3 else []
    F.append(Finding("info", "Estimated offline cracking time (slow hash)", z["crack_times_display"]["offline_slow_hashing_1e4_per_second"], 0)) if z["score"] < 4 else None
    return F, round(math.log2(max(z["guesses"], 2))), {0: 70, 1: 45, 2: 25, 3: 10, 4: 0}[z["score"]]
def strength(pw, breach=False) -> Result:
    if _zx:
        F, bits, base = _zx_result(pw, breach)
        if len(pw) < 12: F.append(Finding("medium", "Shorter than 12 characters", "", 15))
        return _finish(pw, F, bits, breach, base)
    pool = sum(n for rx, n in ((r"[a-z]", 26), (r"[A-Z]", 26), (r"\d", 10), (r"[^\w\s]", 33)) if re.search(rx, pw))
    bits = round(len(pw) * math.log2(pool)) if pool else 0
    F = _dict_findings(pw)
    if pw.lower() in COMMON: F.append(Finding("high", "Extremely common password", "", 60))
    if len(pw) < 12: F.append(Finding("medium", "Shorter than 12 characters", "", 20))
    if re.search(r"(.)\1{2,}", pw): F.append(Finding("low", "Repeated characters", "", 10))
    if re.search(r"(?i)abc|bcd|cde|123|234|345|456|567|678|789|qwe|asd|zxc", pw): F.append(Finding("low", "Keyboard or alphabet sequence", "", 10))
    if re.search(r"(19|20)\d\d", pw): F.append(Finding("low", "Contains a year", "", 5))
    if bits < 50: F.append(Finding("medium", "Low estimated entropy", f"{bits} bits", 20))
    return _finish(pw, F, bits, breach, 0)
def _finish(pw, F, bits, breach, base):
    n = None
    if breach:
        try:
            n = breach_count(pw)
            if n: F.append(Finding("high", "Found in known data breaches", f"{n} times. Never use it again.", 60))
        except Exception as e: F.append(Finding("info", "Breach lookup failed", type(e).__name__, 0))
    r = Result(eye="password", findings=F).finish(); r.score = min(100, r.score + base)
    r.verdict = "very weak" if r.score >= 60 else "weak" if r.score >= 30 else "fair" if r.score >= 10 else "strong"
    r.summary = {"length": len(pw), "estimated_entropy_bits": bits, "breach_count": n}; return r
def generate(length=20):
    sets = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*()-_=+[]{}"]
    while True:
        pw = "".join(secrets.choice("".join(sets)) for _ in range(max(length, 12)))
        if all(any(c in s for c in pw) for s in sets): return pw
