"""Domain Eye: email/DNS security posture (SPF, DMARC, DKIM, MTA-STS, CAA, DNSSEC) and lookalike-domain discovery. Passive DNS only."""
import re, socket
from concurrent.futures import ThreadPoolExecutor
from argus.core.dns import resolve
from argus.core.result import Finding, Result
SELECTORS = ("default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2", "smtp", "mandrill")
def _spf_lookups(domain, seen=None, depth=0):
    seen = seen if seen is not None else set()
    if domain in seen or depth > 10: return 0
    seen.add(domain); n = 0
    for t in resolve(domain, "TXT"):
        if t.lower().startswith("v=spf1"):
            for term in t.lower().split()[1:]:
                term = term.lstrip("+-~?")
                if re.match(r"(a|mx|ptr|exists)\b", term): n += 1
                elif term.startswith("include:"): n += 1 + _spf_lookups(term[8:], seen, depth + 1)
                elif term.startswith("redirect="): n += 1 + _spf_lookups(term[9:], seen, depth + 1)
    return n
def posture(domain) -> Result:
    d = domain.lower().strip(".")
    F, spfs = [], [t for t in resolve(d, "TXT") if t.lower().startswith("v=spf1")]
    if not spfs: F.append(Finding("high", "No SPF record", "Anyone can send mail claiming to be this domain.", 25))
    elif len(spfs) > 1: F.append(Finding("medium", "Multiple SPF records", "Invalid: receivers will reject all of them.", 20))
    else:
        s = spfs[0].lower()
        if re.search(r"\+all\b|\s\?all\b", s): F.append(Finding("high", "SPF allows any sender", "", 30))
        elif "~all" in s: F.append(Finding("low", "SPF uses softfail (~all)", "Prefer -all once senders are confirmed.", 5))
        elif "-all" not in s and "redirect=" not in s: F.append(Finding("medium", "SPF has no 'all' mechanism", "", 10))
        n = _spf_lookups(d)
        if n > 10: F.append(Finding("high", f"SPF needs {n} DNS lookups (limit is 10)", "Receivers treat it as a permanent error.", 20))
    dm = [t for t in resolve("_dmarc." + d, "TXT") if t.lower().startswith("v=dmarc1")]
    pol = None
    if not dm: F.append(Finding("high", "No DMARC record", "Spoofed mail will not be blocked or reported.", 25))
    else:
        tags = dict(x.strip().split("=", 1) for x in dm[0].replace(" ", "").split(";") if "=" in x); pol = tags.get("p", "").lower()
        if pol == "none": F.append(Finding("medium", "DMARC policy is 'none' (monitor only)", "Move to quarantine, then reject.", 15))
        elif pol not in ("quarantine", "reject"): F.append(Finding("medium", "DMARC policy missing or invalid", "", 15))
        if "rua" not in tags: F.append(Finding("low", "DMARC has no reporting address (rua)", "", 3))
        if int(re.sub(r"\D", "", tags.get("pct", "100")) or 100) < 100: F.append(Finding("low", "DMARC pct below 100", "Policy applies to only part of your mail.", 5))
    found = [s for s in SELECTORS if resolve(f"{s}._domainkey.{d}", "TXT")]
    if not found: F.append(Finding("info", "No DKIM key at common selectors", "Your selector may be custom.", 0))
    if not [t for t in resolve("_mta-sts." + d, "TXT") if "STSv1" in t]: F.append(Finding("low", "No MTA-STS policy", "", 2))
    if not resolve(d, "CAA"): F.append(Finding("low", "No CAA record", "Any CA may issue certificates for this domain.", 3))
    if not resolve(d, "DS"): F.append(Finding("low", "DNSSEC not enabled", "", 3))
    r = Result(eye="domain", findings=F)
    r.summary = {"domain": d, "spf": bool(spfs), "dmarc_policy": pol or "none found", "dkim_selectors": ",".join(found) or "none found", "mx_records": len(resolve(d, "MX"))}
    return r.finish()
def variants(domain):
    name, _, tld = domain.lower().rpartition("."); out = set()
    for i in range(len(name)):
        out.add(name[:i] + name[i + 1:] + "." + tld)                      # omission
        out.add(name[:i] + name[i] * 2 + name[i + 1:] + "." + tld)        # repetition
        if i < len(name) - 1: out.add(name[:i] + name[i + 1] + name[i] + name[i + 2:] + "." + tld)   # transposition
        if 0 < i: out.add(name[:i] + "-" + name[i:] + "." + tld)          # hyphen
        for a, b in (("o", "0"), ("l", "1"), ("i", "1"), ("i", "l"), ("l", "i"), ("m", "rn"), ("w", "vv"), ("a", "e"), ("e", "a")):
            if name[i] == a: out.add(name[:i] + b + name[i + 1:] + "." + tld)   # look-alike characters
    for t in ("com", "net", "org", "co", "io", "info", "biz", "xyz", "online", "shop"):
        if t != tld: out.add(name + "." + t)
    return sorted(v for v in out if v != domain and not v.startswith(("-", ".")) and "-." not in v and v.count(".") == 1 and len(v.split(".")[0]) > 0)
def typosquat(domain, resolver=socket.gethostbyname, limit=400) -> Result:
    vs = variants(domain)[:limit]
    def probe(v):
        try: return v, resolver(v)
        except OSError: return None
    with ThreadPoolExecutor(20) as ex: live = [x for x in ex.map(probe, vs) if x]
    r = Result(eye="domain", findings=[Finding("medium", f"Lookalike domain resolves: {v}", f"points to {ip}", 8) for v, ip in live])
    r.summary = {"domain": domain, "variants_checked": len(vs), "resolving": len(live)}
    r.data = {"resolving_lookalikes": [{"domain": v, "ip": ip} for v, ip in live]}; return r.finish()
