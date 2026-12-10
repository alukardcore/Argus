"""Mail Eye live checks (DNS): re-evaluate SPF ourselves, verify DKIM, compute DMARC alignment."""
import ipaddress, re
from argus.core.dns import resolve
from argus.core.result import Finding
def _match_a(ip, host):
    return any(r == str(ip) for r in resolve(host, "A" if ip.version == 4 else "AAAA"))
def spf_eval(ip, domain, _n=None, _depth=0):
    n = _n if _n is not None else [0]; ip = ipaddress.ip_address(ip)
    recs = [t for t in resolve(domain, "TXT") if t.lower().startswith("v=spf1")]
    if not recs: return "none"
    if len(recs) > 1 or _depth > 10: return "permerror"
    redirect = None
    for term in recs[0].split()[1:]:
        q = "+"
        if term[0] in "+-~?": q, term = term[0], term[1:]
        if term.lower().startswith("redirect="): redirect = term.split("=", 1)[1]; continue
        name = re.split(r"[:/=]", term, 1)[0].lower(); arg = term.split(":", 1)[1] if ":" in term else ""; hit = False
        if name == "all": hit = True
        elif name in ("ip4", "ip6"):
            try: hit = ip in ipaddress.ip_network(arg, strict=False)
            except ValueError: return "permerror"
        elif name in ("a", "mx", "include", "exists", "ptr"):
            n[0] += 1
            if n[0] > 10: return "permerror"
            if name == "include":
                r = spf_eval(str(ip), arg, n, _depth + 1)
                if r in ("permerror", "none"): return "permerror"
                hit = r == "pass"
            elif name == "a": hit = _match_a(ip, arg.split("/")[0] or domain)
            elif name == "mx": hit = any(_match_a(ip, m.split()[-1].rstrip(".")) for m in resolve(arg.split("/")[0] or domain, "MX"))
        if hit: return {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}[q]
    if redirect:
        n[0] += 1
        return spf_eval(str(ip), redirect, n, _depth + 1) if n[0] <= 10 else "permerror"
    return "neutral"
def _org(d): return ".".join((d or "").split(".")[-2:])
def _dkim_dns(name, timeout=5): return "".join(resolve(name.decode().rstrip("."), "TXT")).encode()
def live_checks(raw, origin, fd, rpd):
    F, data = [], {}
    dom, spf = rpd or fd, None
    if origin and dom:
        try: spf = spf_eval(origin, dom); data["spf_recomputed"] = spf
        except Exception as e: data["spf_error"] = str(e)
        if spf and spf != "pass": F.append(Finding("high" if spf == "fail" else "medium", f"SPF re-check: {spf}", f"{origin} vs {dom}", 25 if spf == "fail" else 10))
    dk = None
    try:
        import dkim; dk = bool(dkim.verify(raw, dnsfunc=_dkim_dns))
    except ImportError: data["dkim"] = "not checked (pip install argus-sec[dkim])"
    except Exception: dk = False
    if dk is not None:
        data["dkim_valid"] = dk
        if not dk: F.append(Finding("medium", "DKIM signature missing or invalid", "", 15))
    if fd:
        rec = [t for t in resolve("_dmarc." + fd, "TXT") if t.lower().startswith("v=dmarc1")]
        pol = (re.search(r"\bp=(\w+)", rec[0]).group(1).lower() if rec and re.search(r"\bp=(\w+)", rec[0]) else None)
        m = re.search(rb"DKIM-Signature:.*?[;\s]d=([^;\s]+)", raw, re.S | re.I)
        aligned = (spf == "pass" and _org(rpd) == _org(fd)) or bool(dk and m and _org(m.group(1).decode()) == _org(fd))
        data["dmarc"] = {"policy": pol or "none found", "aligned_pass": aligned}
        if not aligned:
            if pol in ("reject", "quarantine"): F.append(Finding("high", f"Fails DMARC alignment; policy '{pol}' would block it", "", 30))
            else: F.append(Finding("medium", "Fails DMARC alignment", f"policy: {pol or 'none published'}", 15))
    return F, data
