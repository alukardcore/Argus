"""Mail Eye: passive, offline email header analysis. Never fetches or renders anything."""
import email, ipaddress, re
from email import policy
from email.utils import parseaddr, parsedate_to_datetime, getaddresses
from argus.core.result import Finding, Result

IP4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
AUTH = re.compile(r"\b(spf|dkim|dmarc|arc)\s*=\s*(\w+)", re.I)

def _domain(addr):
    a = parseaddr(addr or "")[1]
    return a.rsplit("@", 1)[1].lower().strip(">") if "@" in a else ""

def _hops(msg):
    hops = []
    for raw in msg.get_all("Received", []):
        raw = " ".join(str(raw).split())
        head, _, date = raw.rpartition(";")
        m_from = re.search(r"\bfrom\s+(\S+)", head, re.I)
        m_by = re.search(r"\bby\s+(\S+)", head, re.I)
        ips = IP4.findall(head)
        ts = None
        try:
            ts = parsedate_to_datetime(date.strip())
        except Exception:
            pass
        hops.append({"from": m_from.group(1) if m_from else "", "by": m_by.group(1) if m_by else "",
                     "ips": ips, "time": ts})
    hops.reverse()  # oldest first
    for i, h in enumerate(hops):
        h["delay_s"] = None
        if i and h["time"] and hops[i-1]["time"]:
            h["delay_s"] = int((h["time"] - hops[i-1]["time"]).total_seconds())
    return hops

def _is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False

def analyze(raw: bytes, live: bool = False) -> Result:
    msg = email.message_from_bytes(raw, policy=policy.default)
    r, F = Result(eye="mail"), []
    add = lambda *a, **k: F.append(Finding(*a, **k))

    hdr = lambda n: str(msg.get(n, "") or "")
    from_h, rp, reply = hdr("From"), hdr("Return-Path"), hdr("Reply-To")
    fd, rpd, rtd = _domain(from_h), _domain(rp), _domain(reply)
    name, addr = parseaddr(from_h)

    # --- authentication results (as claimed by the receiving server) ---
    auth = {}
    for h in msg.get_all("Authentication-Results", []):
        for k, v in AUTH.findall(str(h)):
            auth.setdefault(k.lower(), v.lower())
    for k in ("spf", "dkim", "dmarc"):
        v = auth.get(k)
        if v is None:
            add("low", f"No {k.upper()} result in headers", "The receiving server did not record a verdict.", 5)
        elif v != "pass":
            add("high" if k == "dmarc" or v in ("fail", "softfail") else "medium",
                f"{k.upper()} {v}", "Sender authentication did not pass.", 20 if k != "dmarc" else 25)

    # --- identity mismatches ---
    if fd and rpd and fd != rpd and not (fd.endswith("." + rpd) or rpd.endswith("." + fd)):
        add("medium", "From and Return-Path domains differ", f"{fd} vs {rpd}", 15)
    if fd and rtd and fd != rtd:
        add("medium", "Reply-To domain differs from From", f"Replies go to {rtd}, not {fd}.", 15)
    m = re.search(r"[\w.+-]+@[\w-]+(\.[\w-]+)+", name or "")
    if m and m.group(0).lower() != addr.lower():
        add("high", "Display name contains a different email address", f'"{name}" vs <{addr}>', 25)
    if fd.startswith("xn--") or ".xn--" in fd or not fd.isascii():
        add("high", "Sender domain uses punycode or non-ASCII characters", f"{fd} (possible lookalike domain)", 25)
    mid = hdr("Message-ID")
    if not mid:
        add("medium", "Missing Message-ID", "Legitimate mail servers nearly always add one.", 10)
    else:
        mdom = mid.strip("<> ").rpartition("@")[2].lower()
        root = ".".join(fd.split(".")[-2:])
        if fd and mdom and not mdom.endswith(root):
            add("low", "Message-ID domain unrelated to From domain", f"{mid} vs {fd}", 5)

    # --- route ---
    hops = _hops(msg)
    if not hops:
        add("medium", "No Received headers", "Headers may be stripped or forged.", 15)
    for i, h in enumerate(hops):
        if h["delay_s"] is not None and h["delay_s"] < -60:
            add("medium", f"Hop {i+1} timestamp earlier than previous hop", f"{h['delay_s']}s: clock skew or forged header.", 10)
        if h["delay_s"] is not None and h["delay_s"] > 3600:
            add("info", f"Large delay at hop {i+1}", f"{h['delay_s']//60} minutes.", 0)
    origin = next((ip for h in hops for ip in h["ips"] if _is_public(ip)), None)
    if origin is None and hops:
        add("info", "No public originating IP found", "Message may have originated inside a private network.", 0)

    try:
        d = parsedate_to_datetime(hdr("Date"))
        if hops and hops[-1]["time"] and abs((hops[-1]["time"] - d).total_seconds()) > 86400:
            add("low", "Date header far from delivery time", str(d), 5)
    except Exception:
        add("low", "Missing or unparseable Date header", "", 5)

    # --- links in plain/html body (defanged, never visited) ---
    body = msg.get_body(preferencelist=("html", "plain"))
    urls = []
    if body is not None:
        try:
            text = body.get_content()
            urls = sorted(set(re.findall(r"https?://[^\s\"'<>)]+", text)))[:50]
            for a in re.finditer(r"<a\s[^>]*href=[\"'](https?://[^\"']+)[\"'][^>]*>\s*(https?://[^<\s]+)", text, re.I):
                if _domain("a@" + a.group(1).split("/")[2]) != _domain("a@" + a.group(2).split("/")[2]):
                    add("high", "Link text shows a different domain than its target", f"{a.group(2)} -> {a.group(1)}", 25)
        except Exception:
            pass
    atts = [p.get_filename() for p in msg.iter_attachments() if p.get_filename()]
    for fn in atts:
        if re.search(r"\.(exe|scr|js|vbs|bat|cmd|iso|lnk|docm|xlsm)$", fn, re.I):
            add("high", "Risky attachment type", fn, 25)

    ld = {}
    if live:
        from .live import live_checks
        lf, ld = live_checks(raw, origin, fd, rpd); F.extend(lf)
    defang = lambda u: u.replace("http", "hxxp").replace(".", "[.]")
    r.summary = {"from": from_h, "to": hdr("To"), "subject": hdr("Subject"), "date": hdr("Date"),
                 "return_path": rp, "reply_to": reply, "message_id": mid, "origin_ip": origin}
    r.data = {"authentication": auth, "attachments": atts, "urls": [defang(u) for u in urls],
              "route": [{**h, "time": h["time"].isoformat() if h["time"] else None} for h in hops]}
    if live: r.data['live'] = ld
    r.findings = F
    return r.finish()
