"""Cert Eye: certificate inspection and inventory across your authorized targets."""
import socket, ssl
from datetime import datetime, timezone
from argus.core import scope, audit
from argus.core.result import Finding, Result
def check(host, port=443) -> Result:
    scope.require(host); audit.record("cert.check", host=host)
    r, F = Result(eye="cert"), []
    try:
        with socket.create_connection((host, port), timeout=10) as s, ssl.create_default_context().wrap_socket(s, server_hostname=host) as ss:
            c = ss.getpeercert(); ver, cipher = ss.version(), ss.cipher()[0]
        exp = datetime.fromtimestamp(ssl.cert_time_to_seconds(c["notAfter"]), timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
        flat = lambda t: {k: v for rdn in t for k, v in rdn}
        r.summary = {"host": host, "issuer": flat(c["issuer"]).get("organizationName", "?"), "subject": flat(c["subject"]).get("commonName", "?"),
                     "expires": exp.date().isoformat(), "days_left": days, "tls": ver, "cipher": cipher}
        r.data = {"names": [v for k, v in c.get("subjectAltName", ()) if k == "DNS"]}
        if days < 0: F.append(Finding("high", "Certificate expired", "", 50))
        elif days < 14: F.append(Finding("high", "Expires in under 14 days", f"{days} days", 30))
        elif days < 30: F.append(Finding("medium", "Expires in under 30 days", f"{days} days", 10))
        if flat(c["issuer"]) == flat(c["subject"]): F.append(Finding("high", "Self-signed certificate", "", 30))
    except ssl.SSLCertVerificationError as e:
        F.append(Finding("high", "Certificate verification failed", e.verify_message, 50)); r.summary = {"host": host}
    except OSError as e:
        F.append(Finding("medium", "Could not connect", str(e), 20)); r.summary = {"host": host}
    r.findings = F; return r.finish()
def inventory() -> Result:
    r = Result(eye="cert"); rows = []
    for t in scope.targets():
        c = check(t); s = c.summary
        rows.append({"host": t, "days_left": s.get("days_left", "?"), "issuer": s.get("issuer", "?"), "status": c.verdict})
        r.findings += [Finding(f.severity, f"{t}: {f.title}", f.detail, f.points) for f in c.findings]
    r.summary = {"hosts": len(rows)}; r.data = {"certificates": sorted(rows, key=lambda x: (x["days_left"] == "?", x["days_left"]))}
    return r.finish()
