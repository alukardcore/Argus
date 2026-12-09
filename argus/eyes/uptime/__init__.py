"""Uptime Eye: one-shot HTTP/TLS health and security-header check (stdlib only)."""
import socket, ssl, time, urllib.request
from urllib.parse import urlparse
from datetime import datetime, timezone
from argus.core import scope, audit
from argus.core.result import Finding, Result
HEADERS = {"strict-transport-security": "HSTS", "content-security-policy": "CSP",
           "x-content-type-options": "nosniff", "x-frame-options": "clickjacking protection",
           "referrer-policy": "Referrer-Policy", "permissions-policy": "Permissions-Policy"}
def check(url, timeout=10) -> Result:
    if "://" not in url: url = "https://" + url
    u = urlparse(url); host = u.hostname
    scope.require(host); audit.record("uptime.check", url=url)
    r, F = Result(eye="uptime"), []
    t0 = time.time()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Argus-UptimeEye/0.2"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status, hdrs = resp.status, {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as e:
        status, hdrs = e.code, {k.lower(): v for k, v in e.headers.items()}
    except Exception as e:
        F.append(Finding("high", "Site unreachable", str(e), 60)); r.findings = F
        r.summary = {"url": url, "up": False}; return r.finish()
    ms = int((time.time() - t0) * 1000)
    if status >= 500: F.append(Finding("high", f"Server error {status}", "", 40))
    elif status >= 400: F.append(Finding("medium", f"Client error {status}", "", 15))
    if ms > 2000: F.append(Finding("low", "Slow response", f"{ms} ms", 5))
    tls = {}
    if u.scheme == "https":
        try:
            with socket.create_connection((host, u.port or 443), timeout=timeout) as s, \
                 ssl.create_default_context().wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
                exp = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
                days = (exp - datetime.now(timezone.utc)).days
                tls = {"version": ss.version(), "expires": exp.date().isoformat(), "days_left": days}
                if days < 0: F.append(Finding("high", "Certificate expired", "", 50))
                elif days < 14: F.append(Finding("high", "Certificate expires soon", f"{days} days", 30))
                elif days < 30: F.append(Finding("medium", "Certificate expires within 30 days", f"{days} days", 10))
        except ssl.SSLError as e:
            F.append(Finding("high", "TLS validation failed", str(e), 50))
        except OSError as e:
            F.append(Finding("medium", "TLS check failed", str(e), 10))
    else:
        F.append(Finding("medium", "Site is served over plain HTTP", "", 20))
    missing = [v for k, v in HEADERS.items() if k not in hdrs]
    for m in missing: F.append(Finding("low", f"Missing security header: {m}", "", 3))
    grade = "ABCDEF"[min(5, len(missing))]
    r.summary = {"url": url, "up": status < 500, "status": status, "latency_ms": ms, "header_grade": grade}
    r.data = {"tls": tls, "missing_headers": missing}; r.findings = F
    return r.finish()
