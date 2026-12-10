"""Log Eye: detect brute force, password spraying and scanning in SSH auth logs and web access logs (local files)."""
import re
from collections import defaultdict
from argus.core import audit
from argus.core.result import Finding, Result
SSH = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\d{1,3}(?:\.\d{1,3}){3})")
INV = re.compile(r"Invalid user (\S+) from (\d{1,3}(?:\.\d{1,3}){3})")
WEB = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(\S+) (\S+)[^"]*" (\d{3})')
PROBE = re.compile(r"(?i)(\.env|\.git/|wp-login|wp-admin|phpmyadmin|\.\./|/etc/passwd|xmlrpc\.php|cgi-bin)")
def analyze(path, brute=5, scan=20) -> Result:
    audit.record("logs.analyze", file=path)
    ssh, users, err, probe = defaultdict(int), defaultdict(set), defaultdict(int), defaultdict(int)
    lines = webreq = 0
    for line in open(path, errors="replace"):
        lines += 1
        m = SSH.search(line) or INV.search(line)
        if m: ssh[m.group(2)] += 1; users[m.group(2)].add(m.group(1)); continue
        w = WEB.match(line)
        if w:
            webreq += 1
            if w.group(4)[0] == "4": err[w.group(1)] += 1
            if PROBE.search(w.group(3)): probe[w.group(1)] += 1
    F, bad = [], set()
    for ip, n in ssh.items():
        if n >= brute: F.append(Finding("high", f"SSH brute force from {ip}", f"{n} failed logins", 25)); bad.add(ip)
        if len(users[ip]) >= 3: F.append(Finding("high", f"Password spraying from {ip}", f"{len(users[ip])} different usernames", 20)); bad.add(ip)
    for ip in set(err) | set(probe):
        if err[ip] >= scan or probe[ip] >= 3: F.append(Finding("medium", f"Web scanning from {ip}", f"{err[ip]} client errors, {probe[ip]} probe paths", 15)); bad.add(ip)
    ips = set(ssh) | set(err) | set(probe)
    top = sorted(ips, key=lambda i: -(ssh[i] + err[i] + probe[i]))[:10]
    r = Result(eye="logs", findings=F)
    r.summary = {"file": path, "lines": lines, "ssh_failed_logins": sum(ssh.values()), "web_requests": webreq, "suspicious_ips": len(bad)}
    r.data = {"top_sources": [{"ip": i, "ssh_failures": ssh[i], "usernames": len(users[i]), "web_errors": err[i], "probe_hits": probe[i]} for i in top]}
    return r.finish()
