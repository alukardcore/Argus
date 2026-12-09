"""Net Eye: polite async TCP connect scan with light banner grabbing. Detection only, Scope Guard enforced."""
import asyncio, socket
from argus.core import scope, audit
from argus.core.result import Finding, Result
TOP = [21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1433,1521,2049,3306,3389,5432,5900,6379,8000,8080,8443,9200,11211,27017]
RISKY = {21:("FTP","medium",10),23:("Telnet","high",30),111:("RPC portmapper","medium",10),135:("MS RPC","medium",10),
 139:("NetBIOS","medium",10),445:("SMB","high",25),1433:("MS SQL","high",20),1521:("Oracle DB","high",20),2049:("NFS","medium",10),
 3306:("MySQL","high",20),3389:("RDP","high",25),5432:("PostgreSQL","high",20),5900:("VNC","high",25),6379:("Redis","high",25),
 9200:("Elasticsearch","high",20),11211:("Memcached","high",20),27017:("MongoDB","high",25)}
def parse_ports(spec):
    spec = (spec or "top").strip().lower()
    if spec == "top": return TOP
    out = set()
    for part in spec.split(","):
        a, _, b = part.partition("-")
        lo, hi = int(a), int(b or a)
        if not (1 <= lo <= hi <= 65535): raise ValueError("ports must be within 1-65535")
        out.update(range(lo, hi + 1))
    if len(out) > 10000: raise ValueError("at most 10000 ports per scan")
    return sorted(out)
async def _probe(host, port, sem, timeout):
    async with sem:
        try: r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        except Exception: return None
        banner = ""
        try:
            if port in (80, 8000, 8080): w.write(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
            banner = (await asyncio.wait_for(r.read(200), 0.8)).decode("latin1", "replace")
        except Exception: pass
        w.close()
        return port, " ".join(banner.split())[:100]
async def _scan(host, ports, conc, timeout):
    sem = asyncio.Semaphore(conc)
    return [x for x in await asyncio.gather(*(_probe(host, p, sem, timeout) for p in ports)) if x]
def scan(host, ports="top", concurrency=100, timeout=1.0) -> Result:
    scope.require(host)
    plist = parse_ports(ports)
    ip = socket.gethostbyname(host)
    audit.record("net.scan", host=host, ports=len(plist))
    found = sorted(asyncio.run(_scan(host, plist, min(concurrency, 500), timeout)))
    r = Result(eye="net")
    for port, banner in found:
        if port in RISKY:
            n, sev, pts = RISKY[port]
            r.findings.append(Finding(sev, f"{n} exposed on port {port}", "Should rarely be reachable from the internet.", pts))
    r.summary = {"host": host, "ip": ip, "ports_scanned": len(plist), "open_ports": len(found)}
    r.data = {"open": [{"port": p, "service": RISKY.get(p, ("",))[0], "banner": b} for p, b in found]}
    return r.finish()
