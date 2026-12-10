"""DNS helper. Uses dnspython (pip install argus-sec[dns]). Tests can set RESOLVER to a fake function."""
RESOLVER = None
def resolve(name, rtype):
    if RESOLVER: return RESOLVER(name, rtype)
    try:
        import dns.resolver, dns.exception
    except ImportError: raise RuntimeError("DNS checks need dnspython: pip install argus-sec[dns]")
    try: ans = dns.resolver.resolve(name, rtype, lifetime=5)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout): return []
    return ["".join(p.decode() for p in r.strings) if rtype == "TXT" else r.to_text() for r in ans]
