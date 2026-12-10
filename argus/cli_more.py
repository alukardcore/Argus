"""CLI for the v0.5 eyes. Registered from argus.cli."""
import getpass, json, sys
def _g(sub, name, help): return sub.add_parser(name, help=help).add_subparsers(dest="action", required=True)
def _std(x): x.add_argument("--json", action="store_true"); x.add_argument("--alert", action="store_true", help="alert if suspicious")
def register(sub):
    x = _g(sub, "web", "Web Eye: audit a site you own").add_parser("scan"); x.add_argument("url"); _std(x)
    c = _g(sub, "cert", "Cert Eye: TLS certificates"); x = c.add_parser("check"); x.add_argument("host"); _std(x); _std(c.add_parser("inventory"))
    x = _g(sub, "logs", "Log Eye: SSH and web log analysis").add_parser("analyze"); x.add_argument("file"); _std(x)
    x = _g(sub, "config", "Config Eye: sshd/nginx hardening audit").add_parser("audit"); x.add_argument("file"); _std(x)
    x = _g(sub, "jwt", "JWT Eye: inspect a token").add_parser("inspect"); x.add_argument("token"); _std(x)
    p = _g(sub, "password", "Password Eye"); x = p.add_parser("check"); x.add_argument("--breach", action="store_true", help="HIBP k-anonymity lookup")
    x = p.add_parser("generate"); x.add_argument("--length", type=int, default=20); x.add_argument("--count", type=int, default=1)
    m = _g(sub, "monitor", "Scheduler: recurring checks"); x = m.add_parser("add"); x.add_argument("kind"); x.add_argument("target"); x.add_argument("--every", default="5m"); x.add_argument("--alert", action="store_true")
    x = m.add_parser("remove"); x.add_argument("id", type=int); m.add_parser("list"); x = m.add_parser("run"); x.add_argument("--once", action="store_true")
def handle(a):
    from argus.cli import _show, _exit
    def out(res): print(json.dumps(res.to_dict(), indent=2, default=str)) if a.json else _show(res); return _exit(res, a)
    e = a.eye
    if e == "web": from argus.eyes.web import scan; return out(scan(a.url))
    if e == "cert":
        from argus.eyes.cert import check, inventory; return out(check(a.host) if a.action == "check" else inventory())
    if e == "logs": from argus.eyes.logs import analyze; return out(analyze(a.file))
    if e == "config": from argus.eyes.config import audit_file; return out(audit_file(a.file))
    if e == "jwt": from argus.eyes.jwt import inspect; return out(inspect(a.token))
    if e == "password":
        from argus.eyes import password as P
        if a.action == "generate": print("\n".join(P.generate(a.length) for _ in range(a.count))); return 0
        pw = getpass.getpass("Password (hidden): ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
        a.json = a.alert = False; return out(P.strength(pw, a.breach))
    if e == "monitor":
        from argus.core import monitor as M
        if a.action == "add": print(f"Monitor #{M.add(a.kind, a.target, a.every, a.alert)} added.")
        elif a.action == "remove": M.remove(a.id)
        elif a.action == "list":
            for j in M.load(): print(f"#{j['id']} {j['kind']:7} {j['target']:30} every {j['every']}s  alert={j['alert']}  state={j['state']}")
        elif a.once: print("\n".join(M.run_due(force=True)) or "No monitors yet.")
        else: M.loop()
        return 0
    return None
