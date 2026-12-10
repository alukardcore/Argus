import argparse, json, sys
from argus.eyes.mail import analyze
from argus.eyes import hash as H
from argus.core import audit, scope

def _show(res):
    print(f"\n{res.eye.upper()}: {res.verdict.upper()} (risk {res.score}/100)")
    for k, v in res.summary.items(): print(f"  {k:12} {v if v not in (None, '') else '-'}")
    for k, v in res.data.items():
        if k in ("tls", "authentication", "live") and v: print(f"  {k:12} {v}")
    if res.eye == "mail":
        print("\n  Route (oldest first):")
        for i, h in enumerate(res.data["route"], 1):
            print(f"   {i}. {h['from'] or '?'} -> {h['by'] or '?'} {h['ips']}" + (f"  +{h['delay_s']}s" if h['delay_s'] is not None else ""))
    for k, v in res.data.items():
        if isinstance(v, list) and v and k not in ("route", "open", "matches", "urls"):
            print(f"\n  {k}:"); [print("   -", "  ".join(f"{x}={y}" for x, y in i.items()) if isinstance(i, dict) else i) for i in v]
    for o in res.data.get("open", []): print(f"   open {o['port']:<6}{o['service']:<14}{o['banner']}")
    print("\n  Findings:")
    for f in res.findings: print(f"   [{f.severity:6}] {f.title}" + (f" - {f.detail}" if f.detail else ""))
    if not res.findings: print("   none")
    print()

def _alert(subject, body):
    from argus.core import alerts
    for line in alerts.notify(subject, body): print("alert ->", line, file=sys.stderr)

def _exit(res, a):
    bad = res.score >= 30
    if bad and getattr(a, "alert", False):
        _alert(f"Argus {res.eye} eye: {res.verdict}", "\n".join(f"{k}: {v}" for k, v in res.summary.items()) + "\n" + "\n".join(f"[{f.severity}] {f.title}" for f in res.findings[:10]))
    return 1 if bad else 0

def main(argv=None):
    p = argparse.ArgumentParser(prog="argus", description="Argus: a hundred eyes on everything you own.")
    sub = p.add_subparsers(dest="eye", required=True)
    def grp(name, help): return sub.add_parser(name, help=help).add_subparsers(dest="action", required=True)
    m = grp("mail", "Mail Eye: email analysis").add_parser("analyze"); m.add_argument("file"); m.add_argument("--live", action="store_true", help="DNS checks: SPF re-evaluation, DKIM, DMARC alignment"); m.add_argument("--json", action="store_true"); m.add_argument("--alert", action="store_true", help="send configured alerts if suspicious")
    h = grp("hash", "Hash Eye: hashing and file integrity")
    x = h.add_parser("file"); x.add_argument("path"); x.add_argument("--algo", default="sha256", choices=H.ALGOS)
    x = h.add_parser("check"); x.add_argument("path"); x.add_argument("expected"); x.add_argument("--algo")
    x = h.add_parser("baseline"); x.add_argument("dir"); x.add_argument("-o", "--out", default="argus-baseline.json"); x.add_argument("--algo", default="sha256", choices=H.ALGOS)
    x = h.add_parser("verify"); x.add_argument("dir"); x.add_argument("-b", "--baseline", default="argus-baseline.json"); x.add_argument("--alert", action="store_true")
    x = h.add_parser("identify"); x.add_argument("hash")
    u = grp("uptime", "Uptime Eye: HTTP/TLS/header check").add_parser("check"); u.add_argument("url"); u.add_argument("--json", action="store_true"); u.add_argument("--alert", action="store_true", help="send configured alerts if suspicious")
    t = grp("target", "Scope Guard: authorized targets"); t.add_parser("add").add_argument("host"); t.add_parser("list")
    x = grp("net", "Net Eye: port scanner").add_parser("scan"); x.add_argument("host"); x.add_argument("--ports", default="top", help="top | 1-1024 | 22,80,443"); x.add_argument("--concurrency", type=int, default=100); x.add_argument("--timeout", type=float, default=1.0); x.add_argument("--json", action="store_true"); x.add_argument("--alert", action="store_true", help="send configured alerts if suspicious")
    x = grp("secrets", "Secret Eye: find leaked credentials").add_parser("scan"); x.add_argument("path"); x.add_argument("--history", action="store_true", help="scan every commit in git history"); x.add_argument("--json", action="store_true"); x.add_argument("--alert", action="store_true", help="send configured alerts if suspicious")
    al = grp("alert", "Alert channels")
    x = al.add_parser("add-webhook"); x.add_argument("url")
    x = al.add_parser("set-email"); x.add_argument("--host", required=True); x.add_argument("--port", type=int, default=587); x.add_argument("--user", default=""); x.add_argument("--sender", required=True); x.add_argument("--to", required=True)
    al.add_parser("list"); al.add_parser("test")
    from argus.cli_more import register; register(sub)
    grp("audit", "Tamper-evident audit log").add_parser("verify")
    sv = sub.add_parser("serve", help="start the local web GUI"); sv.add_argument("--port", type=int, default=8787); sv.add_argument("--reset-password", action="store_true")
    a = p.parse_args(argv)
    try:
        if a.eye == "serve":
            from argus.api.server import run; return run(a.port, a.reset_password)
        if a.eye == "mail":
            res = analyze(sys.stdin.buffer.read() if a.file == "-" else open(a.file, "rb").read(), live=a.live)
            print(json.dumps(res.to_dict(), indent=2, default=str)) if a.json else _show(res)
            return _exit(res, a)
        if a.eye == "uptime":
            from argus.eyes.uptime import check; res = check(a.url)
            print(json.dumps(res.to_dict(), indent=2)) if a.json else _show(res)
            return _exit(res, a)
        if a.eye == "net":
            from argus.eyes.net import scan; res = scan(a.host, a.ports, a.concurrency, a.timeout)
            print(json.dumps(res.to_dict(), indent=2)) if a.json else _show(res)
            return _exit(res, a)
        from argus.cli_more import handle
        if a.eye in ("web", "cert", "logs", "config", "jwt", "password", "monitor", "domain", "sshkeys", "vault"): return handle(a)
        if a.eye == "secrets":
            from argus.eyes.secrets import scan as sscan, scan_history; res = scan_history(a.path) if a.history else sscan(a.path)
            print(json.dumps(res.to_dict(), indent=2)) if a.json else _show(res)
            return _exit(res, a)
        if a.eye == "alert":
            from argus.core import alerts
            if a.action == "add-webhook": alerts.add_webhook(a.url); print("Webhook saved (URL stored in ~/.argus, never printed).")
            elif a.action == "set-email": alerts.set_email(a.host, a.port, a.user, a.sender, a.to); print("Email saved. Put the password in the ARGUS_SMTP_PASSWORD environment variable; it is never stored.")
            elif a.action == "list": print(alerts.describe())
            else: print("\n".join(alerts.notify("Argus test alert", "If you can read this, alerts work.")) or "No channels configured.")
            return 0
        if a.eye == "target":
            if a.action == "add":
                scope.add(a.host); print(f"Authorized: {a.host}")
            else: print("\n".join(scope.targets()) or "No targets yet.")
            return 0
        if a.eye == "audit":
            bad = audit.verify(); print("Audit log intact." if not bad else f"TAMPERING: chain breaks at entry {bad}"); return 1 if bad else 0
        if a.action == "file": print(f"{H.hash_file(a.path, a.algo)}  {a.path}" + ("  (legacy, insecure)" if a.algo in H.LEGACY else ""))
        elif a.action == "check":
            r = H.check(a.path, a.expected, a.algo); print(("MATCH" if r["match"] else "MISMATCH") + f" ({r['algo']})" + ("  note: legacy algorithm" if r["legacy"] else ""))
            return 0 if r["match"] else 1
        elif a.action == "baseline":
            b = H.baseline(a.dir, a.algo); json.dump(b, open(a.out, "w"), indent=1); audit.record("hash.baseline", dir=a.dir, files=len(b["files"]))
            print(f"Baseline of {len(b['files'])} files saved to {a.out}")
        elif a.action == "verify":
            r = H.verify(a.dir, json.load(open(a.baseline))); audit.record("hash.verify", dir=a.dir, **{k: len(r[k]) for k in ("added", "deleted", "modified")})
            for k in ("added", "deleted", "modified"):
                for f in r[k]: print(f"{k.upper():9} {f}")
            print(f"Checked {r['checked']} files: " + ("no changes." if not (r['added'] or r['deleted'] or r['modified']) else "CHANGES FOUND."))
            ch = bool(r["added"] or r["deleted"] or r["modified"])
            if ch and a.alert: _alert(f"Argus Hash Eye: files changed in {a.dir}", f"added {len(r['added'])}, deleted {len(r['deleted'])}, modified {len(r['modified'])}")
            return 1 if ch else 0
        elif a.action == "identify": print("\n".join(H.identify(a.hash)))
        return 0
    except PermissionError as e:
        print(f"Refused: {e}", file=sys.stderr); return 2
    except (FileNotFoundError, NotADirectoryError, ValueError, OSError, RuntimeError) as e:
        print(f"Error: {e}", file=sys.stderr); return 2

if __name__ == "__main__":
    sys.exit(main())
