"""Secret Eye: find leaked credentials in your own files. Matches are redacted in all output."""
import math, os, re
from argus.core import audit
from argus.core.result import Finding, Result
RULES = {
 "AWS access key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
 "GitHub token": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
 "Slack token": r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
 "Google API key": r"\bAIza[0-9A-Za-z_-]{35}\b",
 "Stripe live key": r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b",
 "Private key block": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY",
 "JWT": r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
 "Credentials in URL": r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s:@]{4,}@[^/\s]+",
}
GENERIC = re.compile(r"""(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*["']([^"'\s]{8,})["']""")
PLACEHOLDER = re.compile(r"(?i)example|changeme|your[_-]|xxxx|dummy|sample|placeholder|<.+>|\*{3,}|\$\{|\{\{")
SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".idea"}
def entropy(s):
    return -sum(s.count(c) / len(s) * math.log2(s.count(c) / len(s)) for c in set(s))
def _red(s): return f"{s[:4]}... ({len(s)} chars)"
def scan(path, max_bytes=1_000_000) -> Result:
    audit.record("secrets.scan", path=path)
    rules = {k: re.compile(v) for k, v in RULES.items()}
    hits, files = [], 0
    for d, dirs, names in os.walk(path):
        dirs[:] = [x for x in dirs if x not in SKIP]
        for n in names:
            p = os.path.join(d, n)
            try:
                if os.path.islink(p) or os.path.getsize(p) > max_bytes: continue
                raw = open(p, "rb").read()
            except OSError: continue
            if b"\0" in raw[:1024]: continue
            files += 1
            for i, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
                if "argus:ignore" in line: continue
                for name, rx in rules.items():
                    m = rx.search(line)
                    if m: hits.append((os.path.relpath(p, path), i, name, _red(m.group(0))))
                g = GENERIC.search(line)
                if g and not PLACEHOLDER.search(g.group(1)) and entropy(g.group(1)) > 3.0:
                    hits.append((os.path.relpath(p, path), i, "Hardcoded secret", _red(g.group(1))))
    r = Result(eye="secrets")
    for f, i, name, pv in hits[:50]:
        r.findings.append(Finding("high", f"{name} in {f}:{i}", f"Value starts {pv}. Rotate it if real, then remove it from history.", 30))
    r.summary = {"path": path, "files_scanned": files, "secrets_found": len(hits)}
    r.data = {"matches": [{"file": f, "line": i, "rule": n, "preview": pv} for f, i, n, pv in hits[:200]]}
    return r.finish()

def scan_history(repo) -> Result:
    """Scan every added line in every commit of a git repo. Secrets deleted later are still in history."""
    import subprocess
    audit.record("secrets.history", repo=repo)
    try: p = subprocess.Popen(["git", "-C", repo, "log", "--all", "-p", "-U0", "--no-color", "--format=commit %H"], stdout=subprocess.PIPE, text=True, errors="replace")
    except FileNotFoundError: raise ValueError("git is not installed")
    rules = {k: re.compile(v) for k, v in RULES.items()}; seen, hits, commit, fname, count = set(), [], "?", "?", 0
    for line in p.stdout:
        if line.startswith("commit "): commit, count = line[7:19], count + 1
        elif line.startswith("+++ "): fname = line[6:].strip()
        elif line.startswith("+") and "argus:ignore" not in line:
            t = line[1:]; found = [(n, m.group(0)) for n, rx in rules.items() if (m := rx.search(t))]
            g = GENERIC.search(t)
            if g and not PLACEHOLDER.search(g.group(1)) and entropy(g.group(1)) > 3.0: found.append(("Hardcoded secret", g.group(1)))
            for n, v in found:
                if (n, v) not in seen: seen.add((n, v)); hits.append((commit, fname, n, _red(v)))
    if p.wait() != 0: raise ValueError("not a git repository")
    r = Result(eye="secrets")
    for c, f, n, pv in hits[:50]: r.findings.append(Finding("high", f"{n} in commit {c} ({f})", f"Starts {pv}. Still recoverable from history: rotate it.", 30))
    r.summary = {"repo": repo, "commits_scanned": count, "secrets_found": len(hits)}
    r.data = {"matches": [{"commit": c, "file": f, "rule": n, "preview": pv} for c, f, n, pv in hits[:200]]}; return r.finish()
