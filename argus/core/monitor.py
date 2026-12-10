"""Scheduler: recurring checks with change-only alerting (alerts on failure and recovery, not every run)."""
import json, re, time
from .store import home
from . import alerts
KINDS = ("uptime", "cert", "web", "net")
def _f(): return home() / "monitors.json"
def load(): return json.loads(_f().read_text()) if _f().exists() else []
def _save(j): _f().write_text(json.dumps(j, indent=2))
def parse_every(s):
    m = re.fullmatch(r"(\d+)([smh])", s)
    if not m or int(m[1]) * {"s": 1, "m": 60, "h": 3600}[m[2]] < 10: raise ValueError("interval like 30s, 5m or 1h (minimum 10s)")
    return int(m[1]) * {"s": 1, "m": 60, "h": 3600}[m[2]]
def add(kind, target, every, alert):
    if kind not in KINDS: raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    j = load(); jid = max([x["id"] for x in j], default=0) + 1
    j.append({"id": jid, "kind": kind, "target": target, "every": parse_every(every), "alert": alert, "last_run": 0, "state": "unknown"}); _save(j); return jid
def remove(jid): _save([x for x in load() if x["id"] != jid])
def _runner(kind):
    if kind == "uptime": from argus.eyes.uptime import check as f
    elif kind == "cert": from argus.eyes.cert import check as f
    elif kind == "web": from argus.eyes.web import scan as f
    else: from argus.eyes.net import scan as f
    return f
def run_due(force=False):
    j, out, now = load(), [], time.time()
    for job in j:
        if not force and now - job["last_run"] < job["every"]: continue
        try:
            res = _runner(job["kind"])(job["target"]); state, score = ("bad" if res.score >= 30 else "ok"), res.score
            detail = "; ".join(f.title for f in res.findings[:5])
        except Exception as e: state, score, detail = "bad", 100, f"{type(e).__name__}: {e}"
        prev = job["state"]; job["state"], job["last_run"] = state, now
        with (home() / "history.jsonl").open("a") as h: h.write(json.dumps({"ts": now, "id": job["id"], "kind": job["kind"], "target": job["target"], "state": state, "score": score}) + "\n")
        out.append(f"{job['kind']:7} {job['target']:30} {state.upper()} (risk {score})")
        if job["alert"] and state != prev and (state == "bad" or prev == "bad"):
            for l in alerts.notify(f"Argus: {job['target']} is {'DOWN/RISKY' if state == 'bad' else 'RECOVERED'}", f"{job['kind']} check, risk {score}. {detail}"): out.append("  alert -> " + l)
    _save(j); return out
def loop():
    print("Argus monitor running. Ctrl+C to stop.")
    while True:
        for l in run_due(): print(time.strftime("%H:%M:%S"), l, flush=True)
        time.sleep(1)

def install_instructions(apply=False):
    import os, subprocess, sys
    py = sys.executable
    if os.name == "nt":
        cmd = ["schtasks", "/Create", "/SC", "MINUTE", "/MO", "1", "/TN", "Argus Monitor", "/TR", f'"{py}" -m argus.cli monitor run --once', "/F"]
        if apply: subprocess.run(cmd, check=True); return "Scheduled task 'Argus Monitor' created (runs every minute; each monitor still follows its own interval). Remove: schtasks /Delete /TN \"Argus Monitor\" /F"
        return "Run this in a terminal (or add --apply):\n  " + " ".join(f'"{c}"' if " " in c else c for c in cmd)
    return (f"Add this line with `crontab -e`:\n  * * * * * {py} -m argus.cli monitor run --once >> ~/.argus/monitor.log 2>&1\n"
            f"Or run `argus monitor run` under systemd / tmux.")
