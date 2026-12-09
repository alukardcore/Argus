"""Append-only, hash-chained audit log: editing or deleting any line breaks verification."""
import hashlib, json, time
from .store import home
_ZERO = "0" * 64
_h = lambda e: hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest()
def _log(): return home() / "audit.log"
def record(action, **detail):
    lines = _log().read_text().splitlines() if _log().exists() else []
    e = {"ts": round(time.time(), 3), "action": action, "detail": detail,
         "prev": json.loads(lines[-1])["hash"] if lines else _ZERO}
    e["hash"] = _h(e)
    with _log().open("a") as f: f.write(json.dumps(e) + "\n")
def verify() -> int:
    """Returns 0 if intact, else the 1-based line number where the chain breaks."""
    prev = _ZERO
    for i, line in enumerate(_log().read_text().splitlines() if _log().exists() else [], 1):
        e = json.loads(line); h = e.pop("hash")
        if e["prev"] != prev or _h(e) != h: return i
        prev = h
    return 0
