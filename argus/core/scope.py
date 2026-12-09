"""Scope Guard: active (network-touching) eyes refuse any host not explicitly authorized."""
import json
from .store import home
from . import audit
def _f(): return home() / "targets.json"
def targets(): return json.loads(_f().read_text()) if _f().exists() else []
def add(host):
    host = host.lower().strip()
    t = targets()
    if host not in t: t.append(host); _f().write_text(json.dumps(t, indent=2))
    audit.record("target.add", host=host)
def require(host):
    host = host.lower()
    if not any(host == t or host.endswith("." + t) for t in targets()):
        audit.record("scope.refused", host=host)
        raise PermissionError(f"'{host}' is not authorized. Only scan what you own or have written permission to test, "
                              f"then run: argus target add {host}")
