import os
from pathlib import Path
def home() -> Path:
    p = Path(os.environ.get("ARGUS_HOME", Path.home() / ".argus")); p.mkdir(parents=True, exist_ok=True); return p
