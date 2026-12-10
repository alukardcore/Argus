"""Encrypted vault: AES-256-GCM, key from scrypt. Needs `cryptography` (pip install argus-sec[vault])."""
import hashlib, json, os
from .store import home
def _path(): return home() / "vault.bin"
def _key(pw, salt): return hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=96 * 1024 * 1024, dklen=32)
def _aes():
    try: from cryptography.hazmat.primitives.ciphers.aead import AESGCM; return AESGCM
    except ImportError: raise RuntimeError("The vault needs the cryptography package: pip install argus-sec[vault]")
def load(pw):
    if not _path().exists(): return {}
    b = _path().read_bytes()
    try: return json.loads(_aes()(_key(pw, b[:16])).decrypt(b[16:28], b[28:], None))
    except RuntimeError: raise
    except Exception: raise ValueError("Wrong password or corrupted vault")
def save(pw, data):
    if len(pw) < 10: raise ValueError("Master password must be at least 10 characters")
    salt, nonce = os.urandom(16), os.urandom(12)
    tmp = _path().with_suffix(".tmp"); tmp.write_bytes(salt + nonce + _aes()(_key(pw, salt)).encrypt(nonce, json.dumps(data).encode(), None))
    try: os.chmod(tmp, 0o600)
    except OSError: pass
    os.replace(tmp, _path())
