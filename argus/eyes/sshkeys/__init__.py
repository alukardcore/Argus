"""SSH Key Eye: audit authorized_keys / public key files for weak or obsolete keys."""
import base64, struct
from argus.core import audit
from argus.core.result import Finding, Result
def _rsa_bits(key_b64):
    b = base64.b64decode(key_b64); off = 0; parts = []
    for _ in range(3):
        n = struct.unpack(">I", b[off:off + 4])[0]; parts.append(b[off + 4:off + 4 + n]); off += 4 + n
    return int.from_bytes(parts[2], "big").bit_length()
def audit_file(path) -> Result:
    audit.record("sshkeys.audit", file=path)
    F, seen, n = [], set(), 0
    for i, line in enumerate(open(path, errors="replace"), 1):
        parts = line.split()
        if not parts or parts[0].startswith("#"): continue
        k = next((j for j, p in enumerate(parts) if p.startswith(("ssh-", "ecdsa-", "sk-"))), None)
        if k is None or k + 1 >= len(parts): F.append(Finding("low", f"Line {i}: unrecognized entry", "", 2)); continue
        n += 1; typ, blob, label = parts[k], parts[k + 1], f"line {i} ({' '.join(parts[k + 2:]) or 'no comment'})"
        if typ == "ssh-dss": F.append(Finding("high", f"Obsolete DSA key, {label}", "DSA is disabled in modern OpenSSH.", 30))
        if typ == "ssh-rsa":
            try:
                bits = _rsa_bits(blob)
                if bits < 2048: F.append(Finding("high", f"Weak {bits}-bit RSA key, {label}", "Use at least 3072-bit RSA or ed25519.", 30))
                elif bits < 3072: F.append(Finding("low", f"{bits}-bit RSA key, {label}", "Acceptable, but ed25519 is preferred.", 3))
            except Exception: F.append(Finding("low", f"Could not parse RSA key, {label}", "", 2))
        if blob in seen: F.append(Finding("low", f"Duplicate key, {label}", "", 5))
        seen.add(blob)
    r = Result(eye="sshkeys", findings=F); r.summary = {"file": path, "keys": n}; return r.finish()
