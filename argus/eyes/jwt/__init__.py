"""JWT Eye: decode and sanity-check a token's header and claims. Never verifies or cracks signatures."""
import base64, json, time
from argus.core.result import Finding, Result
def _b64(s): return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
def inspect(token) -> Result:
    parts = token.strip().split(".")
    if len(parts) != 3: raise ValueError("not a JWT (expected three dot-separated parts)")
    try: h, p = _b64(parts[0]), _b64(parts[1])
    except Exception: raise ValueError("header or payload is not valid base64url JSON")
    F, alg, now = [], str(h.get("alg", "")), time.time()
    if alg.lower() == "none": F.append(Finding("high", "Algorithm 'none': token is unsigned", "", 50))
    elif alg.startswith("HS"): F.append(Finding("low", f"Symmetric algorithm {alg}", "Secret must be long and random; never shared with clients.", 5))
    for k in ("jku", "x5u", "jwk"):
        if k in h: F.append(Finding("high", f"Header '{k}' present", "Servers that trust token-supplied keys are vulnerable to key injection.", 25))
    if any(c in str(h.get("kid", "")) for c in ("/", "..", "'", ";")): F.append(Finding("medium", "Suspicious 'kid' value", str(h["kid"]), 15))
    exp = p.get("exp")
    if exp is None: F.append(Finding("medium", "No expiry (exp) claim", "Token never expires.", 15))
    elif isinstance(exp, (int, float)):
        if exp < now: F.append(Finding("info", "Token has expired", "", 0))
        elif exp - now > 365 * 86400: F.append(Finding("low", "Expiry more than a year away", "", 5))
    if "iss" not in p or "aud" not in p: F.append(Finding("low", "Missing iss or aud claim", "", 3))
    r = Result(eye="jwt", findings=F)
    r.summary = {"algorithm": alg, "subject": p.get("sub"), "issuer": p.get("iss"), "expires": exp, "signature_checked": False}
    r.data = {"header": h, "payload": p}; return r.finish()
