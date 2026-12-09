"""Hash Eye: file hashing, checksum verification, integrity baselines, hash identification."""
import hashlib, json, os, re
ALGOS = ("sha256", "sha512", "sha3_256", "sha3_512", "blake2b", "sha1", "md5")
LEGACY = {"md5", "sha1"}
def hash_file(path, algo="sha256", chunk=1 << 20):
    h = hashlib.new(algo)
    with open(path, "rb") as f:                       # streamed: big files never fill memory
        while b := f.read(chunk): h.update(b)
    return h.hexdigest()
def check(path, expected, algo=None):
    expected = expected.strip().lower()
    algo = algo or {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(len(expected), "sha256")
    got = hash_file(path, algo)
    return {"algo": algo, "expected": expected, "actual": got, "match": got == expected, "legacy": algo in LEGACY}
def _walk(root):
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in (".git", "__pycache__")]
        for n in files:
            p = os.path.join(d, n)
            if os.path.isfile(p) and not os.path.islink(p): yield p
def baseline(root, algo="sha256"):
    return {"root": os.path.abspath(root), "algo": algo,
            "files": {os.path.relpath(p, root): {"hash": hash_file(p, algo), "size": os.path.getsize(p)} for p in _walk(root)}}
def verify(root, base):
    now = baseline(root, base["algo"])["files"]; old = base["files"]
    return {"added": sorted(set(now) - set(old)), "deleted": sorted(set(old) - set(now)),
            "modified": sorted(k for k in set(now) & set(old) if now[k]["hash"] != old[k]["hash"]), "checked": len(now)}
def identify(h):
    h = h.strip()
    if h.startswith("$argon2id$"): return ["Argon2id (password hash)"]
    if re.match(r"^\$2[aby]\$", h): return ["bcrypt (password hash)"]
    if not re.fullmatch(r"[0-9a-fA-F]+", h): return ["unknown format"]
    return {32: ["MD5 (legacy, insecure)", "NTLM"], 40: ["SHA-1 (legacy, insecure)"], 56: ["SHA-224", "SHA3-224"],
            64: ["SHA-256", "SHA3-256", "BLAKE2s"], 96: ["SHA-384"], 128: ["SHA-512", "SHA3-512", "BLAKE2b"]}.get(len(h), ["unknown length"])
