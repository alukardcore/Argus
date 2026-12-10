import subprocess, shutil, struct, base64, os, threading, socket, pytest
from http.server import BaseHTTPRequestHandler, HTTPServer
from argus.core import dns, vault
from argus.eyes import password as P
from argus.eyes.domain import posture, typosquat, variants
from argus.eyes.mail.live import spf_eval, live_checks
from argus.eyes.secrets import scan_history
from argus.eyes.sshkeys import audit_file as ssh_audit

@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch): monkeypatch.setenv("ARGUS_HOME", str(tmp_path / "home")); yield; dns.RESOLVER = None

def fake(zone):
    dns.RESOLVER = lambda name, t: zone.get((name.rstrip("."), t), [])

def test_password_dictionary_logic(monkeypatch):
    monkeypatch.setattr(P, "_zx", None)
    assert P.strength("Summer2019").verdict in ("weak", "very weak") and P.strength("P@ssw0rd!").verdict in ("weak", "very weak")
    assert P.strength(P.generate(24)).verdict == "strong"

def test_password_zxcvbn_path():
    pytest.importorskip("zxcvbn"); assert P.strength("Summer2019").score >= 30 and P.strength("correct horse battery staple xylophone").verdict in ("strong", "fair")

def test_hibp_k_anonymity(monkeypatch):
    seen = []
    class H(BaseHTTPRequestHandler):
        def do_GET(s): seen.append(s.path); s.send_response(200); s.end_headers(); s.wfile.write(b"1E4C9B93F3F0682250B6CF8331B7EE68FD8:9999\r\n0000000000000000000000000000000000A:1\r\n")
        def log_message(*a): pass
    srv = HTTPServer(("127.0.0.1", 8125), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("ARGUS_HIBP_URL", "http://127.0.0.1:8125")
    r = P.strength("password", breach=True); srv.shutdown()
    assert r.summary["breach_count"] == 9999 and seen == ["/range/5BAA6"]   # only the 5-char prefix was sent

def test_domain_posture_findings():
    fake({("bad.test", "TXT"): ["v=spf1 +all"]}); titles = [f.title for f in posture("bad.test").findings]
    assert "SPF allows any sender" in titles and "No DMARC record" in titles
    fake({("ok.test", "TXT"): ["v=spf1 ip4:192.0.2.1 -all"], ("_dmarc.ok.test", "TXT"): ["v=DMARC1; p=reject; rua=mailto:a@ok.test"], ("default._domainkey.ok.test", "TXT"): ["v=DKIM1; p=x"]})
    r = posture("ok.test"); assert r.summary["dmarc_policy"] == "reject" and not any(f.severity == "high" for f in r.findings)

def test_spf_evaluator():
    fake({("a.test", "TXT"): ["v=spf1 ip4:192.0.2.0/24 include:_spf.m.test -all"], ("_spf.m.test", "TXT"): ["v=spf1 ip4:198.51.100.0/24 ~all"]})
    assert spf_eval("192.0.2.5", "a.test") == "pass" and spf_eval("198.51.100.9", "a.test") == "pass" and spf_eval("203.0.113.1", "a.test") == "fail"
    fake({("l.test", "TXT"): ["v=spf1 include:l.test -all"]}); assert spf_eval("1.2.3.4", "l.test") == "permerror"   # loop guard

def test_live_dmarc_alignment():
    fake({("bank.test", "TXT"): ["v=spf1 ip4:192.0.2.0/24 -all"], ("_dmarc.bank.test", "TXT"): ["v=DMARC1; p=reject"]})
    F, d = live_checks(b"From: a@bank.test\n\nhi", "203.0.113.9", "bank.test", "bank.test")
    assert d["spf_recomputed"] == "fail" and any("DMARC" in f.title for f in F)

def test_typosquat_variants_and_probe():
    assert "gogle.com" in variants("google.com") and "g0ogle.com" in variants("google.com")
    def res(v):
        if v == "gogle.com": return "203.0.113.7"
        raise socket.gaierror
    assert typosquat("google.com", resolver=res).summary["resolving"] == 1

@pytest.mark.skipif(not shutil.which("git"), reason="git missing")
def test_secrets_in_git_history(tmp_path):
    g = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(tmp_path), *a], check=True, capture_output=True)
    g("init"); (tmp_path / "c.py").write_text('k = "AKIAQ3ZXK7MPLRT2NB4V"\n'); g("add", "."); g("commit", "-m", "oops")
    (tmp_path / "c.py").write_text("k = None\n"); g("commit", "-am", "fix")
    r = scan_history(str(tmp_path)); assert r.summary["secrets_found"] == 1 and "Q3ZX" not in str(r.to_dict())

def test_vault_roundtrip_and_wrong_password():
    pytest.importorskip("cryptography"); vault.save("a-long-master-pass", {"k": "v"})
    assert vault.load("a-long-master-pass") == {"k": "v"}
    with pytest.raises(ValueError): vault.load("wrong-password-xx")
    assert b"v" not in vault._path().read_bytes()[28:]

def test_ssh_weak_rsa(tmp_path):
    mp = lambda n: struct.pack(">I", len(n)) + n
    blob = base64.b64encode(mp(b"ssh-rsa") + mp(b"\x01\x00\x01") + mp(b"\x00" + os.urandom(127) + b"\x01")).decode()
    f = tmp_path / "authorized_keys"; f.write_text(f"ssh-rsa {blob} old@laptop\n")
    assert any("Weak" in x.title for x in ssh_audit(str(f)).findings)
