import json, base64, pytest
from argus.core import audit, scope
from argus.eyes import hash as H
from argus.eyes.secrets import scan as secrets_scan
from argus.eyes.logs import analyze as logs_analyze
from argus.eyes.config import audit_file
from argus.eyes.jwt import inspect
from argus.eyes.password import strength, generate
from argus.eyes.mail import analyze as mail_analyze

@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch): monkeypatch.setenv("ARGUS_HOME", str(tmp_path / "home"))

def test_hash_identify_and_check(tmp_path):
    assert any("MD5" in x for x in H.identify("5d41402abc4b2a76b9719d911017c592"))
    f = tmp_path / "a.txt"; f.write_text("hello")
    assert H.check(str(f), "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")["match"]

def test_baseline_verify(tmp_path):
    (tmp_path / "a").write_text("1"); b = H.baseline(str(tmp_path))
    (tmp_path / "a").write_text("2"); (tmp_path / "b").write_text("x")
    r = H.verify(str(tmp_path), b); assert r["modified"] == ["a"] and r["added"] == ["b"]

def test_audit_chain_detects_tampering():
    audit.record("one"); audit.record("two"); assert audit.verify() == 0
    p = audit._log(); p.write_text(p.read_text().replace("one", "uno", 1)); assert audit.verify() == 1

def test_scope_guard():
    with pytest.raises(PermissionError): scope.require("example.org")
    scope.add("example.org"); scope.require("www.example.org")

def test_secrets_redacted(tmp_path):
    (tmp_path / "c.py").write_text('k = "AKIAQ3ZXK7MPLRT2NB4V"\npassword = "changeme123"\n')
    r = secrets_scan(str(tmp_path)); assert r.summary["secrets_found"] == 1 and "Q3ZX" not in json.dumps(r.to_dict())

def test_logs_bruteforce(tmp_path):
    f = tmp_path / "auth.log"
    f.write_text("".join(f"Failed password for root from 203.0.113.5 port {i} ssh2\n" for i in range(6)))
    assert logs_analyze(str(f)).summary["suspicious_ips"] == 1

def test_config_sshd_and_nginx(tmp_path):
    a = tmp_path / "sshd"; a.write_text("PermitRootLogin yes\nPasswordAuthentication yes\n")
    assert audit_file(str(a)).score >= 40
    b = tmp_path / "ngx"; b.write_text("http { server { ssl_protocols TLSv1 TLSv1.2; autoindex on; } }")
    assert audit_file(str(b)).summary["detected"] == "nginx" and audit_file(str(b)).score >= 30

def _tok(h, p): e = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode(); return f"{e(h)}.{e(p)}.sig"
def test_jwt_none_alg(): assert inspect(_tok({"alg": "none"}, {"sub": "x"})).score >= 50
def test_jwt_rejects_garbage():
    with pytest.raises(ValueError): inspect("nope")

def test_password_strength_and_generator():
    assert strength("password").verdict == "very weak" and strength(generate(24)).verdict == "strong"

def test_mail_spoof_display_name():
    raw = b'From: "ceo@bank.com" <x@evil.test>\nReply-To: y@other.test\nSubject: s\n\nhi'
    assert mail_analyze(raw).score >= 30
