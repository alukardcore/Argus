import warnings; warnings.filterwarnings("ignore")
import pytest
pytest.importorskip("fastapi"); pytest.importorskip("httpx")
from fastapi.testclient import TestClient
from argus.api import server, auth

@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_HOME", str(tmp_path / "home")); auth.SESSIONS.clear(); auth.FAILS.clear()
    return TestClient(server.app)

def test_login_flow_and_csrf_header(client):
    assert client.post("/api/login", json={"password": "x"}).status_code == 400          # no password yet
    auth.set_password("a-strong-gui-password")
    assert "Log in" in client.get("/").text and client.post("/api/hash/identify", json={"hash": "a" * 64}).status_code == 401
    assert client.post("/api/login", json={"password": "wrong"}).status_code == 401
    assert client.post("/api/login", json={"password": "a-strong-gui-password"}).status_code == 200
    page = client.get("/").text; assert "Mail Eye" in page and "Domain Eye" in page
    tok = client.cookies.get("argus_session")
    assert client.post("/api/hash/identify", json={"hash": "a" * 64}).status_code == 401           # cookie alone is not enough
    assert client.post("/api/hash/identify", json={"hash": "a" * 64}, headers={"x-argus-token": tok}).status_code == 200
    client.post("/api/logout", headers={"x-argus-token": tok})
    assert "Log in" in client.get("/").text

def test_login_throttle(client):
    auth.set_password("a-strong-gui-password")
    codes = [client.post("/api/login", json={"password": "bad"}).status_code for _ in range(7)]
    assert codes[:5] == [401] * 5 and codes[5] == 429

def test_short_password_rejected():
    with pytest.raises(ValueError): auth.set_password("short")
