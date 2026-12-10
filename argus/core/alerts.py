"""Alert routing: webhooks (Slack, Discord, Teams, generic) and SMTP email. SMTP password comes from env only."""
import json, os, smtplib
import urllib.request
from email.message import EmailMessage
from urllib.parse import urlparse
from .store import home
from . import audit
def _f(): return home() / "alerts.json"
def load(): return json.loads(_f().read_text()) if _f().exists() else {"webhooks": [], "email": None}
def save(c):
    _f().write_text(json.dumps(c, indent=2))
    try: os.chmod(_f(), 0o600)
    except OSError: pass
def add_webhook(url):
    u = urlparse(url)
    if u.scheme != "https" and u.hostname not in ("localhost", "127.0.0.1"): raise ValueError("webhook URL must use https://")
    c = load()
    if url not in c["webhooks"]: c["webhooks"].append(url)
    save(c)
def set_email(host, port, user, sender, to):
    c = load(); c["email"] = {"host": host, "port": port, "user": user, "sender": sender, "to": to}; save(c)
def describe():
    c = load(); e = c["email"]
    lines = [f"webhook: {urlparse(u).hostname} (URL hidden)" for u in c["webhooks"]]
    if e: lines.append(f"email: {e['sender']} -> {e['to']} via {e['host']}:{e['port']} (password from ARGUS_SMTP_PASSWORD)")
    return "\n".join(lines) or "No alert channels configured."
def notify(subject, body):
    c, out = load(), []
    for u in c["webhooks"]:
        try:
            data = json.dumps({"text": f"*{subject}*\n{body}", "content": f"**{subject}**\n{body}"}).encode()
            urllib.request.urlopen(urllib.request.Request(u, data=data, headers={"Content-Type": "application/json"}), timeout=10).read()
            out.append(f"webhook {urlparse(u).hostname}: sent")
        except Exception as e: out.append(f"webhook {urlparse(u).hostname}: FAILED ({type(e).__name__})")
    e = c.get("email")
    if e:
        try:
            m = EmailMessage(); m["Subject"], m["From"], m["To"] = subject, e["sender"], e["to"]; m.set_content(body)
            with smtplib.SMTP(e["host"], e["port"], timeout=15) as s:
                s.starttls()
                if e["user"]: s.login(e["user"], os.environ.get("ARGUS_SMTP_PASSWORD", ""))
                s.send_message(m)
            out.append("email: sent")
        except Exception as ex: out.append(f"email: FAILED ({type(ex).__name__})")
    audit.record("alert.sent", subject=subject, channels=len(out))
    return out
