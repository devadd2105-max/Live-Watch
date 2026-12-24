"""The collector. Every write is signed with the agent's own key; every read needs the viewer token."""
import hmac
import json
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .sign import signature
from .store import Store

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_BODY, MAX_LINES, WINDOW = 1_000_000, 2000, 300


def hub():
    """Defence-Hub does the joining. Without it, live-watch still collects and lists alerts."""
    # inside Defence-Hub it is three folders up; as a separate clone, Defence-Hub sits beside this one
    for up in (("..", "..", ".."), ("..", "..", "Defence-Hub"), ("..", "..", "defence-hub")):
        root = os.path.abspath(os.path.join(HERE, *up))
        if os.path.isdir(os.path.join(root, "defencehub")):
            sys.path.append(root)
            break
    try:
        from defencehub import adapters, correlate, graph
        return adapters, correlate, graph
    except ImportError:
        return None


class App:
    def __init__(self, keys, token, db=":memory:", assets=None, out=None, page=None, overview=None):
        self.keys, self.token, self.store, self.out, self.assets = keys, token, Store(db), out, assets
        self.hub = hub()
        self.page, self.overview = page or os.path.join(HERE, "dashboard.html"), overview
        self.cache, self.cache_version, self.lock = None, -1, threading.Lock()

    def check(self, headers, body):
        agent, when, nonce, sig = (headers.get(h) or "" for h in ("X-Agent", "X-Time", "X-Nonce", "X-Signature"))
        secret = self.keys.get(agent)
        if not secret or not nonce or len(nonce) > 64:
            return None
        if not hmac.compare_digest(signature(secret, when, nonce, body).encode(), sig.encode()):
            return None
        try:
            if abs(time.time() - float(when)) > WINDOW:
                return None
        except ValueError:
            return None
        return agent if self.store.fresh_nonce(agent, nonce, WINDOW) else None

    def ingest(self, agent, body):
        alerts, bad = [], 0
        lines = body.decode("utf-8", "replace").split("\n")       # not splitlines(): an alert may hold U+2028
        if lines[-1] == "":
            lines.pop()
        for line in lines[:MAX_LINES]:
            if not line.strip():
                continue
            try:
                a = json.loads(line)
                assert isinstance(a, dict) and a.get("schema") == "defence-alert/1"
            except (ValueError, AssertionError):
                bad += 1
                continue
            if self.hub:
                a = self.hub[0].clean(a, [], agent)
            alerts.append(a)
        new = self.store.add(agent, alerts)
        if self.out and new:                                   # a response tool such as Reflex can tail this
            with self.lock, open(self.out, "a", encoding="utf-8") as fh:
                fh.write("".join(json.dumps(a) + "\n" for a in new))
        return {"accepted": len(new), "duplicates": len(alerts) - len(new), "rejected": bad,
                "dropped": max(0, len(lines) - MAX_LINES)}

    def incidents(self):
        with self.lock:
            version = self.store.version
            if version != self.cache_version:
                alerts = self.store.recent()
                if self.hub:
                    _, correlate, graph = self.hub
                    r = graph.run([dict(a) for a in alerts], assets=correlate.Assets(self.assets))
                    weak = r["posture"]
                    out = [{k: i[k] for k in ("id", "label", "severity", "score", "start", "end", "layers", "tactics", "alerts", "links", "weaknesses")}
                           for i in r["incidents"][:100]]
                else:
                    weak = []
                    out = [{"id": a["_id"], "label": "unjoined (Defence-Hub not found)", "severity": a.get("severity"), "score": 0,
                            "start": a.get("time"), "end": a.get("time"), "layers": [a.get("layer")], "tactics": [],
                            "alerts": [dict(a, _ids=[a["_id"]])], "links": [], "weaknesses": []} for a in alerts[:100]]
                self.cache, self.cache_version = {"version": version, "alerts": len(alerts), "incidents": out, "posture": weak[:200]}, version
            return self.cache


def make_server(app, host="127.0.0.1", port=8787, cert=None, key=None):
    if host not in ("127.0.0.1", "::1", "localhost") and not cert:
        raise SystemExit("refusing to listen on the network without TLS: pass --cert and --key")

    class Handler(BaseHTTPRequestHandler):
        timeout = 15

        def log_message(self, *args):
            pass

        def reply(self, code, body, kind="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            for h, v in (("Content-Type", kind), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                         ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                         ("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")):
                self.send_header(h, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/":
                with open(app.page, "rb") as fh:
                    return self.reply(200, fh.read(), "text/html; charset=utf-8")
            if self.path in ("/api/incidents", "/api/overview"):
                if not hmac.compare_digest((self.headers.get("Authorization") or "").encode(), f"Bearer {app.token}".encode()):
                    return self.reply(401, {"error": "viewer token needed"})
                full = self.path == "/api/overview" and app.overview
                return self.reply(200, app.overview(app) if full else app.incidents())
            self.reply(404, {"error": "not found"})

        def do_POST(self):
            try:
                size = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                size = -1
            if self.path != "/ingest" or not 0 <= size <= MAX_BODY:
                return self.reply(413 if size > MAX_BODY else 404, {"error": "refused"})
            body = self.rfile.read(size)
            agent = app.check(self.headers, body)
            if not agent:
                return self.reply(401, {"error": "bad signature, old or repeated request"})
            self.reply(200, app.ingest(agent, body))

    server = ThreadingHTTPServer((host, port), Handler)
    if cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server
