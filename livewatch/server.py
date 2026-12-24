"""The collector. Every write is signed with the agent's own key; every read needs a viewer's or a user's token."""
import hmac
import json
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .guard import Audit, allowed, who
from .sign import signature
from .store import Store

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_BODY, MAX_LINES, WINDOW = 1_000_000, 2000, 300
SILENT_AFTER = 600                  # seconds without a signed request before an agent is reported as silent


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
    def __init__(self, keys, token, db=":memory:", assets=None, out=None, page=None, overview=None, users=None):
        """keys and users may be dicts, or paths to JSON files that are read again whenever they change."""
        self._keys, self._users, self._files = keys, users or {}, {}
        self.token, self.store, self.out, self.assets = token, Store(db), out, assets
        self.audit = Audit(self.store.db, self.store.lock)
        self.refused_at = 0
        self.hub = hub()
        self.page, self.overview = page or os.path.join(HERE, "dashboard.html"), overview
        self.cache, self.cache_version, self.lock = None, -1, threading.Lock()

    def _load(self, source):
        """Re-reading on change means a revoked key or removed user stops working without a restart."""
        if isinstance(source, dict):
            return source
        try:
            stamp = os.stat(source).st_mtime_ns
            if self._files.get(source, (None,))[0] != stamp:
                with open(source, encoding="utf-8") as fh:
                    self._files[source] = stamp, json.load(fh)
            return self._files[source][1]
        except (OSError, ValueError):
            return {}                  # missing or damaged: let nobody in rather than guess

    @property
    def keys(self):
        return self._load(self._keys)

    def refused(self, what):
        if time.time() - self.refused_at > 60:        # one row a minute, so a flood cannot fill the disk
            self.refused_at = time.time()
            self.audit.add("-", "refused", what)

    def user(self, header):
        return who(self._load(self._users), self.token, header)

    def silent(self, now=None):
        """Raise one alert for each agent that has stopped talking: it may be switched off, or switched off for us."""
        now = now or time.time()
        for agent, at, told in self.store.agents():
            if not told and agent in self.keys and now - at > SILENT_AFTER:
                when = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(now))
                self.emit(agent, [{"schema": "defence-alert/1", "tool": "live-watch", "layer": "host", "time": when,
                                        "severity": "medium", "title": "monitoring agent has gone silent", "technique": "T1562.001",
                                        "host": agent, "user": "", "ip": "", "entity": agent,
                                        "evidence": f"nothing received for {int(now - at)} seconds",
                                        "next_step": "check the machine is on and the agent is running"}])
                self.store.mark_silent(agent)

    def move(self, actor, role, incident, status, note):
        """Change an incident's status. Returns an error message, or None."""
        # named by one of its alerts ("case_id"), never by INC-001: those numbers move as new alerts arrive
        found = next((i for i in self.incidents()["incidents"] if incident in i["alert_ids"]), None)
        if not found:
            return "no such incident"
        why = allowed(found["case"]["status"], status, role, note)
        if why:
            self.audit.add(actor, "status refused", f"{incident} {status}: {why}")
            return why
        self.store.set_case(found["case_id"], status, actor, note[:2000])
        self.audit.add(actor, "status", f"{incident} {found['case']['status']} -> {status}")
        return None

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
        new = self.emit(agent, alerts)
        return {"accepted": len(new), "duplicates": len(alerts) - len(new), "rejected": bad,
                "dropped": max(0, len(lines) - MAX_LINES)}

    def emit(self, agent, alerts):
        new = self.store.add(agent, alerts)
        if self.out and new:                                   # a response tool such as Reflex can tail this
            with self.lock, open(self.out, "a", encoding="utf-8") as fh:
                fh.write("".join(json.dumps(a) + "\n" for a in new))
        return new

    def watch(self, every=60):
        """Look for silent agents even when nobody has the page open."""
        def loop():
            while True:
                time.sleep(every)
                self.silent()
        threading.Thread(target=loop, daemon=True).start()

    def incidents(self):
        self.silent()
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
                cases = self.store.cases()
                for i in out:
                    ids = sorted({x for a in i["alerts"] for x in (a.get("_ids") or [a.get("_id")]) if x})
                    known = [x for x in ids if x in cases]     # a case follows its alerts when incidents merge
                    i["alert_ids"] = ids
                    i["case_id"] = max(known, key=lambda x: cases[x]["at"]) if known else (ids[0] if ids else "")
                    i["case"] = cases.get(i["case_id"], {"status": "detected", "by": "", "note": "", "at": 0})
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
            if self.path in ("/api/incidents", "/api/overview", "/api/agents"):
                if not app.user(self.headers.get("Authorization") or ""):
                    app.refused("read without a valid token")
                    return self.reply(401, {"error": "viewer token needed"})
                if self.path == "/api/agents":
                    app.silent()
                    now = time.time()
                    return self.reply(200, {"agents": [{"agent": a, "seconds_ago": int(now - at), "silent": bool(q)}
                                                       for a, at, q in app.store.agents()]})
                full = self.path == "/api/overview" and app.overview
                return self.reply(200, app.overview(app) if full else app.incidents())
            self.reply(404, {"error": "not found"})

        def do_POST(self):
            try:
                size = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                size = -1
            if self.path not in ("/ingest", "/api/case") or not 0 <= size <= MAX_BODY:
                return self.reply(413 if size > MAX_BODY else 404, {"error": "refused"})
            body = self.rfile.read(size)
            if self.path == "/api/case":
                user = app.user(self.headers.get("Authorization") or "")
                if not user:
                    app.refused("status change without a valid token")
                    return self.reply(401, {"error": "user token needed"})
                try:
                    d = json.loads(body)
                    incident, status, note = str(d["incident"]), str(d["status"]), str(d.get("note", ""))
                except (ValueError, KeyError, TypeError, AttributeError):
                    return self.reply(400, {"error": "need incident and status"})
                why = app.move(user[0], user[1], incident, status, note)
                return self.reply(409, {"error": why}) if why else self.reply(200, {"ok": True})
            agent = app.check(self.headers, body)
            if not agent:
                app.refused("bad signature, old or repeated request")
                return self.reply(401, {"error": "bad signature, old or repeated request"})
            app.store.heard(agent)
            self.reply(200, app.ingest(agent, body))

    server = ThreadingHTTPServer((host, port), Handler)
    if cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server
