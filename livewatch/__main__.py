"""python3 -m livewatch keygen --agent NAME [--keys keys.json]
python3 -m livewatch revoke --agent NAME
python3 -m livewatch user --name NAME --role viewer|analyst|admin        (--role remove deletes the user)
python3 -m livewatch serve [--keys keys.json] [--users users.json] [--db live.db] [--assets a.csv] [--out all.jsonl] [--cert c --key k]
python3 -m livewatch ship --server URL --agent NAME [--keys keys.json] [--state state.json] [--cafile c] FILE...
python3 -m livewatch case --incident CASE_ID --status STATUS [--note TEXT]    (your token in LIVEWATCH_TOKEN)
python3 -m livewatch audit | purge --days N | backup --to FILE           [--db live.db]"""
import argparse
import json
import os
import secrets
import ssl
import urllib.error
import urllib.request

from .guard import ROLES, digest
from .server import App, make_server
from .ship import follow
from .store import Store


def load(path):
    if not os.path.exists(path):
        return {}
    with open(path) as fh:
        return json.load(fh)


def save(path, data):
    """Owner-only, and swapped in whole so a running server never reads half a file."""
    with open(os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
        json.dump(data, fh, indent=1)
    os.replace(path + ".tmp", path)


def note_it(db, action, detail):
    App({}, "", db).audit.add(os.environ.get("USER") or "local", action, detail)


def main():
    ap = argparse.ArgumentParser(prog="live-watch", usage=__doc__)
    ap.add_argument("cmd", choices=["keygen", "revoke", "user", "serve", "ship", "case", "audit", "purge", "backup"])
    ap.add_argument("files", nargs="*")
    ap.add_argument("--agent")
    ap.add_argument("--keys", default="keys.json")
    ap.add_argument("--server", default="http://127.0.0.1:8787")
    ap.add_argument("--state", default="ship-state.json")
    ap.add_argument("--db", default="live.db")
    ap.add_argument("--assets")
    ap.add_argument("--out")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--users", default="users.json")
    ap.add_argument("--name")
    ap.add_argument("--role", choices=ROLES + ("remove",))
    ap.add_argument("--incident")
    ap.add_argument("--status")
    ap.add_argument("--note", default="")
    ap.add_argument("--days", type=int)
    ap.add_argument("--to")
    ap.add_argument("--cafile")
    a = ap.parse_args()
    if a.cmd in ("keygen", "revoke"):
        if not a.agent:
            ap.error("--agent is needed")
        keys = load(a.keys)
        if a.cmd == "keygen":                       # running it again for the same agent rotates the key
            keys[a.agent] = secrets.token_hex(32)
        elif keys.pop(a.agent, None) is None:
            ap.error("no such agent")
        save(a.keys, keys)
        note_it(a.db, a.cmd, a.agent)
        print(f"key for {a.agent} {'written to' if a.cmd == 'keygen' else 'removed from'} {a.keys}")
    elif a.cmd == "user":
        if not a.name or not a.role:
            ap.error("--name and --role are needed")
        users = load(a.users)
        if a.role == "remove":
            users.pop(a.name, None)
        else:
            token = secrets.token_urlsafe(24)
            users[a.name] = {"role": a.role, "token_sha256": digest(token)}
            print(f"token for {a.name} (shown once, only its hash is kept): {token}")
        save(a.users, users)
        note_it(a.db, "user", f"{a.name} {a.role}")
    elif a.cmd == "serve":
        token = os.environ.get("LIVEWATCH_TOKEN") or secrets.token_urlsafe(24)
        app = App(a.keys, token, a.db, a.assets, a.out, users=a.users)
        print(f"listening on {a.host}:{a.port}\nviewer token: {token}")
        server = make_server(app, a.host, a.port, a.cert, a.key)
        app.watch()
        server.serve_forever()
    elif a.cmd == "case":
        if not a.incident or not a.status:
            ap.error("--incident and --status are needed")
        req = urllib.request.Request(a.server.rstrip("/") + "/api/case", method="POST",
                                     data=json.dumps({"incident": a.incident, "status": a.status, "note": a.note}).encode(),
                                     headers={"Authorization": f"Bearer {os.environ.get('LIVEWATCH_TOKEN', '')}"})
        try:
            urllib.request.urlopen(req, timeout=10, context=ssl.create_default_context(cafile=a.cafile) if a.cafile else None)
            print("done")
        except urllib.error.HTTPError as e:
            raise SystemExit(json.load(e).get("error", str(e)))
    elif a.cmd == "audit":
        try:
            rows, last = App({}, "", a.db).audit.verify()
        except ValueError as e:
            raise SystemExit(str(e))
        print(f"{rows} rows, chain intact\nlast hash: {last}")
    elif a.cmd == "purge":
        if a.days is None or a.days < 1:
            ap.error("--days (1 or more) is needed")
        n = Store(a.db).purge(a.days)
        note_it(a.db, "purge", f"{n} alerts older than {a.days} days")
        print(f"deleted {n} alerts")
    elif a.cmd == "backup":
        if not a.to:
            ap.error("--to is needed")
        Store(a.db).backup(a.to)
        note_it(a.db, "backup", a.to)
        print(f"copied to {a.to}")
    else:
        follow(a.server, a.agent, load(a.keys)[a.agent], a.files, a.state, cafile=a.cafile)

main()
