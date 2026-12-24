"""python3 -m livewatch keygen --agent NAME [--keys keys.json]
python3 -m livewatch serve [--keys keys.json] [--db live.db] [--assets a.csv] [--out all.jsonl] [--cert c --key k]
python3 -m livewatch ship --server URL --agent NAME [--keys keys.json] [--state state.json] FILE..."""
import argparse
import json
import os
import secrets

from .server import App, make_server
from .ship import follow


def load(path):
    if not os.path.exists(path):
        return {}
    with open(path) as fh:
        return json.load(fh)


def main():
    ap = argparse.ArgumentParser(prog="live-watch", usage=__doc__)
    ap.add_argument("cmd", choices=["keygen", "serve", "ship"])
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
    a = ap.parse_args()
    if a.cmd == "keygen":
        if not a.agent:
            ap.error("--agent is needed")
        keys = load(a.keys)
        keys[a.agent] = secrets.token_hex(32)
        with open(os.open(a.keys, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
            json.dump(keys, fh, indent=1)
        print(f"key for {a.agent} written to {a.keys}")
    elif a.cmd == "serve":
        token = os.environ.get("LIVEWATCH_TOKEN") or secrets.token_urlsafe(24)
        app = App(load(a.keys), token, a.db, a.assets, a.out)
        print(f"listening on {a.host}:{a.port}\nviewer token: {token}")
        make_server(app, a.host, a.port, a.cert, a.key).serve_forever()
    else:
        follow(a.server, a.agent, load(a.keys)[a.agent], a.files, a.state)


main()
