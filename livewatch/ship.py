"""The agent side: follow alert files and send new lines. Only advances once the server has them."""
import json
import os
import secrets
import time
import urllib.error
import urllib.request

from .sign import signature


def send(server, agent, secret, body):
    when, nonce = str(time.time()), secrets.token_hex(12)
    req = urllib.request.Request(server.rstrip("/") + "/ingest", data=body, method="POST", headers={
        "X-Agent": agent, "X-Time": when, "X-Nonce": nonce, "X-Signature": signature(secret, when, nonce, body)})
    with urllib.request.urlopen(req, timeout=10) as res:
        return json.load(res)


def once(server, agent, secret, files, offsets):
    sent = 0
    for path in files:
        try:
            size = os.path.getsize(path)
        except OSError:
            continue
        at = offsets.get(path, 0)
        if size < at:                  # rotated or truncated
            at = 0
        with open(path, "rb") as fh:
            fh.seek(at)
            chunk = fh.read(400_000)
        end = chunk.rfind(b"\n") + 1   # only whole lines
        if not end:
            continue
        send(server, agent, secret, chunk[:end])
        offsets[path] = at + end
        sent += chunk[:end].count(b"\n")
    return sent


def follow(server, agent, secret, files, state, every=2.0, forever=True):
    offsets = {}
    if state and os.path.exists(state):
        with open(state) as fh:
            offsets = json.load(fh)
    while True:
        try:
            once(server, agent, secret, files, offsets)
            if state:
                with open(state, "w") as fh:
                    json.dump(offsets, fh)
        except (urllib.error.URLError, OSError) as e:
            print(f"could not send, will retry: {e}")
        if not forever:
            return offsets
        time.sleep(every)
