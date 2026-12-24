"""The agent side: follow alert files and send new lines. Only advances once the server has them."""
import json
import os
import secrets
import ssl
import time
import urllib.error
import urllib.request

from .sign import signature

CHUNK, MAX_LINE, MAX_LINES = 400_000, 1_000_000, 2000     # the server takes MAX_LINE bytes and MAX_LINES lines


def send(server, agent, secret, body, context=None):
    when, nonce = str(time.time()), secrets.token_hex(12)
    req = urllib.request.Request(server.rstrip("/") + "/ingest", data=body, method="POST", headers={
        "X-Agent": agent, "X-Time": when, "X-Nonce": nonce, "X-Signature": signature(secret, when, nonce, body)})
    with urllib.request.urlopen(req, timeout=10, context=context) as res:
        return json.load(res)


def once(server, agent, secret, files, offsets, context=None):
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
            chunk = fh.read(CHUNK)
            if len(chunk) == CHUNK and b"\n" not in chunk:       # one line longer than a chunk
                chunk += fh.readline(MAX_LINE + 1 - CHUNK)
                if len(chunk) > MAX_LINE:                        # too long to ever be accepted: step over it
                    part = chunk
                    while part and not part.endswith(b"\n"):
                        part = fh.readline(CHUNK)
                    if part:
                        print(f"skipped a line over {MAX_LINE:,} bytes in {path}")
                        offsets[path] = fh.tell()
                    continue
        lines = chunk.split(b"\n")[:-1][:MAX_LINES]             # only whole lines, and only what one request may hold
        end = sum(len(x) + 1 for x in lines)
        if not end:
            continue
        send(server, agent, secret, chunk[:end], context)
        offsets[path] = at + end
        sent += len(lines)
    return sent


def follow(server, agent, secret, files, state, every=2.0, forever=True, cafile=None):
    """cafile: trust this certificate for the server, for a self-signed one. Certificates are always checked."""
    context = ssl.create_default_context(cafile=cafile) if cafile else None
    offsets, beat = {}, 0.0
    if state and os.path.exists(state):
        with open(state) as fh:
            offsets = json.load(fh)
    while True:
        try:
            if once(server, agent, secret, files, offsets, context):
                beat = time.time()
            elif time.time() - beat >= 60:                 # nothing to say: still report in, so silence means something
                send(server, agent, secret, b"", context)
                beat = time.time()
            if state:
                with open(state, "w") as fh:
                    json.dump(offsets, fh)
        except (urllib.error.URLError, OSError) as e:
            print(f"could not send, will retry: {e}")
        if not forever:
            return offsets
        time.sleep(every)
