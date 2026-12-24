"""The hub's own protection: who may do what, an audit trail that shows tampering, and the life of an incident."""
import hashlib
import hmac
import json
import time

ROLES = ("viewer", "analyst", "admin")
# an incident moves along these steps; each entry is (steps it may come from, lowest role allowed to make the move)
STEPS = {
    "validated": (("detected",), "analyst"),
    "classified": (("validated",), "analyst"),
    "contained": (("classified",), "admin"),            # containment disrupts people, so a second role approves it
    "investigating": (("classified", "contained"), "analyst"),
    "recovered": (("contained", "investigating"), "admin"),
    "closed": (("recovered",), "admin"),                # needs the post-incident review as its note
    "false_positive": (("detected", "validated", "classified"), "analyst"),
}


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def who(users, viewer_token, header):
    """(name, role) behind an Authorization header, or None. Only hashes of users' tokens are kept."""
    if not header.startswith("Bearer "):
        return None
    token = header[7:]
    if viewer_token and hmac.compare_digest(token.encode(), viewer_token.encode()):
        return "viewer", "viewer"
    found, mine = None, digest(token)
    for name, u in users.items():
        if hmac.compare_digest(str(u.get("token_sha256", "")).encode(), mine.encode()) and u.get("role") in ROLES:
            found = name, u["role"]
    return found


def allowed(current, new, role, note):
    """None if the move is allowed, otherwise the reason it is not."""
    if new not in STEPS:
        return "unknown status"
    came_from, needed = STEPS[new]
    if current not in came_from:
        return f"cannot go from {current} to {new}"
    if ROLES.index(role) < ROLES.index(needed):
        return f"{new} needs the {needed} role"
    if new in ("closed", "false_positive") and not note.strip():
        return f"{new} needs a note saying why"
    return None


def chain(prev, at, actor, action, detail):
    return hashlib.sha256(json.dumps([prev, at, actor, action, detail]).encode()).hexdigest()


class Audit:
    """Each row holds the hash of the row before it, so editing or removing a row in the middle shows.
    Cutting rows off the end does not show by itself: keep the last hash somewhere else and compare."""
    def __init__(self, db, lock):
        self.db, self.lock = db, lock
        with self.lock, self.db:
            self.db.execute("create table if not exists audit(seq integer primary key, at real, actor text, action text, detail text, hash text)")

    def add(self, actor, action, detail=""):
        with self.lock, self.db:
            last = self.db.execute("select hash from audit order by seq desc limit 1").fetchone()
            at = round(time.time(), 3)
            self.db.execute("insert into audit(at, actor, action, detail, hash) values(?,?,?,?,?)",
                            (at, actor, action, detail, chain(last[0] if last else "", at, actor, action, detail)))

    def verify(self):
        """(number of rows, last hash), or raises ValueError naming the first row that does not fit."""
        prev, n = "", 0
        with self.lock:
            rows = self.db.execute("select seq, at, actor, action, detail, hash from audit order by seq").fetchall()
        for seq, at, actor, action, detail, h in rows:
            n += 1
            if seq != n or h != chain(prev, at, actor, action, detail):
                raise ValueError(f"audit trail broken at row {n}")
            prev = h
        return n, prev
