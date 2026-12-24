import hashlib
import json
import sqlite3
import threading
import time


class Store:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("create table if not exists alerts(id text primary key, agent text, received real, body text)")
        self.db.execute("create table if not exists nonces(agent text, nonce text, at real, primary key(agent, nonce))")
        with self.lock, self.db:
            self.db.execute("create table if not exists seen(agent text primary key, at real, silent integer)")
            self.db.execute("create table if not exists cases(anchor text primary key, status text, actor text, note text, at real)")
        self.version = 0

    def fresh_nonce(self, agent, nonce, window):
        with self.lock, self.db:
            self.db.execute("delete from nonces where at < ?", (time.time() - 2 * window,))
            try:
                self.db.execute("insert into nonces values(?,?,?)", (agent, nonce, time.time()))
                return True
            except sqlite3.IntegrityError:
                return False

    def add(self, agent, alerts):
        """Store alerts, ignoring ones this agent already sent. Returns the new ones."""
        new = []
        with self.lock, self.db:
            for a in alerts:
                body = json.dumps(a, sort_keys=True)
                key = hashlib.sha256(f"{agent}\n{body}".encode()).hexdigest()
                if self.db.execute("insert or ignore into alerts values(?,?,?,?)", (key, agent, time.time(), body)).rowcount:
                    new.append(a)
            if new:
                self.version += 1
        return new

    def recent(self, limit=5000):
        with self.lock:
            rows = self.db.execute("select id, body from alerts order by received desc limit ?", (limit,)).fetchall()
        return [dict(json.loads(body), _id=key[:12]) for key, body in rows]

    def heard(self, agent):
        with self.lock, self.db:
            self.db.execute("insert or replace into seen values(?,?,0)", (agent, time.time()))

    def agents(self):
        with self.lock:
            return self.db.execute("select agent, at, silent from seen order by agent").fetchall()

    def mark_silent(self, agent):
        with self.lock, self.db:
            self.db.execute("update seen set silent=1 where agent=?", (agent,))

    def cases(self):
        with self.lock:
            rows = self.db.execute("select anchor, status, actor, note, at from cases").fetchall()
        return {a: {"status": s, "by": w, "note": n, "at": t} for a, s, w, n, t in rows}

    def set_case(self, anchor, status, actor, note):
        with self.lock, self.db:
            self.db.execute("insert or replace into cases values(?,?,?,?,?)", (anchor, status, actor, note, time.time()))
        self.version += 1

    def purge(self, days):
        """Retention: delete alerts received more than this many days ago. Returns how many went."""
        with self.lock, self.db:
            n = self.db.execute("delete from alerts where received < ?", (time.time() - days * 86400,)).rowcount
        self.version += 1
        return n

    def backup(self, path):
        """A consistent copy, safe to take while the server is writing."""
        copy = sqlite3.connect(path)
        with self.lock:
            self.db.backup(copy)
        copy.close()
