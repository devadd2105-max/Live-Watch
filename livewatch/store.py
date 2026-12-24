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
