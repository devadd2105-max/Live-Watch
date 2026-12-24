import json
import os
import secrets
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from livewatch.guard import digest  # noqa: E402
from livewatch.server import SILENT_AFTER, App, make_server  # noqa: E402
from livewatch.sign import signature  # noqa: E402
from livewatch.store import Store  # noqa: E402

KEY = "k" * 64
ALERT = json.dumps({"schema": "defence-alert/1", "tool": "log-lens", "layer": "identity", "time": "2026-11-20T01:00:00+00:00",
                    "severity": "high", "title": "signed in after failures", "technique": "T1078", "host": "srv-1",
                    "user": "ci", "ip": "198.51.100.7", "entity": "", "evidence": "", "next_step": ""}).encode() + b"\n"
USERS = {"ana": {"role": "analyst", "token_sha256": digest("ana-token")},
         "adi": {"role": "admin", "token_sha256": digest("adi-token")}}


class Guard(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.keys = os.path.join(self.dir.name, "keys.json")
        self.write_keys({"a1": KEY})
        self.app = App(self.keys, "view", users=USERS)
        self.server = make_server(self.app, port=0)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.app.store.db.close()
        self.dir.cleanup()

    def write_keys(self, keys):
        with open(self.keys, "w") as fh:
            json.dump(keys, fh)

    def call(self, path, body, headers):
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url + path, data=body, headers=headers)) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def ship(self, body=ALERT):
        when, nonce = str(time.time()), secrets.token_hex(8)
        return self.call("/ingest", body, {"X-Agent": "a1", "X-Time": when, "X-Nonce": nonce,
                                           "X-Signature": signature(KEY, when, nonce, body)})[0]

    def move(self, token, status, note=""):
        incident = self.app.incidents()["incidents"][0]["case_id"]
        body = json.dumps({"incident": incident, "status": status, "note": note}).encode()
        return self.call("/api/case", body, {"Authorization": "Bearer " + token})[0]

    def test_revoked_key_stops_working_without_restart(self):
        self.assertEqual(self.ship(), 200)
        time.sleep(0.02)
        self.write_keys({})
        self.assertEqual(self.ship(), 401)

    def test_roles_and_steps(self):
        self.ship()
        self.assertEqual(self.move("view", "validated"), 409)           # a viewer only reads
        self.assertEqual(self.move("nobody", "validated"), 401)
        self.assertEqual(self.move("ana-token", "contained"), 409)      # steps cannot be skipped
        self.assertEqual(self.move("ana-token", "validated"), 200)
        self.assertEqual(self.move("ana-token", "classified"), 200)
        self.assertEqual(self.move("ana-token", "contained"), 409)      # containment needs an admin
        self.assertEqual(self.move("adi-token", "contained"), 200)
        self.assertEqual(self.move("adi-token", "recovered"), 200)
        self.assertEqual(self.move("adi-token", "closed"), 409)         # closing needs the review
        self.assertEqual(self.move("adi-token", "closed", "key rotated, rule added"), 200)
        self.assertEqual(self.app.incidents()["incidents"][0]["case"]["status"], "closed")

    def test_audit_chain_shows_tampering(self):
        for n in range(3):
            self.app.audit.add("adi", "test", str(n))
        self.assertEqual(self.app.audit.verify()[0], 3)
        with self.app.store.db:
            self.app.store.db.execute("update audit set detail='x' where seq=2")
        with self.assertRaises(ValueError):
            self.app.audit.verify()

    def test_silent_agent_is_reported_once(self):
        self.ship(b"")
        later = time.time() + SILENT_AFTER + 1
        self.app.silent(later)
        self.app.silent(later + 60)
        self.assertEqual([a["title"] for a in self.app.store.recent()], ["monitoring agent has gone silent"])

    def test_backup_and_retention(self):
        self.ship()
        copy = os.path.join(self.dir.name, "copy.db")
        self.app.store.backup(copy)
        with self.app.store.db:
            self.app.store.db.execute("update alerts set received = received - 40 * 86400")
        self.assertEqual(self.app.store.purge(30), 1)
        kept = Store(copy)
        self.assertEqual(len(kept.recent()), 1)
        kept.db.close()


if __name__ == "__main__":
    unittest.main()
