import contextlib
import io
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from livewatch import ship  # noqa: E402
from livewatch.server import App, make_server  # noqa: E402
from livewatch.sign import signature  # noqa: E402


def alert(**kw):
    a = {"schema": "defence-alert/1", "tool": "log-lens", "layer": "identity", "time": "2026-11-20T01:00:00+00:00", "severity": "high",
         "title": "signed in after failures", "technique": "T1078", "host": "srv-1", "user": "ci", "ip": "198.51.100.7",
         "entity": "", "evidence": "", "next_step": ""}
    a.update(kw)
    return json.dumps(a).encode() + b"\n"


class Live(unittest.TestCase):
    def setUp(self):
        self.app = App({"a1": "k" * 64}, "view")
        self.server = make_server(self.app, port=0)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.app.store.db.close()

    def post(self, body, secret="k" * 64, when=None, nonce=None):
        when, nonce = str(when or time.time()), nonce or secrets.token_hex(8)
        req = urllib.request.Request(self.url + "/ingest", data=body, headers={
            "X-Agent": "a1", "X-Time": when, "X-Nonce": nonce, "X-Signature": signature(secret, when, nonce, body)})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, None

    def test_signed_alert_is_joined(self):
        if not self.app.hub:
            self.skipTest("joining needs Defence-Hub beside this folder")
        self.assertEqual(self.post(alert())[1]["accepted"], 1)
        self.post(alert(tool="file-sentry", layer="endpoint", technique="T1053.003", title="new cron", ip="", time="2026-11-20T01:30:00+00:00"))
        incidents = self.app.incidents()["incidents"]
        self.assertEqual(len(incidents), 1)
        self.assertEqual(len(incidents[0]["alerts"]), 2)

    def test_forged_old_and_replayed_are_refused(self):
        self.assertEqual(self.post(alert(), secret="x" * 64)[0], 401)
        self.assertEqual(self.post(alert(), when=time.time() - 3600)[0], 401)
        self.assertEqual(self.post(alert(), nonce="same")[0], 200)
        self.assertEqual(self.post(alert(), nonce="same")[0], 401)

    def test_junk_and_duplicates(self):
        got = self.post(b"not json\n[1]\n" + alert() + alert())[1]
        self.assertEqual((got["accepted"], got["duplicates"], got["rejected"]), (1, 1, 2))

    def test_read_needs_token(self):
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(self.url + "/api/incidents")
        self.assertEqual(e.exception.code, 401)

    def test_shipper_sends_whole_lines_once(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(alert() + b'{"half')
        offsets = {}
        self.assertEqual(ship.once(self.url, "a1", "k" * 64, [fh.name], offsets), 1)
        self.assertEqual(ship.once(self.url, "a1", "k" * 64, [fh.name], offsets), 0)
        os.unlink(fh.name)

    def test_more_than_one_request_of_lines_all_arrive(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(b"".join(b'{"schema": "defence-alert/1", "title": "a%d"}\n' % i for i in range(2100)))
        offsets = {}
        first = ship.once(self.url, "a1", "k" * 64, [fh.name], offsets)
        second = ship.once(self.url, "a1", "k" * 64, [fh.name], offsets)
        self.assertEqual((first, second), (2000, 100))
        self.assertEqual(len(self.app.store.recent(10_000)), 2100)
        os.unlink(fh.name)

    def test_long_line_does_not_stall_the_file(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(alert(title="long", evidence="x" * 500_000) + alert(title="huge", evidence="x" * 1_200_000) + alert(title="after"))
        offsets = {}
        with contextlib.redirect_stdout(io.StringIO()):
            for _ in range(5):
                ship.once(self.url, "a1", "k" * 64, [fh.name], offsets)
        self.assertEqual(sorted(a["title"] for a in self.app.store.recent()), ["after", "long"])
        self.assertEqual(offsets[fh.name], os.path.getsize(fh.name))
        os.unlink(fh.name)

    def test_server_counts_lines_it_drops_and_splits_only_on_newlines(self):
        a = alert(title="one\u2028line")
        a = (json.dumps(json.loads(a), ensure_ascii=False) + "\n").encode()
        self.assertEqual(self.post(a)[1], {"accepted": 1, "duplicates": 0, "rejected": 0, "dropped": 0})
        self.assertEqual(self.post(b"{}\n" * 2005)[1]["dropped"], 5)

    def test_network_listen_needs_tls(self):
        with self.assertRaises(SystemExit):
            make_server(self.app, host="0.0.0.0", port=0)


if __name__ == "__main__":
    unittest.main()
