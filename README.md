<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Live-Watch: alerts as they happen, joined into incidents" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Live-Watch/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Live-Watch

Collects alerts as they happen, joins them into incidents and shows them in a browser. Python 3.10+, no other packages.

```
python3 -m livewatch keygen --agent laptop
python3 -m livewatch serve --out all-alerts.jsonl       # prints a viewer token; open http://127.0.0.1:8787
python3 -m livewatch ship --agent laptop ../../some-alerts.jsonl
python3 -m livewatch user --name dev --role admin        # prints that person's token once
LIVEWATCH_TOKEN=... python3 -m livewatch case --incident CASE_ID --status validated
python3 -m unittest discover -s tests
```

To join alerts into incidents it needs [Defence-Hub](https://github.com/devadd2105-max/Defence-Hub): run it from inside that repo, or clone Defence-Hub into the same folder as this one. On its own it still collects and lists them.

## How it protects itself
- Each person can have their own token with a role (viewer, analyst or admin). Only hashes are stored.
- An incident moves through fixed steps, and containment, recovery and closing need the admin role.
- Changes are written to a hash-chained audit trail: `python3 -m livewatch audit` checks it.
- A revoked or rotated agent key takes effect without a restart. An agent silent for 10 minutes raises an alert.
- `backup` takes a safe copy while running; `purge --days N` applies a retention limit.
- Each agent signs every request with its own key (HMAC-SHA256). Old, repeated and unsigned requests are refused.
- Reading needs a separate viewer token.
- It listens on your own machine only, unless you give it a TLS certificate.

## Limits
- One process and one SQLite file. It is for a lab or a few machines, not a company.
- It re-joins the latest 5,000 alerts each time something new arrives.
- The agent sends at most 2,000 lines per file every two seconds. A single line over 1,000,000 bytes is skipped, and the agent prints that it did.
- A stolen agent key lets an attacker send false alerts until you revoke or replace the key.
- Whoever controls the server machine can rewrite the whole audit trail. Keep its last hash somewhere else.
- There is no second server: if this one stops, agents keep their place and send once it returns, but nobody is warned that it stopped.
- Shipping is over plain HTTP on the same machine. Across a network, use `--cert` and `--key`.
