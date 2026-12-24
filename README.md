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
python3 -m unittest discover -s tests
```

To join alerts into incidents it needs [Defence-Hub](https://github.com/devadd2105-max/Defence-Hub): run it from inside that repo, or clone Defence-Hub into the same folder as this one. On its own it still collects and lists them.

## How it protects itself
- Each agent signs every request with its own key (HMAC-SHA256). Old, repeated and unsigned requests are refused.
- Reading needs a separate viewer token.
- It listens on your own machine only, unless you give it a TLS certificate.

## Limits
- One process and one SQLite file. It is for a lab or a few machines, not a company.
- It re-joins the latest 5,000 alerts each time something new arrives.
- The agent sends at most 2,000 lines per file every two seconds. A single line over 1,000,000 bytes is skipped, and the agent prints that it did.
- A stolen agent key lets an attacker send false alerts until you replace the key.
- Shipping is over plain HTTP on the same machine. Across a network, use `--cert` and `--key`.
