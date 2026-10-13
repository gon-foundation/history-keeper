#!/usr/bin/env python3
"""Build the first real History Keeper journal: 30 days of EURAU at par, venue by venue.

Source: the data snapshot of the Graviteron EURAU venue study (copied into source/, with the
SHA-256 sums of that study). For every venue and every day with trades, the share of traded hours
whose price was within 25 bps of the Chainlink EUR/USD reference decides the event:
  first day with trades: "verified" if the share is at least 0.8, otherwise "contradicted";
  later days:            "reverified" if at least 0.8, otherwise "degraded".
The claim of a venue is "EURAU trades at par (within 25 bps of EUR/USD) on <venue>".

Then: sign a tree head with the History Keeper key, anchor it with three independent RFC 3161
authorities, and apply the time rule. Output in journals/eurau-2026-10/.
"""

import hashlib
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from history_keeper import DEFAULT_TSAS, Journal, request_rfc3161, sign_tree_head, time_fact  # noqa: E402
from history_keeper import tree_head_digest, verify_rfc3161  # noqa: E402

OUT = ROOT / "journals" / "eurau-2026-10"
SRC = OUT / "source"
KEY = Path.home() / ".gravit" / "history-keeper-ed25519.pem"  # private key, never in the repository
TOL, PASS = 0.0025, 0.8


def main():
    for line in (SRC / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split()
        if (SRC / name).exists() and hashlib.sha256((SRC / name).read_bytes()).hexdigest() != digest:
            raise SystemExit(f"{name} does not match SHA256SUMS")
    venues = json.loads((SRC / "venues.json").read_text())
    rounds = json.loads((SRC / "chainlink_eur_usd.json").read_text())["rounds"]

    def ref_at(t):
        r = [x for x in rounds if x["updated_at"] <= t]
        return r[-1]["answer"]

    events = []  # (time, venue, day, share, hours)
    for v in sorted(venues):
        by_day = defaultdict(list)
        for h, _o, _hi, _lo, close, _vol in venues[v]["ohlcv_hour_usd"]:
            by_day[datetime.fromtimestamp(h, timezone.utc).strftime("%Y-%m-%d")].append(abs(close / ref_at(h + 3599) - 1) <= TOL)
        for day, ok in sorted(by_day.items()):
            events.append((day, v, sum(ok) / len(ok), len(ok)))
    j = Journal("gravit/eurau-at-par/2026-10")
    started = set()
    for day, v, share, n in sorted(events):
        claim = f"EURAU-at-par/{v}"
        good = share >= PASS
        if claim not in started:
            event = "verified" if good else "contradicted"
            started.add(claim)
        else:
            event = "reverified" if good else "degraded"
        j.append(claim, event, f"{day}T23:59:59Z",
                 f"EURAU traded within 25 bps of Chainlink EUR/USD on {v} in {round(100 * share)} % of {n} traded hours on {day}",
                 evidence={"source_sha256": "see source/SHA256SUMS", "traded_hours": n, "share_within_25bps": round(share, 4)})
    key = load_pem_private_key(KEY.read_bytes(), password=None)
    head = sign_tree_head(j, key, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    digest = tree_head_digest(head)
    anchors = [verify_rfc3161(request_rfc3161(digest, op, url), digest) for op, url in DEFAULT_TSAS.items()]
    OUT.mkdir(parents=True, exist_ok=True)
    j.save(OUT / "journal.jsonl")
    (OUT / "tree-head.json").write_text(json.dumps(head, indent=1, sort_keys=True) + "\n")
    (OUT / "anchors.json").write_text(json.dumps([a.as_dict() for a in anchors], indent=1, sort_keys=True) + "\n")
    fact = time_fact(anchors)
    (OUT / "time-fact.json").write_text(json.dumps(fact, indent=1, sort_keys=True) + "\n")
    print(f"{len(j.entries)} entries, root {head['root'][:16]}, time: {fact}")


if __name__ == "__main__":
    main()
