#!/usr/bin/env python3
"""Verify a History Keeper journal without trusting its keeper.

    python tools/verify.py journals/eurau-2026-10

Checks: the chain of entries; the tree head signature against the published key; that the journal
matches the tree head (no rewritten history); every time anchor against trusted roots and against
the tree head; the time rule (at least two independent authorities). Then prints the durability of
every claim. Exit status 1 on any problem.
"""

import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from history_keeper import Anchor, Journal, durability, time_fact, tree_head_digest, verify_rfc3161, verify_tree_head  # noqa: E402


def main(d: Path) -> int:
    head = json.loads((d / "tree-head.json").read_text())
    j = Journal.load(head["journal_id"], d / "journal.jsonl")
    pub = base64.b64decode(json.loads((ROOT / "keys" / "history-keeper.json").read_text())["public_key"])
    problems = j.check_chain() + verify_tree_head(head, pub, j)
    digest = tree_head_digest(head)
    anchors = [verify_rfc3161(Anchor(a["operator"], a["kind"], a["token_b64"]), digest)
               for a in json.loads((d / "anchors.json").read_text())]
    fact = time_fact(anchors)
    for a in anchors:
        print(f"anchor {a.operator:10} {a.status:9} {a.time}")
    print(f"time of the tree head: {fact['state']}, existed no later than {fact['existed_no_later_than']} "
          f"({fact['independent_operators']} independent authorities)")
    if fact["state"] != "Verified Fact":
        problems.append("time is not established by two independent authorities")
    print(f"journal {head['journal_id']}: {len(j.entries)} entries, root {head['root']}")
    for claim in sorted({e.claim_id for e in j.entries}):
        print(f"  {claim}: {durability(j.history(claim))}")
    for p in problems:
        print("PROBLEM:", p)
    print("OK" if not problems else "FAILED")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))
