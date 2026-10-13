"""The journal: the history of claims, append only.

Each entry records one event in the life of a claim: it was verified, degraded, contradicted,
re-verified, revoked, or an earlier entry was corrected. Nothing is ever removed or rewritten:
a correction is a new entry that names the entry it corrects, and both stay readable.
Contradictions are kept side by side, so the journal shows what was believed when.

Entries are chained (each names the hash of the previous one) and form a Merkle tree
(merkle.py). A signed tree head commits to the whole journal at a given size.
"""

import base64
import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import merkle

EVENTS = ("observed", "verified", "degraded", "contradicted", "reverified", "revoked", "corrected")
ZERO = "0" * 64


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass
class Entry:
    seq: int
    claim_id: str
    event: str
    at: str  # time the event happened, YYYY-MM-DDTHH:MM:SSZ (claimed by the writer; anchors bound it)
    statement: str
    decision_id: Optional[str] = None
    graviteron: Optional[Dict[str, float]] = None  # {"expected": .., "uncertainty": ..}
    evidence: Dict[str, object] = field(default_factory=dict)
    corrects: Optional[int] = None  # seq of the entry this one corrects
    prev_hash: str = ZERO

    def bytes(self) -> bytes:
        return canonical(asdict(self))

    def hash(self) -> str:
        return hashlib.sha256(self.bytes()).hexdigest()


class Journal:
    def __init__(self, journal_id: str, entries: Optional[List[Entry]] = None):
        self.journal_id = journal_id
        self.entries: List[Entry] = entries or []

    # --- writing ------------------------------------------------------------------------------
    def append(self, claim_id: str, event: str, at: str, statement: str, **kw) -> Entry:
        if event not in EVENTS:
            raise ValueError(f"event must be one of {EVENTS}")
        if event == "corrected" and kw.get("corrects") is None:
            raise ValueError("a correction must name the entry it corrects")
        if kw.get("corrects") is not None and not 0 <= kw["corrects"] < len(self.entries):
            raise ValueError("corrects must name an existing entry")
        prev = self.entries[-1].hash() if self.entries else ZERO
        e = Entry(seq=len(self.entries), claim_id=claim_id, event=event, at=at, statement=statement, prev_hash=prev, **kw)
        self.entries.append(e)
        return e

    # --- reading ------------------------------------------------------------------------------
    def leaves(self) -> List[bytes]:
        return [merkle.leaf_hash(e.bytes()) for e in self.entries]

    def root(self, size: Optional[int] = None) -> str:
        n = len(self.entries) if size is None else size
        return merkle.root(self.leaves()[:n]).hex()

    def history(self, claim_id: str) -> List[Entry]:
        return [e for e in self.entries if e.claim_id == claim_id]

    def check_chain(self) -> List[str]:
        problems, prev = [], ZERO
        for i, e in enumerate(self.entries):
            if e.seq != i:
                problems.append(f"entry {i}: sequence number {e.seq}")
            if e.prev_hash != prev:
                problems.append(f"entry {i}: chain broken")
            if e.event not in EVENTS:
                problems.append(f"entry {i}: unknown event {e.event}")
            if e.corrects is not None and not 0 <= e.corrects < i:
                problems.append(f"entry {i}: corrects a later or missing entry")
            prev = e.hash()
        return problems

    def inclusion(self, seq: int, size: Optional[int] = None) -> dict:
        n = len(self.entries) if size is None else size
        proof = merkle.inclusion_proof(self.leaves()[:n], seq)
        return {"seq": seq, "tree_size": n, "leaf_hash": self.leaves()[seq].hex(), "path": [p.hex() for p in proof]}

    # --- storage ------------------------------------------------------------------------------
    def save(self, path: Path) -> None:
        path.write_text("".join(json.dumps(asdict(e), sort_keys=True, ensure_ascii=False) + "\n" for e in self.entries))

    @classmethod
    def load(cls, journal_id: str, path: Path) -> "Journal":
        return cls(journal_id, [Entry(**json.loads(line)) for line in path.read_text().splitlines() if line.strip()])


def key_id(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()[:16]


def sign_tree_head(journal: Journal, key: Ed25519PrivateKey, claimed_time: str) -> dict:
    """A tree head commits to the journal at its current size. The time in it is only what the
    writer claims; independent anchors (anchors.py) are what make the time a fact."""
    pk = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    head = {"format": "history-keeper-tree-head-1", "journal_id": journal.journal_id, "tree_size": len(journal.entries),
            "root": journal.root(), "claimed_time": claimed_time, "key_id": key_id(pk)}
    head["signature"] = base64.b64encode(key.sign(canonical(head))).decode()
    return head


def verify_tree_head(head: dict, public_key: bytes, journal: Optional[Journal] = None) -> List[str]:
    problems = []
    body = {k: v for k, v in head.items() if k != "signature"}
    if head.get("key_id") != key_id(public_key):
        problems.append("tree head signed by another key")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(base64.b64decode(head["signature"]), canonical(body))
    except (InvalidSignature, KeyError, ValueError):
        problems.append("tree head signature does not verify")
    if journal is not None:
        if head["tree_size"] > len(journal.entries):
            problems.append("tree head is larger than the journal")
        elif journal.root(head["tree_size"]) != head["root"]:
            problems.append("journal does not match the tree head (rewritten history?)")
    return problems


def tree_head_digest(head: dict) -> bytes:
    """What the anchors timestamp: SHA-256 of the canonical signed tree head."""
    return hashlib.sha256(canonical(head)).digest()
