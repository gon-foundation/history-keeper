import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from history_keeper import Anchor, Journal, decayed, durability, sign_tree_head, time_fact, verify_tree_head
from history_keeper import merkle


def test_rfc6962_reference_root():
    data = [b"", bytes.fromhex("00"), bytes.fromhex("10"), bytes.fromhex("2021"), bytes.fromhex("3031"),
            bytes.fromhex("40414243"), bytes.fromhex("5051525354555657"), bytes.fromhex("606162636465666768696a6b6c6d6e6f")]
    assert merkle.root([merkle.leaf_hash(d) for d in data]).hex() == \
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"


@pytest.mark.parametrize("n", list(range(1, 34)))
def test_inclusion_proofs(n):
    leaves = [merkle.leaf_hash(os.urandom(8)) for _ in range(n)]
    r = merkle.root(leaves)
    for i in range(n):
        assert merkle.verify_inclusion(leaves[i], i, n, merkle.inclusion_proof(leaves, i), r)
        assert not merkle.verify_inclusion(merkle.leaf_hash(b"other"), i, n, merkle.inclusion_proof(leaves, i), r)


def journal():
    j = Journal("t")
    j.append("c", "verified", "2026-10-01T00:00:00Z", "s", graviteron={"expected": 0.9, "uncertainty": 0.1})
    j.append("c", "contradicted", "2026-10-02T00:00:00Z", "stale quote")
    j.append("c", "corrected", "2026-10-02T01:00:00Z", "entry 1 was stale", corrects=1)
    j.append("c", "reverified", "2026-10-09T00:00:00Z", "s")
    return j


def test_chain_and_tamper_detection():
    j = journal()
    assert j.check_chain() == []
    k = Ed25519PrivateKey.generate()
    pk = k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    head = sign_tree_head(j, k, "2026-10-13T00:00:00Z")
    assert verify_tree_head(head, pk, j) == []
    j.entries[1].statement = "rewritten"
    assert verify_tree_head(head, pk, j)
    assert j.check_chain()  # the chain breaks at the next entry


def test_append_only_rules():
    j = journal()
    with pytest.raises(ValueError):
        j.append("c", "corrected", "2026-10-10T00:00:00Z", "no target")
    with pytest.raises(ValueError):
        j.append("c", "forgotten", "2026-10-10T00:00:00Z", "unknown event")
    head_before = j.root(3)
    j.append("c", "verified", "2026-10-10T00:00:00Z", "more")
    assert j.root(3) == head_before  # appending never changes an earlier tree


def test_corrected_contradiction_no_longer_counts_but_stays_visible():
    j = journal()
    d = durability(j.history("c"))
    assert d["times_contradicted_or_degraded"] == 0 and d["corrected_events"] == 1
    assert d["checks_since_last_contradiction"] == 2 and d["standing_for_days"] == 8
    assert len(j.history("c")) == 4


def test_time_needs_two_independent_operators():
    a = [Anchor("A", "rfc3161", "x", "2026-10-13T10:00:00Z", "verified"),
         Anchor("A", "rfc3161", "y", "2026-10-13T09:00:00Z", "verified")]
    assert time_fact(a)["state"] == "Probabilistic Assessment"  # one operator, however many tokens
    a.append(Anchor("B", "rfc3161", "z", "2026-10-13T10:00:05Z", "verified"))
    f = time_fact(a)
    assert f["state"] == "Verified Fact" and f["existed_no_later_than"] == "2026-10-13T10:00:05Z"
    a.append(Anchor("C", "rfc3161", "w", "2026-10-13T10:00:01Z", "failed: token does not verify"))
    assert time_fact(a)["independent_operators"] == 2  # a failed token never counts


def test_backdating_by_one_authority_does_not_move_the_time():
    a = [Anchor("Honest1", "rfc3161", "x", "2026-10-13T10:00:00Z", "verified"),
         Anchor("Honest2", "rfc3161", "y", "2026-10-13T10:00:02Z", "verified"),
         Anchor("Backdater", "rfc3161", "z", "2020-01-01T00:00:00Z", "verified")]
    assert time_fact(a)["existed_no_later_than"] == "2026-10-13T10:00:00Z"


def test_decay_halves_evidence():
    d0 = decayed(0.9, 0.1, 0)
    d1 = decayed(0.9, 0.1, 30, half_life_days=30)
    assert abs(d0["expected"] - 0.9) < 1e-12 and d1["uncertainty"] > d0["uncertainty"] and d1["expected"] < 0.9
    assert decayed(0.9, 0.1, 10_000)["expected"] == pytest.approx(0.5, abs=1e-3)
