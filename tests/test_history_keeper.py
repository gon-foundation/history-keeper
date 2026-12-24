import json
import os
import shutil
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from history_keeper import (Anchor, Journal, decayed, durability, sign_tree_head, time_fact, tree_head_digest,
                            verify_rfc3161, verify_tree_head)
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


def _a(op, token, time, status="verified", org=None):
    return Anchor(op, "rfc3161", token, time, status, signer_org=org or op)


def test_time_needs_two_independent_operators():
    a = [_a("A", "x", "2026-10-13T10:00:00Z"), _a("A", "y", "2026-10-13T09:00:00Z")]
    assert time_fact(a)["state"] == "Probabilistic Assessment"  # one operator, however many tokens
    a.append(_a("B", "z", "2026-10-13T10:00:05Z"))
    f = time_fact(a)
    assert f["state"] == "Confirmed" and f["existed_no_later_than"] == "2026-10-13T10:00:05Z"
    a.append(_a("C", "w", "2026-10-13T10:00:01Z", "failed: token does not verify"))
    assert time_fact(a)["independent_operators"] == 2  # a failed token never counts


def test_backdating_by_one_authority_does_not_move_the_time():
    a = [_a("Honest1", "x", "2026-10-13T10:00:00Z"), _a("Honest2", "y", "2026-10-13T10:00:02Z"),
         _a("Backdater", "z", "2020-01-01T00:00:00Z")]
    assert time_fact(a)["existed_no_later_than"] == "2026-10-13T10:00:00Z"


def test_state_is_not_called_verified_fact():
    f = time_fact([_a("A", "x", "2026-10-13T10:00:00Z"), _a("B", "y", "2026-10-13T10:00:01Z")])
    assert f["state"] == "Confirmed" and "Verified Fact" not in str(f)


def test_one_token_under_two_names_counts_once():
    a = [_a("DigiCert", "same", "2026-10-13T10:00:00Z", org="DigiCert, Inc."),
         _a("Sectigo", "same", "2026-10-13T10:00:00Z", org="DigiCert, Inc.")]
    assert time_fact(a)["independent_operators"] == 1


def test_operators_are_counted_by_certificate_not_by_name():
    a = [_a("A", "x", "2026-10-13T10:00:00Z", org="DigiCert, Inc."),
         _a("B", "y", "2026-10-13T10:00:01Z", org="DigiCert, Inc.")]
    assert time_fact(a)["independent_operators"] == 1


def test_anchor_without_signer_from_certificate_never_counts():
    a = [Anchor("A", "rfc3161", "x", "2026-10-13T10:00:00Z", "verified"),
         Anchor("B", "rfc3161", "y", "2026-10-13T10:00:01Z", "verified")]
    assert time_fact(a)["independent_operators"] == 0


EURAU = Path(__file__).resolve().parent.parent / "journals" / "eurau-2026-10"
needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")


def _eurau():
    head = json.loads((EURAU / "tree-head.json").read_text())
    return tree_head_digest(head), json.loads((EURAU / "anchors.json").read_text())


@needs_openssl
def test_real_token_under_another_name_is_refused():
    digest, anchors = _eurau()
    digi = next(a for a in anchors if a["operator"] == "DigiCert")
    ok = verify_rfc3161(Anchor("DigiCert", "rfc3161", digi["token_b64"]), digest)
    assert ok.status == "verified" and ok.signer_org.startswith("DigiCert")
    bad = verify_rfc3161(Anchor("Sectigo", "rfc3161", digi["token_b64"]), digest)
    assert bad.status.startswith("failed: operator") and bad.time is None
    assert time_fact([ok, bad])["independent_operators"] == 1


@needs_openssl
def test_eurau_journal_time_is_still_confirmed_by_three():
    digest, anchors = _eurau()
    v = [verify_rfc3161(Anchor(a["operator"], a["kind"], a["token_b64"]), digest) for a in anchors]
    f = time_fact(v)
    assert f["state"] == "Confirmed" and f["independent_operators"] == 3


def test_decay_halves_evidence():
    d0 = decayed(0.9, 0.1, 0)
    d1 = decayed(0.9, 0.1, 30, half_life_days=30)
    assert abs(d0["expected"] - 0.9) < 1e-12 and d1["uncertainty"] > d0["uncertainty"] and d1["expected"] < 0.9
    assert decayed(0.9, 0.1, 10_000)["expected"] == pytest.approx(0.5, abs=1e-3)
