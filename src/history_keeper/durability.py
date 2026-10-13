"""Time confirms truth: durability of a claim and decay of evidence that is not renewed.

Two measures computed from a claim's history in the journal:

* durability: how many times the claim was re-verified, over how long, and whether it was ever
  contradicted or degraded since. A claim that withstands repeated independent checks over a long
  time has earned more than one checked once.
* decayed Graviteron: evidence loses weight as it ages. Expressed in Subjective Logic evidence
  units, each unit halves every `half_life_days`; the opinion drifts back to uncertainty unless
  fresh evidence arrives. This is CANON-NSD-007 (re-verification over time) as a number.
"""

from datetime import datetime
from typing import Dict, List

from .journal import Entry

W = 2.0  # Subjective Logic prior weight, as in Graviteron


def _t(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def durability(history: List[Entry]) -> Dict[str, object]:
    checks = [e for e in history if e.event in ("verified", "reverified")]
    corrected = {e.corrects for e in history if e.event == "corrected"}
    # an event against the claim that a later entry corrected (e.g. a stale quote) stays in the
    # journal but no longer counts against the claim
    against = [e for e in history if e.event in ("contradicted", "degraded", "revoked") and e.seq not in corrected]
    last_against = max((_t(e.at) for e in against), default=None)
    standing = [e for e in checks if last_against is None or _t(e.at) > last_against]
    span = (_t(standing[-1].at) - _t(standing[0].at)).days if len(standing) > 1 else 0
    return {"checks_passed": len(checks), "times_contradicted_or_degraded": len(against),
            "corrected_events": len(corrected),
            "checks_since_last_contradiction": len(standing), "standing_for_days": span,
            "last_event": history[-1].event if history else None}


def decayed(expected: float, uncertainty: float, age_days: float, half_life_days: float = 30.0) -> Dict[str, float]:
    """Age an opinion: convert to evidence, halve it every half life, convert back (base rate 0.5)."""
    if uncertainty <= 0:
        raise ValueError("uncertainty must be positive")
    b = expected - 0.5 * uncertainty
    d = 1.0 - b - uncertainty
    r, s = W * b / uncertainty, W * d / uncertainty
    f = 0.5 ** (max(age_days, 0.0) / half_life_days)
    r, s = r * f, s * f
    n = r + s + W
    return {"expected": (r + 0.5 * W) / n, "uncertainty": W / n}
