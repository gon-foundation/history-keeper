# History Keeper

**The history of claims, append only, anchored in independently verified time.**

Time stamping tells you that a document existed at a moment. History Keeper keeps the *history of a
claim*: when it was verified and by whom, when it was contradicted or degraded, whether it withstood
later re-verification, and which earlier entries were corrected. Nothing is erased: a correction is a
new entry that names the one it corrects, and both stay readable. Time confirms truth.

## What it does (v0.1)

* **Journal.** Entries are chained and form a Merkle tree hashed as in RFC 9162 (Certificate
  Transparency), with inclusion proofs. A signed tree head commits to the whole journal; changing any
  past entry is detected.
* **Time is confirmed only by independent authorities.** The tree head is time stamped by RFC 3161
  authorities of different companies (DigiCert, Sectigo, GlobalSign). The time is *confirmed* only if
  at least two independent authorities confirm it, and the established time is the second earliest,
  so one authority that backdates cannot make the journal look older. The authority of a token is the
  organisation in its signing certificate, which must match the name the anchor is recorded under;
  one token never counts twice. Tokens are verified at their own time, so they stay checkable after
  certificates expire.
* **Durability and decay.** For each claim: checks passed, contradictions not later corrected, how
  long it has stood since; evidence that is not renewed loses weight over time (half-life), as in
  CANON-NSD-007.

## The first journal: EURAU at par, 30 days of real data

`journals/eurau-2026-10/`: 70 entries, venue by venue and day by day, from public market data
(GeckoTerminal) against the Chainlink EUR/USD reference; anchored on 13 Oct 2026 by DigiCert, Sectigo
and GlobalSign.

```bash
pip install -e .
python tools/verify.py journals/eurau-2026-10     # chain, tree head, time authorities, durability
```

| Claim: EURAU trades within 25 bps of EUR/USD on … | Days passed | Days degraded or contradicted |
|---|---|---|
| Uniswap, Ethereum (EURAU/USDC) | 22 | 2 |
| Base (EURAU/EURC) | 9 | 1 |
| Raydium, Solana (EURAU/USDC) | 4 | 15 |
| Base (EURAU/USDC) | 0 | 17 |

## Relation to standards and to other work

* **IETF SCITT** builds transparency logs with receipts; History Keeper uses the same Merkle
  mathematics and maps onto SCITT concepts ([docs/scitt.md](docs/scitt.md)). What it adds is the
  epistemic state of claims over time and time established by independent authorities.
* **Time stamping** (RFC 3161 authorities, OpenTimestamps, Guardtime KSI) proves existence at a
  time; History Keeper uses it as one ingredient, from several independent sources.
* Gravit components: decisions from the [verifier](https://github.com/gravit-open-network-foundation/verifier),
  measures from [Graviteron](https://github.com/gravit-open-network-foundation/graviteron).

## Honest status

* Version 0.1. JSON encoding; COSE encoding for SCITT is not done yet. OpenTimestamps (Bitcoin) is
  planned as a further independent anchor.
* The journal key (`keys/history-keeper.json`) was generated on the operator's machine on
  13 Oct 2026 and is not yet under the Foundation's root key ceremony.
* Entry times are claimed by the writer; anchors prove only that the journal existed no later than
  the anchored time.

Licence: Apache-2.0.
