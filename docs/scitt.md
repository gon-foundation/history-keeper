# History Keeper and IETF SCITT

SCITT (Supply Chain Integrity, Transparency and Trust, IETF working group) defines a Transparency
Service: an append-only log in which Issuers register Signed Statements and receive Receipts, so that
any Relying Party can verify that a statement was registered and has not been changed.

| SCITT | History Keeper v0.1 | Status |
|---|---|---|
| Append-only log | `Journal`: entries chained and in a Merkle tree | implemented |
| Merkle tree, inclusion proof | RFC 9162 hashing (leaf 0x00, node 0x01), audit paths | implemented, checked against the RFC 6962 reference vector |
| Signed state of the log | signed tree head (Ed25519, canonical JSON) | implemented; SCITT uses COSE, not JSON |
| Receipt | inclusion proof plus signed tree head | implemented as JSON; COSE Receipt encoding not yet |
| Signed Statement | an entry about a claim | entries are not yet COSE_Sign1 statements of their Issuers |
| Time | not specified by SCITT | **added:** time is confirmed only by at least two independent RFC 3161 authorities, named by their signing certificates |
| Epistemic state of a claim | not in scope of SCITT | **added:** verified, degraded, contradicted, re-verified, corrected; durability and decay |

Next steps toward a SCITT profile: COSE encoding of tree heads and receipts
(draft-ietf-cose-merkle-tree-proofs), Signed Statements registered by their Issuers, and a registration
policy that applies the Gravit rules before an entry is accepted.
