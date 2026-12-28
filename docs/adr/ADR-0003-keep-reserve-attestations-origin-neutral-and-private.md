---
id: ADR-0003
title: Keep reserve attestations origin-neutral and project-private
date: 2026-10-01
decision_status: accepted
implementation_status: complete
activation_status: inactive
supersedes: []
superseded_by: []
verified_commit: bcbe30b209f8b5703c614bfa832683ad9094ab33
owner: dreamlab AI
review_trigger: a second reserve origin is implemented; the bridge rule consumes the attestation; any proposal to publish the format or fund the Liquid reserve
---

# ADR-0003: Keep reserve attestations origin-neutral and project-private

## Context

Agentbox ADR-2117 scopes an owner-only private USD unit and a possible Liquid
reserve. The chain-facing statement is independent of Liquid: it identifies an
origin, lists replay-keyed credits, fixes the origin tip and signs canonical
bytes. The Liquid wallet, finality assumptions and registry checks belong to one
adapter. The format is project-specific and is not an appropriate reusable
encryption, custody or token standard.

## Decision

1. `sidestr-reserve` owns the origin-neutral attestation, canonical JSON, digest
   and BIP-340 signing port.
2. `sidestr-bridge-liquid` owns Liquid Wallet Kit, wallet sync, finality and the
   reserve-asset registry check. Another origin uses a sibling adapter.
3. Both crates remain unpublished and outside the published sidestr crate graph.
4. Neither crate activates a bridge rule, funds a reserve or deploys a chain.
   Those actions require their own estate evidence and the gates in ADR-2117.
5. Cryptographic operations come from maintained libraries. The code defines no
   new primitive.

## Consequences

A bridge rule can consume one stable statement regardless of reserve network,
while origin-specific dependencies stay isolated. The adapter is easier to
replace, but the attestation remains a private project contract and creates no
interoperability claim.

## Verification

At `bcbe30b209f8b5703c614bfa832683ad9094ab33`, both manifests set
`publish = false`; the Liquid adapter depends on `sidestr-reserve`, and neither
depends on the published crates. Tests cover canonical ordering, duplicate
credit refusal, signature verification, Liquid finality and registry matching.
Repository evidence records the reserve as unfunded and inactive.

> Note 2026-12-28: read at `a11ebaa6` for an external review; nothing was built or run, and no status changes. Decision
> 2 gives the Liquid adapter "finality", and `sidestr-reserve` asks an adapter for credits "confirmed to the chain
> document's `bridgeConfirmations`, or solidified" (`sidestr-reserve/src/lib.rs:27-29`, `sidestr-reserve/README.md:59`).
> The adapter has no depth: `credits` counts an output confirmed at or below the snapshot's tip
> (`sidestr-bridge-liquid/src/attest.rs:107`, `h <= state.tip.height`), so one confirmation is enough, an output in the
> tip block included. `bridgeConfirmations` is in no code or chain document in this repository, only in those two
> sentences. The tests named above as covering Liquid finality cover unconfirmed outputs and outputs above the tip
> (`sidestr-bridge-liquid/tests/offline.rs:217-220`), not a depth. Open, and of no effect while the reserve is unfunded
> and no bridge rule consumes the attestation (decision 4). Suggested before either changes: give `credits` a depth and
> the chain document the field. The value is the owner's decision; this note suggests none.
