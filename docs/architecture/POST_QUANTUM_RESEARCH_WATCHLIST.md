# Post-Quantum Bitcoin — Research Watchlist

> **Purpose**: a standing inventory of what to check, so a research sweep starts
> from a list rather than from whichever URL was handed over.
> **Owner**: any session touching Bitcoin signing, wallet derivation, or PQ posture.
> **Companion**: [`QUANTUM_SAFE_BITCOIN_ALIGNMENT.md`](QUANTUM_SAFE_BITCOIN_ALIGNMENT.md)
> **Live tracking**: [#889](https://github.com/Conxian/conxius-enclave-sdk/issues/889)
> (umbrella) · [#890](https://github.com/Conxian/conxius-enclave-sdk/issues/890) ·
> [#891](https://github.com/Conxian/conxius-enclave-sdk/issues/891) ·
> [#892](https://github.com/Conxian/conxius-enclave-sdk/issues/892)

## Why this file exists

Session 88 was asked to study one StarkWare blog post. It produced a correct
analysis of that post and **missed Fireblocks' PQB entirely** — a live,
MIT-licensed, mainnet-demonstrated implementation released the previous day, and
the actual source of the "$3 per transaction" figure that was circulating.

The analysis was not wrong; the *scope* was. A single URL is a starting point,
not a survey. This file exists so that failure mode has a structural fix rather
than a resolution to try harder.

## The space has three legs, not one

These are frequently conflated in coverage. They solve different problems and
none substitutes for another.

| Leg | What it does | Representative work | Protects |
| --- | --- | --- | --- |
| **1. Protect a new output** | Move coins into a hash-locked output under today's rules | QSB (Levy/StarkWare), PQB (Fireblocks) | Coins you can still move |
| **2. Rescue existing wallets** | Prove seed knowledge without a signature, so an emergency fork does not freeze you out | `roasbeef` zk-STARK BIP-32 proof (Lightning Labs) | Already-derived wallets, incl. Taproot |
| **3. Fix the protocol** | Add PQ signature verification natively | BIP-360 (`P2MR`), SHRINCS-family proposals | Everyone, eventually |

Leg 1 is expensive and non-standard. Leg 2 is the collateral-damage mitigation
for leg 3 — if an emergency soft fork disables ECDSA, leg 2 is the only way an
existing Taproot wallet proves ownership. Leg 3 is the answer the authors of
legs 1 and 2 all point to.

**Relevance to us**: we sign BIP-86 Taproot key-path by default. That is exactly
the class leg 2 exists to rescue and leg 3 proposes to remove key-path spending
from. See SEC-007 / AR-014.

## Sources, by tier

### Tier 1 — primary protocol specifications

| Source | What it gates for us |
| --- | --- |
| [BIP-360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) (`P2MR`) | AR-014. Any status change from Draft, or a scheduled activation, reopens the output-type question |
| [BIP-110](https://github.com/bitcoin/bips/blob/master/bip-0110.mediawiki) | The 34-byte cap that makes legs 1 categorically incompatible (F2) |
| [BIP-66](https://github.com/bitcoin/bips/blob/master/bip-0066.mediawiki) | The DER rule `is_der_encoded_signature` implements |
| [BIP-341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki) / [BIP-86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) | Our default Taproot derivation path |

### Tier 2 — reference implementations

| Source | What it gates for us |
| --- | --- |
| [`avihu28/Quantum-Safe-Bitcoin-Transactions`](https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions) | QSB construction; the 8,703-byte script measurement (AR-015) |
| [`fireblocks-labs/pqb`](https://github.com/fireblocks-labs/pqb) | The `$3` implementation. Its `signature` and `timeline` stages are **not** covered by our verifier |
| [`bip32-pq-zkp`](https://github.com/roasbeef/bip32-pq-zkp), `go-zkvm` | Leg 2. Would gate any wallet-side rescue capability |
| [Binohash](https://robinlinus.com/binohash.pdf) (Linus) | The shared ancestor of legs 1; also the BitVM lineage |

### Tier 3 — live signals

| Source | What it tells us |
| --- | --- |
| [qsb.fast](https://qsb.fast) | QSB cost/throughput leaderboard. A sub-$10 QSB figure would change F6's framing |
| [pqbexplorer.com](https://pqbexplorer.com) | Real mainnet PQB/QSB artifacts; re-executes spends in-browser |
| [bitcoin-dev mailing list](https://lists.linuxfoundation.org/pipermail/bitcoin-dev/) | Where legs 2 and 3 are actually proposed first |
| [quantum.starkware.co](https://quantum.starkware.co) | StarkWare quantum work incl. `ECDSA.fail` circuit benchmarks |

## Sweep procedure

Run this whenever the space is touched. Steps 3 and 5 are the ones that were
missing and are not optional.

1. **Start from this list**, not from a single link.
2. **Read Tier 1 status** for anything that moved (BIP state, activation).
3. **Search laterally for competing implementations.** Query the *problem*
   ("post-quantum bitcoin output", "quantum safe bitcoin transaction"), not the
   *project name*. Record every implementation found, even weak ones.
4. **Check Tier 2 repos** for new stages, parameters, or script sizes.
5. **Reconcile numbers across sources.** If two sources disagree on a figure we
   have recorded, open or update a debt item rather than picking one.
6. **Update the trigger table** below if a finding changes what would change our
   mind.

## Trigger table — what would reopen a closed decision

| If this happens | Then revisit |
| --- | --- |
| BIP-360 reaches a scheduled activation | AR-014 — build P2MR output support |
| ~~BIP-110 activates~~ | **Retired 2026-12-20** — BIP-110 is `Closed`; no reduced-data limits are modelled |
| A leg-1 construction fits in 34 bytes | F2 — the incompatibility conclusion itself |
| A QSB/PQB figure is verified on a **second mined transaction** | F6 — benchmark estimates are not mainnet proof |
| PQB moves past NIST Level 1, or gains independent review | The "unaudited research code" exclusion on `bitcoin-qsb` |
| A wallet-rescue (leg 2) spec is published | SEC-007 — the forward capability, not just the acknowledgement |
| A PQ signature opcode proposal gets a BIP number | AR-014 scope grows from "output type" to "signature verification" |
| Anyone proposes legs 1–2 as load-bearing for settlement | Refuse — see the alignment doc §6 non-claims |

## Cadence

- **On demand**: any session touching Bitcoin signing or wallet derivation runs
  the sweep.
- **Quarterly**: a full pass even if nothing is requested, because the failure
  mode this file fixes is *not looking*.
- **On any Tier 3 headline**: run steps 3 and 5 before writing anything down.

## What this file is not

Not a source of truth about any protocol, and not evidence of capability. Every
claim still needs its own citation and its own evidence record. This is a map of
where to look, not a substitute for looking.
