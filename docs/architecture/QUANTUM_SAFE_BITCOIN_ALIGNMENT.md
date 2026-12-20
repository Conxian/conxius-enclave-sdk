# Quantum-Safe Bitcoin (QSB) — Alignment Study

> **Status**: Research + boundary implementation. No production, security, or
> quantum-safety claim is made for any key this SDK manages.
> **Reviewed**: 2026-12-02
> **Code**: [`src/protocol/qsb.rs`](../../src/protocol/qsb.rs)
> **Live tracking**: [#889](https://github.com/Conxian/conxius-enclave-sdk/issues/889)
> (umbrella) · [#890](https://github.com/Conxian/conxius-enclave-sdk/issues/890)
> (SEC-007) · [#891](https://github.com/Conxian/conxius-enclave-sdk/issues/891)
> (AR-015) · [#892](https://github.com/Conxian/conxius-enclave-sdk/issues/892)
> (PQB stages)

## 1. Why this document exists

StarkWare, Yukon Research and Eigen Labs ran a Quantum-Safe Bitcoin
optimization challenge. This document studies what QSB is, measures it against
what this SDK already does, and records where we align, where we conflict, and
where we deliberately do not follow.

The SDK is a hardware-backed signing library. QSB is not a signing scheme in
that sense: it is a transaction-authorization construction that removes the
discrete-log assumption from a single legacy spend. The two meet in a narrow,
specific place, and that place is worth being precise about.

## 2. What QSB is

QSB (Avihu Levy, StarkWare, April 2026) authorizes a legacy Bitcoin spend using
hash preimage resistance instead of secp256k1 hardness, under existing consensus
rules and with no soft fork.

The construction, in the order the reference script enforces it:

1. The locking script carries a hardcoded ECDSA signature `sig_nonce = (r, s)`.
2. The spender supplies `key_nonce`; `OP_CHECKSIGVERIFY(sig_nonce, key_nonce)`
   binds `key_nonce` to *this* transaction's sighash.
3. `OP_RIPEMD160(key_nonce)` produces 20 bytes, which are then interpreted as a
   DER-encoded ECDSA signature and verified by a second `OP_CHECKSIGVERIFY`.
4. Step 3 succeeds only when the hash happens to be structurally valid DER — a
   ~2^-46 event. That is the proof-of-work.
5. Two HORS/Lamport-style digest rounds select `t = 9` of `n = 150` dummy
   signatures, which changes the `scriptCode` via `FindAndDelete` and therefore
   the sighash.

Because every security-critical step is a hash check, Shor's algorithm gives no
advantage. The published analysis is ~118-bit preimage resistance under Shor,
roughly halved under Grover.

### Scope limits the authors state

QSB is a **last-resort fallback for one transaction**, not a network upgrade:

| Limit | Consequence |
| --- | --- |
| No soft fork, no new opcodes | Works today; also cannot be adopted network-wide |
| Legacy P2SH/bare script only | Taproot key-path and Lightning channels are not covered |
| Public keys already on chain are lost | ~6M BTC in exposed outputs cannot be helped |
| The migration transaction itself exposes the key | The protection starts only after the exposure window closes |
| Non-standard for relay | Requires miner-direct submission (Slipstream) |

The protocol-level answer remains a soft fork. BIP-360 (`P2MR`, removing
Taproot's key-path spend) is the referenced direction. StarkWare's own position
is that a soft fork should happen and that QSB is a bridge until it does.

### The optimization challenge

The challenge optimized the off-chain grind, not the protocol:

| | |
| --- | --- |
| Harness | `Layr-Labs/quantum-safe-bitcoin-challenge` |
| Metric | verified candidates/s on one GPU |
| Workloads | transaction pinning, and subset selection |
| Per candidate | rebuild preimage → `SHA256d` → ECDSA key recovery → digest → gate |
| Starting point | ~3,100 GPU-hours, ~$320 for the first mainnet transaction (block 964,199, 2026-08-26) |
| Reported outcome | pinning ≈146M → ≈1.03B candidates/s on an RTX 4090; estimated cost ≈$59–$67 |
| Status | leaderboard reports the challenge closed |

The harness is explicit that its gate (`leading_zero_bits ≥ N`) is a **tunable
surrogate** for the real DER gate. The benchmark and the protocol are not the
same validity rule, and this document does not conflate them.

### PQB — the cheaper successor, and the source of the "$3" figure

The "$3 per transaction" figure that circulates is **not** a QSB number. It is
**Fireblocks' PQB** (Post-Quantum Bitcoin), released 2026-12-01, one day before
this study. PQB is MIT-licensed, builds on Binohash and QSB, and is already on
mainnet.

| | QSB | PQB |
| --- | --- | --- |
| Grinding cost | ≈$59–$67 (est.) | **≈$3** (8 RTX 4090-hours) |
| Locking script | 8,703 B measured; 9,923 B as quoted in PQB's comparison | **4,696 B** |
| Mainnet artifact | block 964,199 (2026-08-26) | block 975,813 lock, 975,838 spend |
| Puzzles per spend | pinning + 2 digest rounds | 3 (`lottery`, `signature`, `timeline`) |
| Security | ~118-bit under Shor, ~59-bit under Grover | NIST Level 1: 128-bit classical, **64-bit under Grover** |
| Licence | reference repo | MIT, clean-room grinder (no VanitySearch derivation) |

Three points matter for us:

1. **PQB's `lottery` stage is explicitly "the hash-to-DER puzzle"** — the same
   gate as QSB. `satisfies_hash_to_signature_puzzle` therefore covers both
   constructions, which validates the choice to model the gate rather than the
   scheme.
2. **The security tier is the lowest available.** NIST Level 1 is the weakest of
   five, and the authors state they chose the cheapest configuration that clears
   the threshold rather than the most robust. Under Grover that is ~64 bits.
3. **It is self-declared unaudited.** `SECURITY.md` says it is "unaudited
   research code", outside any bug bounty, and "not intended to custody mainnet
   assets." That is the authors' own framing, and it is the correct input to a
   fail-closed policy.

### The third leg — rescuing wallets that already exist

QSB and PQB both protect a **new** output that you can still move. They do
nothing for a wallet already derived, and nothing for the case where an
emergency soft fork disables ECDSA and freezes existing Taproot holdings.

That is a separate problem, and it has a working prototype: Olaoluwa Osuntokun
(`roasbeef`, Lightning Labs CTO) published **"Post-Quantum BIP-86 Recovery via
zk-STARK Proof of BIP-32 Seed Knowledge"** to the bitcoin-dev mailing list on
2026-04-08, with code in `bip32-pq-zkp` / `go-zkvm`.

The mechanism: prove in zero knowledge that a Taproot output key was derived
from a BIP-32 seed, without revealing the seed or any key. The public repo
describes itself as a "BIP32 to Taproot zk proof demo on risc0"; RISC Zero is a
hash-based zkVM, so the proof is itself quantum-resistant. The **proposed** use
is to carry that proof in a recovery transaction spending via the script path
once an emergency fork makes key-path spends unusable — that application is
described in coverage, not something I confirmed in the code.

Why this matters to us more than QSB does:

- We sign **BIP-86 Taproot key-path** by default. That is precisely the class
  this tool exists to rescue.
- Our derivation surface is BIP-32. The rescue depends on a seed→output-key
  commitment that a wallet has to be *able to produce*.
- It is the mitigation for leg 3's collateral damage, so it becomes urgent
  exactly when a PQ soft fork becomes likely.

**Status**: research prototype, not a spec, not audited, not adopted. We are not
implementing it. But it changes what "quantum readiness" means for a wallet built
on us: not only "warn before you expose a key" (SEC-007), but "be able to prove
provenance later." Both are recorded; neither is claimed.

**Evidence caveat**: this leg rests on a mailing-list post and a demo repo. The
reported proof timings vary by source and I did not reproduce any. Treat the
capability as demonstrated-in-principle, not benchmarked.

## 3. Juxtaposition against our surface

| QSB requirement | Our surface | Alignment |
| --- | --- | --- |
| ECDSA public-key recovery `Q = u1·G + u2·R` | `secp256k1 0.33.1` with `recovery`, already a dependency (`src/protocol/ethereum.rs`, `src/protocol/bip322.rs`) | **Reusable, zero new deps** |
| `SHA256d` over a variable preimage | `sha2 0.11`, already used for Lightning preimage settlement | **Reusable** |
| `RIPEMD160` of a compressed key | `bitcoin 0.32.102` → `bitcoin::hashes::ripemd160` | **Reusable** |
| DER structural validity (BIP-66) | Not modelled anywhere in the SDK | **Gap — now implemented** |
| Independent hit re-derivation | Not available outside Python | **Gap — now implemented** |
| Legacy script envelope: ≤201 opcodes, ≤10,000 B, bare output | `bip110` models *reduced*-data limits instead | **Direct conflict — see F2** |
| Taproot key-path is out of scope | Taproot key-path is our *primary* Bitcoin signing path | **Blind spot — see F3** |
| Migration window exposes the key | Enclave policy surface (`VALUE_BEARING_POLICY_ID`, `ValueBearingPurpose`) | **Policy gap — see F4** |
| Grinding / assembly / miner submission | Out of scope for an enclave signing library | **Fail-closed, recorded** |
| Hash-PoW-in-Script family | `bitvm` / `bitvm2` model SNARK-verified computation in Script | **Adjacent, different primitive — see F5** |

## 4. Findings

### F1 — The primitives were already present; only the gate was missing

Every operation QSB's verifier needs was already a dependency. The missing piece
was the BIP-66 DER structural check and a non-Python way to re-derive a claimed
hit. Both are now in `src/protocol/qsb.rs` with no new crates.

This matters beyond QSB: a verifier that lives only in a challenge harness's
Python cannot be called from a wallet, a gateway, or a Rust service.

### F2 — This family and BIP-110 were mutually exclusive (moot: BIP-110 is `Closed`)

> **Correction (2026-12-20):** BIP-110 is `Closed` and was never activated, so this conflict
> does not constrain the design. The measurement is retained as the reason we do not need to
> model reduced-data limits at all. `CoreBip110Limits` and `bip110_conflict` were deleted.

Measured, not asserted:

| Quantity | Value | Source |
| --- | --- | --- |
| QSB reference `scriptPubKey` | **8,703 bytes** | `pipeline/qsb_scriptpubkey.hex` in the reference repo |
| QSB script size as quoted by PQB | 9,923 bytes | PQB whitepaper comparison |
| PQB `scriptPubKey` | **4,696 bytes** | mainnet lock, block 975,813 |
| BIP-110 `max_script_pubkey_bytes` | **34** | BIP-110 text (proposal now `Closed`) |
| P2SH redeem-script cap | 520 | Consensus |

Both constructions need a multi-kilobyte **bare** output because the script
exceeds the 520-byte P2SH redeem limit. BIP-110 caps a non-`OP_RETURN`
`scriptPubKey` at 34 bytes. PQB's optimization halved the script — it did not
change the category: 4,696 bytes is still **138×** the cap, and QSB's 8,703 is
256×.

The 8,703-versus-9,923 discrepancy is unresolved: my figure is a direct
measurement of one published configuration, while 9,923 appears to be a
different or larger configuration quoted for comparison. **The conclusion is
robust to which is right** — every candidate figure is two orders of magnitude
over the cap — but the exact number should not be quoted without saying which
configuration it came from.

These are quantum-era proposals pulling in opposite directions on on-chain data
allowance. The SDK modelled BIP-110 executably until 2026-12-20, when support was removed as the
proposal is `Closed`; the numbers below are retained arithmetic, not a live API.

**Consequence for us**: with BIP-110 `Closed`, the incompatibility is moot, but the size
constraint stands on its own — a multi-kilobyte bare output is a policy outlier regardless of
which soft fork is fashionable. Keep this family verification-only and never load-bearing in a
settlement path.

### F3 — Our default Bitcoin signing surface is in QSB's blind spot

This is the most actionable finding.

QSB excludes Taproot because the tweaked output key is stored **unhashed** in the
output, so the key is already exposed at rest. Our SDK's primary Bitcoin signing
path is exactly that: `TaprootManager::sign_taproot_v1`,
`sign_taproot_sighash`, and `UniversalChainSigner::sign_bitcoin_taproot`.

So the output class we produce by default is:
- the one QSB cannot protect, and
- the one BIP-360 proposes to stop key-path spending from.

Nothing in the SDK currently tells a caller which output classes are
discrete-log-exposed. `BitcoinOutputClass::qsb_migration()` now classifies them
as `Migratable`, `KeyAlreadyExposed`, or `OutOfScope`. That is advisory only —
it is not consensus and not a key-level risk assessment — but it turns "are we
exposed?" into a typed function a wallet can call before it builds a spend.

### F4 — The migration window is a policy problem, which is our domain

QSB's own acknowledged weakness is that coins must first move through an
ordinary transaction that publishes the key. No amount of enclave hardening
changes that; Shor does not care about TEEs.

What an enclave *can* do is refuse to be the thing that creates the exposure
silently. A fail-closed rule such as "value-bearing spend from a
discrete-log-exposed output class requires an explicit quantum-exposure
acknowledgement and a fresh single-use key" belongs in the existing
`ValueBearingPurpose` / policy layer. This is recorded as debt (SEC-007) rather
than implemented, because the acknowledgement taxonomy needs product input.

### F5 — QSB is BitVM-adjacent, not BitVM

Both express computation inside Bitcoin Script under the same constraints, and
both are non-standard for relay. They differ in the verification primitive:
QSB verifies with hash proof-of-work, BitVM2 with SNARK verification.

Our `bitvm.rs` (364-tap verification, `tap_index`/`total_taps`) and
`bitvm2.rs` (Groth16 behind `groth16`) model the SNARK side. The QSB boundary
follows the same structural template — typed boundary, versioned encoding,
fail-closed execution — which is why it fits without new machinery.

### F6 — This family is live, but GPU kernels are still out of scope

An earlier draft of this finding argued the space was closed and GPLv3-encumbered.
Both parts of that are now wrong, and the correction matters:

- The StarkWare challenge leaderboard reports closed, **but PQB is live**,
  MIT-licensed, and already on mainnet. This is an active family, not an archive.
- The GPLv3 objection applied to the StarkWare challenge's starting kernels
  (`GPUMath.h`/`GPUHash.h` from VanitySearch). **PQB's grinder is clean-room
  MIT** — generated field arithmetic, no VanitySearch derivation. The licence
  objection does not transfer.

The reason not to build a GPU kernel is narrower but still decisive: **a CUDA
kernel is not enclave code.** It cannot run inside our trust boundary, it cannot
be attested, and it would add a large non-Rust build dependency to a signing
library for a workload that is explicitly off-chain and trust-free.

We contribute by making this family **verifiable in Rust**, which is what a
wallet or gateway needs before accepting a claim — not by competing on kernel
throughput. PQB's own design reinforces this: it ships a Python library, a
byte-identical TypeScript library, and a Bitcoin Core script checker, because
verification is the part that has to be right.

## 5. What shipped

`src/protocol/qsb.rs` — verification-only boundary:

| Item | Purpose |
| --- | --- |
| `is_der_encoded_signature` | BIP-66 structural check, sighash byte unconstrained |
| `satisfies_hash_to_signature_puzzle` | The protocol gate on a 20-byte `RIPEMD160` output |
| `leading_zero_bits` | The benchmark's surrogate metric, named as such |
| `QsbValidityGate` | Separates the protocol gate from the benchmark gate |
| `QsbRecoveryProblem::recover` / `evaluate` | Real `Q = u1·G + u2·R` recovery, both parities, fail-closed |
| `QsbScriptBudget::bip110_conflict` (removed 2026-12-20) | The F2 measurement, formerly computed against `CoreBip110Limits` |
| `BitcoinOutputClass::qsb_migration` | The F3 advisory classification |
| `QsbManager` | Grinding, assembly, and miner submission return `ProtocolUnsupported` |

Covered by 13 unit tests including a real ECDSA recovery round-trip, parity
uniqueness, sighash binding, DER rejection cases, and the BIP-110 conflict.

## 6. What this does not claim

- Not that any key this SDK manages is quantum-safe.
- Not that QSB protects existing holdings, Taproot outputs, or Lightning.
- Not that QSB is a substitute for a protocol-level soft fork.
- Not that the benchmark's leading-zero gate is the protocol's gate.
- Not production support. The capability record is `api: yes`,
  `implementation: partial`, `integration: no`,
  `independentReview: not-evidenced`, `productionSupport: unsupported`.

## 7. Alignment actions

| Action | State |
| --- | --- |
| QSB verification boundary in Rust | **Done** — `src/protocol/qsb.rs` |
| Measure the BIP-110 conflict instead of asserting it | **Withdrawn** — measured, then removed with BIP-110 support |
| Classify output classes by QSB migration class | **Done** — advisory |
| Reconcile the 8,703 vs 9,923 QSB script-size discrepancy | **Tracked** — AR-015 |
| Standing research watchlist so sweeps start from a list | **Done** — `POST_QUANTUM_RESEARCH_WATCHLIST.md` |
| Quantum-exposure acknowledgement in the value-bearing policy | **Tracked** — SEC-007 |
| BIP-360 / P2MR output type support | **Tracked** — AR-014; needs a soft fork, so no code yet |
| PQB (`signature` / `timeline`) stage verification | **Not started** — only the `lottery` DER gate is covered today |
| Wallet-side seed→output-key provenance proof (leg 2) | **Not started** — research prototype only; SEC-007 constraint recorded |
| GPU kernel / challenge submission | **Rejected** — see F6 |

## 8. Sources

- StarkWare, *Quantum-Safe Bitcoin: Cutting the Cost of QSB Transactions* —
  <https://starkware.co/blog/quantum-safe-bitcoin-optimization-challenge/>
- QSB paper and reference implementation —
  <https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions>
- QSB grinding benchmark harness —
  <https://github.com/Layr-Labs/quantum-safe-bitcoin-challenge>
- Challenge leaderboard — <https://qsb.fast>
- **Fireblocks PQB (the "$3" implementation)** —
  <https://github.com/fireblocks-labs/pqb> · explorer <https://pqbexplorer.com>
- **Post-quantum BIP-86 recovery (leg 2)** — `roasbeef`, bitcoin-dev, 2026-04-08;
  code in <https://github.com/roasbeef/bip32-pq-zkp>
- Binohash (Linus) — <https://robinlinus.com/binohash.pdf>
- BIP-66 strict DER — <https://github.com/bitcoin/bips/blob/master/bip-0066.mediawiki>
- Standing source inventory — [`POST_QUANTUM_RESEARCH_WATCHLIST.md`](POST_QUANTUM_RESEARCH_WATCHLIST.md)
