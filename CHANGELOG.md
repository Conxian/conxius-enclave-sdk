# Changelog

## [Unreleased]

### Added
- **Canonical BN254 Groth16 conformance path** (`src/protocol/groth16_bn254.rs`, `groth16-bn254`,
  Issue #1083): the third implementation of the `nexus-state-transition-v1` contract, after
  `conxian-nexus` and `conxian-gateway`. It reproduces the published statement hash,
  verification-key id and proof digest from `tests/fixtures/groth16/nexus_state_transition_v1.json`,
  verifies the published proof with a real BN254 pairing, and rejects all eight published mutations
  with their declared rejection class. Domain strings are the shared `CONXIAN-GROTH16-*` contract
  domains, so a proof digest composes across repositories (`conxian-nexus#972`); receipt ids remain
  Nexus-scoped and nothing here signs a receipt. Verification keys come from a trusted registry,
  never from a request. The BLS12-381 `groth16` path stays a separate labelled capability, and a
  foreign-curve statement is refused with a typed `UnsupportedCurve` rather than a silent pass.
  Without the feature, BN254 verification fails closed. The vector's circuit is a
  public-input-equality fixture, so this evidences encoding agreement, not state-transition
  soundness.

## [2.2.1] - 2026-12-17

### Fixed
- Republished after `v2.2.0` became unusable: a published immutable release for that tag was
  deleted, and GitHub refuses to reuse the tag name ("tag_name was used by an immutable release").
  No library code changed.

## [2.2.0] - 2026-12-17

### Added
- **Quantum-Safe Bitcoin verification boundary** (`src/protocol/qsb.rs`, Issue #889 / #892): `is_der_encoded_signature` implements BIP-66 structural validity for a signature carrying a trailing sighash byte; `satisfies_hash_to_signature_puzzle` is the hash-to-DER gate shared by QSB and Fireblocks' PQB; `QsbRecoveryProblem` performs real `Q = u1·G + u2·R` recovery across both parities and re-derives a claimed hit, so a result can be checked in Rust rather than only in the public Python harness. `QsbManager` returns `ProtocolUnsupported` for candidate grinding, transaction assembly, and miner-direct submission. Verification-only: no key this SDK manages is claimed quantum-safe.
- **`QsbScriptBudget::bip110_conflict`** measures a QSB/PQB script against the modelled BIP-110 limits. The reference constructions are 8,703 B (QSB, as measured) and 4,696 B (PQB, mainnet block 975,813) against a 34-byte `scriptPubKey` cap, so this family cannot satisfy BIP-110 at any figure.
- **`BitcoinOutputClass::qsb_migration`** classifies output classes as `Migratable`, `KeyAlreadyExposed`, or `OutOfScope`. Advisory only: not consensus, and not a key-level risk assessment.
- `docs/architecture/QUANTUM_SAFE_BITCOIN_ALIGNMENT.md` and `docs/architecture/POST_QUANTUM_RESEARCH_WATCHLIST.md` record the study and a standing source inventory.
- `Fdc3Payment`, `Fdc3Party`, and `Fdc3Context::payment` implement the standard FDC3 3.0 `fdc3.payment` context. `Fdc3Payment::validate` checks the type, positive amount, ISO 4217 currency, payment identifier, debtor/creditor accounts, and field bounds before signing.
- `SwapIntent::canonical_hash_v1`, `canonical_hash_v2`, `canonical_bytes_v1`, and `canonical_bytes_v2` make the hash version explicit. `canonical_hash()` selects version 2 for `fdc3.payment` and version 1 for every other context. The version 1 methods return `None` for `fdc3.payment`, preventing a downgrade that omits the payment fields.
- `WasmIntentClient::payment_context` exposes the standard payment context to WASM callers.

### Changed
- `Fdc3Context` now serializes `fdc3.payment` with the standard top-level `amount`, `currency`, `debtor`, `creditor`, and `networkRouting` fields instead of flattening settlement data into `id`.
- `RailProxy::prepare_intent` validates FDC3 contexts before signing.

### Breaking
- `WasmIntentClient::settlement_context` is renamed to `legacy_settlement_context`; new callers must use `payment_context`. `Fdc3Context::settlement` is deprecated in favour of `Fdc3Context::payment`.
- The `conxian.settlement` context remains only for pre-migration reconstruction and hash-version-1 verification. It is not emitted by any current constructor.

### Added
- **Separated-share threshold signing** (`src/enclave/separated.rs`, Issue #726 finding F4 / #745): `ThresholdOperator` owns exactly one key package (its own secret share, zeroized on drop, single-use nonces) and `ThresholdCoordinator` holds only public material. Any `t`-of-`n` subset signs, so one offline operator no longer halts release signing, and no process ever holds enough shares to reconstruct the full key.
- **`conxian-threshold` operator CLI** (`src/bin/conxian-threshold.rs`, requires `frost-crypto`): runs each DKG/signing step as a separate process (`dkg`, `dkg-round1/2/3`, `commit`, `sigpkg`, `sign`, `aggregate`) so the separated-share custody model holds even on one machine.

### Fixed
- **FROST subset identifier bug** (`create_signing_package`): identifiers were assigned by list position (`1..=t`), which only works for the contiguous `{1,2,…,t}` subset and mis-binds any other subset (e.g. `{1,3}`). Added `create_signing_package_with_ids`, which binds each commitment to its real identifier; `create_signing_package` is now a positional wrapper. Added `key_package_identifier` to recover a participant id from a key package.
- **`ThresholdEnclaveManager` custody** (F4): `new` (which held every operator `key_package` in one process) is deprecated; `from_public_key_package` builds a custody-free coordinator whose in-process `sign` fails closed. Added `signing_package` / `aggregate` / `holds_secret_shares` for the separated round-trip.

### Documentation
- `docs/operations/THRESHOLD_DKG_CEREMONY.md`: replaced the coordinator-holds-all-shares provider assembly with the separated-share flow; `examples/dkg_ceremony.rs` now signs through the separated API.

## [2.1.0]

### Added
- `src/protocol/licensing.rs`: Added digital license terms and zero-manual-onboarding verification (`DigitalLicense`, `LicenseVerifier`, `LicenseIssuer`, `SeatRegistry`), Ed25519-signed license claims, self-contained API-key minting/verification, seat allocation, and capability gating.

### Security
- Eliminated `crypto-bigint 0.5.5` (RUSTSEC-2026-0387) from the default dependency graph by replacing the `alloy` meta-crate (`signer-local`/`provider-http`/`network`/`pubsub`) with `alloy-primitives` (`default-features=false`, `std`). `Address`/`U256`/`keccak256`/`Keccak256` are now sourced directly from `alloy-primitives` without its optional `k256 ^0.13` dependency. `stablecoin_orchestrator` now performs ERC-20 reads via raw `reqwest` JSON-RPC `eth_call` (no `alloy-provider`/`sol!`). The optional `frost-crypto` feature still resolves `crypto-bigint 0.5.5` transitively via `frost-secp256k1-tr 3.0.0` (`k256 ^0.13`), which remains blocked upstream.

### Added
- Expanded research on production readiness and commercial opportunities leveraging decentralized infrastructure networks (Phala dStack CVM, EigenLayer AVS, Lit Network KMaaS, Nomic/Babylon BTC, Celestia DA) in  (Session 86) and created issue #621 in .
- Updated  with Section 6 specifying trust tiers and commercial policies for approved decentralized systems.
- Updated  (),  (), , and .

### Added
- **Phala dstack research adapter**: Added bounded diagnostic types and a reserved, always-unavailable proof route. Parsing does not establish hardware provenance or authorize operations. DCAP verification, workload appraisal, and hardware qualification remain open; see `docs/architecture/PHALA_DSTACK_INTEGRATION.md` (#620, #240, #202).

### Fixed
- Correct the Nitro attestation capture path (#242): `nitro-cli run-enclave` does not print the enclave's stdout and its console requires `--debug-mode` (all-zero PCRs), so the pipeline now captures the document over vsock. The probe connects to the parent and returns the document on the same socket; `scripts/nitro/vsock-capture.py` is the parent-side listener; `run-attestation.sh` launches the enclave in production mode (no `--debug-mode`). Adds `scripts/nitro/encode-release-binding.py` and a Rust test pinning the release-binding wire layout. See `docs/architecture/NITRO_ATTESTATION_CAPTURE.md`.
- Redact the AWS account id from `scripts/nitro/iam/oidc-federation.yaml` and the `provision-nitro` workflow: the repository is public and its own convention redacts the account id, so the OIDC role ARN now uses the `AWS_ACCOUNT_ID` repository variable.
- Require durable-request clock persistence before new claims and duplicate/conflicting retries; preserve forward observations across restart (#240).
- Stop local replay consumption when saving the anti-rollback clock fails, for both single and batch requests; preserve the in-process high-water observation for retries (#240).

### Documentation
- Preserve the proposed watchtower/spending-policy work as explicit acceptance requirements (#544); existing source and evidence gates are retained without enabling challenge execution or claiming hardware spending limits.
- Clarify corporate mail, identity federation, alert sanitization and SDK authorization as separate evidence boundaries (#545). This documentation adds no tenant configuration, runtime enforcement or custody authority.

### Breaking
- **Rail ontology rename (#422)**: `protocol::rails` → `protocol::bridges` and `rails::TrustTier` (T1–T4) → `bridges::RailTrustTier`, disambiguating the SDK rail-security tier from the core `TrustTier` (Strict/Managed/Expedient/ObserverOnly). See `docs/RAIL_ONTOLOGY.md` in lib-conxian-core.

### Hardened
- **Enclave ReplayStore Durability (#240)**: Hardened `DurableFileReplayStore` validation in `src/enclave/replay_store_file.rs` to fail closed when `retain_until` is 0 or less than `now_secs`, preventing zero-timestamp replay key ingestion.

### Added
- **Hardware Signing Chipset Drivers & Backends (`HardwareProviderType`)**: Implemented `HardwareProviderType` enum (`IntelSgx`, `AndroidStrongBox`, `AwsNitro`, `Tpm20`, `AppleSecureEnclave`, `AmdSevSnp`, `ArmTrustZone`, `Keystone`, `Pkcs11Hsm`, `WebAuthnFido2`) and helper classification methods in `src/enclave/attestation.rs`. Extended `AttestationExtension` with 10 typed provider variants, added `with_hardware_provider` to `AttestationPolicy`, added driver classification in `Pkcs11AttestationEvidence` and `AndroidAuthorizationEvidence`, added unit tests in `src/enclave/hardware_attestation_tests.rs`, and documented the Hardware Chipset & Driver Technical Specifications Matrix in `docs/architecture/SIGNER_BACKEND_POLICY_MATRIX.md` and `RESEARCH_LOG.md`.
- `docs/guides/CLIENT_ONBOARDING_AND_DEPLOYMENT_SPEC.md` & Org Review: Completed full platform deployment review across 15 repos, 3 deployment tiers (Enterprise, Managed, Operator), 4-layer asset connectivity graph across 42 asset types, client inputs (KMS, StrongBox, Neon DB, Redis), candidate scoring (#240, #271), and `conxius-ctl` CLI installer design.
- `src/enclave/verifiers/nitro_verifier.rs`: Hardened AWS Nitro attestation verifier with unit tests for invalid evidence parsing failures (`ConclaveError::Attestation`), corrupted Root CA fingerprint mismatch fail-closed behavior, custom KMS key identifier hash bindings, and `ProofVerifier` trait execution (#242).
- `src/protocol/rails/x402.rs`: Hardened x402 Autonomous Machine Payment Protocol for HTTP 402 / ERP machine-to-machine payment intent settlement. Added `X402Scheme` (Bitcoin, Lightning, EVM), `X402Header` (HTTP 402 `WWW-Authenticate: X402-Payment` header parsing, serialization, and expiration checks), `X402PaymentRequest` (canonical request hash derivation), and `X402PaymentProof` (multi-scheme verification for Bitcoin BIP-322, Lightning SHA-256 preimages, and EVM EIP-712 signatures). Re-exported x402 types in `src/protocol/rails/mod.rs`.
- `src/protocol/babylon.rs`: Hardened Babylon BTC Staking protocol with Extractable One-Time Signatures (EOTS) primitives — added `BabylonEotsCommitment` hash computation, `BabylonEotsSignature` verification, double-signing detection at identical height/round, and algebraic slashing secret key extraction (`extract_slashing_key`) (SDK-005).
- `src/protocol/rgb.rs`: Hardened RGB Client-Side Validated Asset protocol with blinded single-use seals (`RgbBlindedSeal`), UTXO blinding factor verification (`verify`), asset allocation assignments (`RgbAssetAllocation`), and batch transition signing through UCS (`RgbBatchTransition`) (SDK-006).
- `docs/architecture/GAP_SCORECARD.md` & `DEBT_INVENTORY.md`: Updated Session 73/74 gap research synthesis, candidate evaluation rubric, and verified end-to-end multi-chain protocol support status.
- `docs/guides/CLIENT_ONBOARDING_AND_DEPLOYMENT_SPEC.md`: Created comprehensive client installation, onboarding, purchasing, and deployment specification. Details Enterprise Vault, Managed Gateway, and Operator Signer tiers, configuration inputs (AWS Nitro KMS keys, Android StrongBox, Neon PostgreSQL, Redis), 4-layer connectivity graph, and unified CLI installer (`conxius-ctl`) design.
- Fixed compiler warnings in `src/protocol/frost.rs` non-crypto build configurations for unused `_raw_package_bytes` parameters.

### Added
- `src/protocol/frost.rs`: Fixed unused parameter warnings in non-frost-crypto build configurations for `verify_dkg_round1_bytes` and `verify_dkg_round2_bytes`.
- Candidate Scoring & Audit Sync: Evaluated all 6 open GitHub issues and updated 75-point candidate matrix in `DEBT_INVENTORY.md` and `GAP_SCORECARD.md` establishing `#200 WASM Secret Isolation` (61/75) as top actionable non-external candidate.
- `src/enclave/android_authorization.rs`: Added comprehensive unit tests for `AndroidAuthorizationEvidence` validation, including Play Integrity evidence version/bounds checking, certificate chain size/byte limits, and timestamp lifetime/future-skew boundary verification (#241).
- `src/wasm_support.rs`: Added `test_wasm_runtime_unapproved_provider_error_code_stability` and `test_wasm_unverified_runtime_rejection_message` to harden WASM secret boundary enforcement and verify stable typed error codes (`UNSUPPORTED_PROVIDER`, `UNSUPPORTED_RUNTIME`) (#200).
- Knowledge Base & System Audit: Verified 70 capability evidence items, scored roadmap candidates via 75-point formula, and synchronized issue tracking indexes.

## [2.0.17]

### Added
- `src/protocol/lightning.rs`: Added `parse_and_validate_invoice` and `verify_settlement_preimage` on `LightningPaymentIntent` for BOLT11 invoice verification via `lightning-invoice` and SHA-256 settlement preimage checking (#271).
- `src/signing/lightning_signing.rs`: Added `sign_htlc_transaction` for HTLC success and refund transaction script signing through UCS (#271).
- `src/protocol/lightning.rs`: Added `LightningRouter::find_route` (deterministic, fail-closed Dijkstra route selection over a type-safe channel graph) and `LightningPaymentIntent::compute_route`, plus `LightningNetworkGraph`, `LightningChannelEdge`, `LightningRoute`, and `LightningRouteConstraints` types (#271).
- `src/protocol/lightning_channel.rs`: Added a fail-closed metadata channel state machine (`LightningChannel`) covering the funding/open/HTLC-settle/fail/cooperative-close/force-close lifecycle with a conserved capacity invariant and SHA-256 preimage settlement verification (#271).
- `src/enclave/replay_store_file.rs`: Added `DurableFileReplayStore`, the first `ReplayStore` adapter advertising `ReplayStoreDurability::DurableProvider`, with `fsync`-ed O_EXCL records, all-or-nothing `consume_once_batch`, a persisted anti-rollback high-water clock, and validation-before-time-observation; passes the backend-neutral consume-once conformance suite (#240).
- `src/protocol/ark.rs`: Removed residual fail-open/panic paths in `construct_vtxo_tree` — it no longer silently substitutes empty/zero txids (`unwrap_or_default`/zero-txid fallback) or panics on `.unwrap()`/`.expect()`; it now fails closed via `ConclaveError::InvalidConfiguration` (port of unmerged `c47b23fd`).
- `.gitignore`: Added explicit ignore rules for generated test and runtime artifacts (`test-results/`, `playwright-report/`, `coverage/`, `.nyc_output/`, `*.log`, `*.tmp`, `tmp/`, `.tmp/`, `.cache/`, `dist/`, `build/`).
- `src/protocol/nexus/fedimint_crypto.rs`: Added real BLS12-381 Fedimint e-cash primitives behind the `fedimint-crypto` feature — `FedimintG1Point`/`FedimintScalar` typed wrappers, `blind_message`/`unblind_signature`, and Chaum-Pedersen `FedimintDleqProof` generation + fail-closed verification with an RFC 6979-style deterministic nonce (PROTO-001).
- `src/protocol/nexus/fedimint.rs`: Wired `DleqProof::verify`, `FedimintAdapter::create_dleq_proof`, and `FedimintAdapter::create_blind_signature_request` to the real BLS12-381 `fedimint-crypto` backend under `#[cfg(feature = "fedimint-crypto")]`, ensuring fail-closed `ProtocolUnsupported` behavior when the feature is disabled (PROTO-001).

### Changed
- `Cargo.toml` / `Cargo.lock`: Downgraded the direct `bitcoin 0.33.0-beta` → `0.32.102` (converging on the stable `bdk_wallet` line) and bumped `secp256k1 0.32.0-beta.2` → `0.33.1`, fully removing the yanked `secp256k1 0.32.0-beta.2` from the dependency graph (#320).
- Migrated the `bitcoin` 0.33 modular API (`ScriptPubKeyBuf`/`ScriptSigBuf`/`TapScript*`, `Transaction { input, output }` + `TxOut.value`, `Witness::nth`, `Version::non_standard`, `XOnlyPublicKey::from_slice`/`to_byte_array`) to 0.32-compatible forms across `src/protocol/`, `src/signing/`, and `src/enclave/` (#320).

### Security & Governance
- Removed tracked root operational artifacts (`.audit_report_session57.md`, root `pre_commit_review.json`) from git, updated `.gitignore`, and hardened `.github/workflows/hygiene.yml` CI checks.
- `.github/workflows/hygiene.yml`: Hardened repository hygiene CI check to verify no tracked test-results, playwright-reports, coverage output, release evidence, or sensitive credentials/config files exist in git.
