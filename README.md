# conxius-enclave-sdk

Bitcoin-rooted universal-chain capability truth is recorded in the support inventory and [hardware driver research](docs/architecture/HARDWARE_DRIVER_QUALIFICATION_2026_10_14.md). Driver availability, signature validity, independent custody, and production qualification require separate evidence.

[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Security Policy](https://img.shields.io/badge/Security-Policy-red.svg)](SECURITY.md)
[![Version](https://img.shields.io/badge/version-2.2.1-blue.svg)](CHANGELOG.md)
[![Status](https://img.shields.io/badge/status-stable%20(conditional)-green.svg)](PRODUCTION_READINESS.md)

**Hardware-backed security primitives for the broader Conxian ecosystem.**

The SDK provides a high-integrity root of trust for security-sensitive wallet, signing, attestation, and policy flows.

## Status

**Stable (conditional).** The 2.x line is verified stable for the non-signing capability surface under the [2026-09-29 production-enablement audit](./docs/audits/PRODUCTION_ENABLEMENT_AUDIT_2026-09-29.md); value-bearing signing remains conditional pending the #240 release-signing contract and independent cryptographic review. Do **not** enable value-bearing production signing or settlement from this tree.

The latest published GitHub release/tag is `v2.2.1` (2026-12-17). `Cargo.toml` declares the same version `2.2.1`. Review the [support inventory](./docs/architecture/support-inventory.json) for exact, non-interchangeable counts and the [capability matrix](./docs/architecture/CAPABILITY_MATRIX.md) for the evidence boundary of each surface.

The `2.2.0` release adds the standard FDC3 3.0 `fdc3.payment` context and versioned swap-intent hashing. `fdc3.payment` intents use canonical hash version 2; every other intent, including the legacy `conxian.settlement` extension, keeps version 1. Version 1 hashing refuses a payment context so a caller cannot downgrade past the payment fields. See [`CHANGELOG.md`](./CHANGELOG.md) for the breaking wasm rename.

The `2.1.0` release adds the [`licensing`](https://docs.rs/conxius-enclave-sdk/latest/conxius_enclave_sdk/licensing/) module — digital license terms and zero-manual-onboarding verification (Ed25519-signed license claims, self-contained API-key minting/verification, seat allocation, and capability gating) — and removes the `crypto-bigint` dependency from the default graph (RUSTSEC-2026-0387).

## Quick Start

```bash
# Pin the latest published release.
[dependencies]
conxius-enclave-sdk = { git = "https://github.com/Conxian/conxius-enclave-sdk", tag = "v2.2.1" }
```

## Purpose

Provide reusable enclave-facing primitives for signing, attestation, device trust, and hardened key handling across Conxian-aligned applications and services.

The reusable contracts are part of the public `conxian.org` security surface. Commercial `conxian-labs.com` work covers provider integration, qualification, deployment support, and bespoke audits without changing the non-custodial rules. Conxian has no native token or staking asset.

Android StrongBox support is currently a bounded authorization/evidence contract, not a production hardware signer. See [the offline signing boundary](./docs/architecture/ANDROID_STRONGBOX_OFFLINE_BOUNDARY.md) for the verified state and launch gates.

## Scope

This repository focuses on:

- enclave and keystore abstractions
- attestation and trust reporting interfaces
- signing primitives and key lifecycle controls
- reusable SDK surfaces for higher-level ecosystem components

This repository does **not** act as a complete wallet, DAO-facing governance surface, or business operating system.

## Relationship to the Conxian stack

- `conxius-wallet` is the sovereign wallet and reference client.
- `conxian-gateway` and `conxian-nexus` provide middleware and service-side integration surfaces.
- `lib-conxian-core` provides broader shared primitives across the stack.

## Key Features

| Feature | Status | Description |
|---------|--------|-------------|
| Hardware Attestation | Typed, fail-closed foundations; no production-supported provider | Provider taxonomy and bounded verifier foundations exist, but live provider collateral, key custody/operation binding, qualification, and release evidence remain incomplete |
| FROST DKG | Production RFC 9591 DKG & threshold signing | Un-quarantined RFC 9591 DKG share verification, single-use nonce lifecycle, and ZF FROST threshold signing |
| Threshold Attestation | Threshold t-of-n signing + composed TEE attestation | `ThresholdEnclaveManager` composes M-of-N per-share TEE reports into a `DeviceIntegrityReport` and produces value-bearing FROST threshold signatures (feature-gated by `frost-crypto`) |
| Fedimint | Real BLS12-381 DLEQ proof & e-cash blinding | Chaum-Pedersen DLEQ proof creation, verification, and blind signature requests (`fedimint-crypto`); threshold mint provider-gated |
| BN254 conformance | Canonical Groth16 statement consumer | Reproduces the shared `nexus-state-transition-v1` statement hash, key id and proof digest, verifies the published proof by BN254 pairing, and rejects all eight published mutations (`groth16-bn254`); encoding agreement only, no soundness claim |
| Ark / BitVM2 | Typed foundation & Groth16 pairing verifier | Groth16 SNARK proof verification with BLS12-381 pairings (`groth16`); Ark vTXO tree construction & recovery scan; legacy WASM challenge paths fail closed |
| CCTP | Circle CCTP attestation validation | Verified canonical keccak256 message hashing and SEC1 secp256k1 ECDSA attestation signature validation |
| Ethereum / Taproot / BIP-322 | Scoped canonical verification/derivation | BIP-340/BIP-341/BIP-86, Ethereum address/message/signature validation, and native P2WPKH/P2TR key-path Simple verification are implemented in scope; broader script formats, Ethereum transaction construction, provider evidence, and production gates remain open |
| 42 chain/network/layer identifiers | Registry surface present | This is an SDK identifier count, not a live-connection claim; adapter, integration, and production evidence remain separate |
| WASM | WASM runtime evidence verified | Zeroized WasmSecretBuffer memory boundary, browser/Node/bundler/worker test evidence, and fail-closed protocol execution |

## Development

```bash
# Build
cargo build

# Test
cargo test

# WASM build
wasm-pack build

# WASM support boundary
# See docs/architecture/WASM_SUPPORT_MATRIX.md and
# docs/migrations/wasm-key-boundary.md before integrating signing or recovery.

# Format check
cargo fmt --all -- --check

# Lint
cargo clippy -- -D warnings
```

## Release Discipline

- Use Semantic Versioning for formal releases.
- Publish GitHub releases with annotated tags in the form `vX.Y.Z`.
- Record release-facing changes in [CHANGELOG.md](./CHANGELOG.md).
- Follow the workflow in [RELEASING.md](./RELEASING.md).
- See [PRODUCTION_READINESS.md](./PRODUCTION_READINESS.md) for release checklist.

## Documentation

- [PRODUCTION_READINESS.md](./PRODUCTION_READINESS.md) - Release checklist
- [Production-enablement audit](./docs/audits/PRODUCTION_ENABLEMENT_AUDIT_2026-09-29.md) - Findings, gates, unknowns, and public-safe evidence
- [Capability matrix](./docs/architecture/CAPABILITY_MATRIX.md) - API/evidence/support status by capability
- [Support inventory](./docs/architecture/support-inventory.json) - exact chain, asset, module, projection, and evidence-ledger measures
- [Decentralized signing inventory](./docs/architecture/decentralized-signing-inventory.json) - separates verified cryptography from independent custody and production qualification
- [Public signing conformance proof](./docs/architecture/public-signing-conformance-2026-10-14.json) - independently verifiable, non-release AWS KMS signatures with explicit non-claims
- [Protocol implementation roadmap](./docs/architecture/PROTOCOL_IMPLEMENTATION_ROADMAP.md) - requirements, boundaries, tests, CI/artifact gates, and non-production milestones
- [WASM support matrix](./docs/architecture/WASM_SUPPORT_MATRIX.md) - Runtime/provider boundaries and evidence requirements
- [WASM key-boundary migration](./docs/migrations/wasm-key-boundary.md) - Breaking API changes and migration guidance
- [FROST Treasury Integration Guide](./docs/guides/FROST_TREASURY_INTEGRATION.md) - Design/runbook; production implementation is not yet available
- [Telemetry operations](./docs/operations/TELEMETRY_OPERATIONS.md) - Minimized payload, delivery, failure-isolation, and retention contract
- [Public operations runbook](./docs/operations/PUBLIC_OPERATIONS_RUNBOOK.md) - Monitoring, disablement, incident, evidence, and rollback boundaries
- [Release recovery runbook](./docs/operations/RELEASE_RECOVERY_RUNBOOK.md) - Exact-candidate hold, recovery, and rollback evidence
- [TRACKING.md](./TRACKING.md) - Issue and PR tracking
- [REPOSITORY_ANALYSIS.md](./REPOSITORY_ANALYSIS.md) - Capabilities and gaps
- [docs/architecture/](docs/architecture/) - Architecture documentation

## Policies

- [CHANGELOG.md](./CHANGELOG.md)
- [CONTRIBUTING.md](./CONTRIBUTING.md)
- [SECURITY.md](./SECURITY.md)
- [CODEOWNERS](./CODEOWNERS)
- [RELEASING.md](./RELEASING.md)
- [REPO_OWNERSHIP.md](./REPO_OWNERSHIP.md)
- [DEBT_INVENTORY.md](./DEBT_INVENTORY.md)
- [LICENSE](./LICENSE)

## Support

- Support: [support@conxian-labs.com](mailto:support@conxian-labs.com)
- Security: [security@conxian-labs.com](mailto:security@conxian-labs.com)

## License

MIT
