# Stale-claim audit — conxius-enclave-sdk (session 4 of 16)

> **Date:** 2026-12-20 | **Commit:** `bffdb2e` | **Method:** current-facing docs vs code
> **Scope:** README, AGENTS, SECURITY, RELEASING, CHANGELOG, PRODUCTION_READINESS
> **Excluded by design:** `prs/*` archives, `SESSION_HISTORY.md`, dated audit reports.

## Verdicts

| # | Claim | Source | Evidence | Verdict | Action |
|:--|:---|:---|:---|:---|:---|
| 1 | Version badge `2.2.0` | README | `Cargo.toml` 2.2.1 | **Stale** | Fixed to 2.2.1 |
| 2 | "latest release/tag `v2.2.0`; `Cargo.toml` declares `2.2.0`" | README | `Cargo.toml` 2.2.1; `CHANGELOG` 2.2.1 (2026-12-17) | **Stale** | Fixed to v2.2.1 / 2.2.1 |
| 3 | "v2.2.0 on `dev`; latest crates.io v2.1.0" | AGENTS | Repo is 2.2.1; crates.io is 2.1.0 (verified 2026-12-20) | **Stale (repo)** | Fixed repo version; crates.io 2.1.0 confirmed |
| 4 | "metadata 2.2.0 (unreleased); latest release/tag v2.1.0" | RELEASING | 2.2.1 released 2026-12-17 | **Stale** | Fixed |
| 5 | "2.x conditional support; no unqualified production support" | SECURITY | Matches README status | Accurate | — |
| 6 | "value-bearing signing conditional pending #240" | README, SECURITY | Consistent across both | Accurate (runtime unverified) | — |
| 7 | Android StrongBox is a bounded authorization/evidence contract, not a production signer | README | Matches architecture boundary doc | Accurate | — |
| 8 | 2.2.1 is a republish; 2.2.0 immutable tag was deleted, no library code change | CHANGELOG | Consistent | Accurate | — |

## Fixed in this PR

- README: badge and release/`Cargo.toml` version → 2.2.1.
- AGENTS: repo version → v2.2.1; crates.io 2.1.0 confirmed (2026-12-20).
- RELEASING: metadata/release version → 2.2.1 / v2.2.1.

## Registry verification (2026-12-20)

- crates.io: **2.1.0** (2.2.1 is tagged on GitHub but not published to crates.io).

## Runtime unverified

- #240 release-signing contract and independent cryptographic review.
- Live Nitro/TEE qualification for value-bearing signing.

## Next session

`conxius-wallet` (L2 wallet). Then `conxian_market`, `lib-conxian-core`, `conxian-business`,
the three sites, `.github`, `.github-private`, `conxian-tenant0-access`,
`dual-spiral-research-extension`, `governance-provider`.
