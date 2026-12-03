# Branch Protection & CI Policy (CON-520)

To ensure the integrity of the production codebase, all core Conxian repositories must adhere to the following branch protection and required-check baseline.

## 0. Enforcement state — read this before relying on any rule below

The sections below state the **intended** baseline. It is not fully enforced today.
Measured 2026-12-02 via `GET /repos/Conxian/conxius-enclave-sdk/rules/branches/{branch}`:

| Trunk | `required_status_checks` | `required_approving_review_count` | `require_code_owner_review` |
| --- | --- | --- | --- |
| `main` | **yes** | 1 | **yes** |
| `staged` | **no** | 0 | **no** |
| `dev` | **no** | 0 | **no** |

Consequences on `dev` and `staged`:

- A pull request can merge while CI is pending or failing. Nothing gates on the checks in §3.
- `CODEOWNERS` is advisory. Its `*` fallback nominally requires owner review for every file,
  and none of it is enforced below `main`. Owner-gated files (`AGENTS.md`, `CHANGELOG.md`,
  `src/enclave/**`, `.github/workflows/**`) can be changed without owner review.
- "Required checks still enforced" is **not** a property of these trunks, so any automation
  that relies on it (admin-merge, auto-merge) is only as safe as its own pre-merge verification.

`main` is fully gated, so a bad change is still stopped at the `staged` → `main` promotion.
This is an early-warning and defence-in-depth gap, not an open path to production.

Tracked as `CI-005` in [`DEBT_INVENTORY.md`](../DEBT_INVENTORY.md) and
[#896](https://github.com/Conxian/conxius-enclave-sdk/issues/896). Closing it requires a
ruleset change, which needs owner action.

## 1. Protected Branches
- **Branch**: `main`.
- **Standard**: Strictly for mainnet-ready, production code.
- **Rule**: Direct commits are prohibited. All changes must arrive via Pull Request.
- **Ladder**: forward delivery is `dev → staged → main`. `dev` and `staged` are protected
  against deletion and force-push, and require a PR, but do not enforce §2 or §3 (see §0).

## 2. Pull Request Requirements
- **Mandatory Review**: On `main`, at least one approval from a designated owner (see `CODEOWNERS`)
  is required. `dev` and `staged` currently require zero approvals (see §0).
- **Review Scope**: Focus on security boundaries, Zero Secret Egress compliance, and No-Panic standards.
- **Merge Method**: Squash merge is preferred to maintain a clean, linear history.
  Note: squash merge is currently **disabled** in this repository's settings
  (`allow_squash_merge=false`), so merge commits and rebase are the available methods.

## 3. Required CI Checks
On `main`, the following checks must pass before a Pull Request can be merged. On `dev` and
`staged` they run but do not gate the merge (see §0).
- **Rust Tests** (`Rust Tests`): `cargo test` must pass all units and integration tests.
- **Linting** (`Linting`): `cargo fmt --check` and `cargo clippy -- -D warnings` must pass.
- **Hygiene** (`Repository Hygiene`): No testnet principals (`ST...`), forbidden extensions (`.key`, `.pem`), or sensitive files (`.env`) permitted in production paths.
- **WASM Build** (`WASM Build`): `wasm-pack build` must succeed for SDK repositories.
- **WASM Runtime Evidence** (`WASM Runtime Evidence`): generated Node.js,
  bundler, browser, and Web Worker harnesses must execute against artifacts
  built from the checked-out commit; build-only output is not runtime evidence.
- **Secret Scan** (`gitleaks`): Gitleaks findings must fail CI (fail-closed).
- **Coverage** (`Coverage Threshold (>= 70%)`): line coverage must remain at or above 70%.

## 4. Release Pipeline
- **Validation**: High-risk changes should be validated on a `staged` branch before merging to `main`.
- **Supply Chain Controls**: The full-history Gitleaks scan, release metadata/package validation, SBOM/provenance evidence, and post-publication registry digest comparison must pass in the single `release-strict.yml` path before a GitHub Release can be created.
- **Publication**: Only `release-strict.yml` publishes to crates.io. Its manual inputs either publish an absent version or verify an already-published matching artifact; they do not create a competing publisher.
- **Changelog**: Every PR that modifies logic must update `CHANGELOG.md` under the `[Unreleased]` section.
- **Versioning**: Version bumps must follow SemVer and occur during the final release tag workflow.

## 5. Drift Control
- Monthly audits are performed to ensure repositories haven't drifted from these standards.
- Any repository found with direct commits to `main` or bypassed CI checks will be flagged for immediate remediation.
