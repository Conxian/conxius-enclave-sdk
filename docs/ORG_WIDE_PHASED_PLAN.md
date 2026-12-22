# Conxian Org-Wide Phased Plan

> Generated 2026-08-30 by an AI agent (OpenHands) during the Session 63
> org-wide sweep. This is a living map of the 16-repo Conxian org: inventory,
> dependency chain, open work, phased execution order, costs, and the repos each
> phase touches. Canonical home should eventually be `.github-private` (the
> central "Map and Guide"); this copy lives in the SDK so it can travel with the
> dependency-chain work.

## 1. Org inventory (16 repos)

> **Refreshed 2026-12-22 from the GitHub API.** The 2026-08-30 table listed three
> repositories that no longer exist — `Conxian` (Clarity, deleted), `conxian_ui`
> (deleted), and `conxius-orbit` (deleted; the earlier "archived" label was wrong,
> the API returns 404) — and omitted four that do exist. Counts below are live.

| Repo | Lang | Role | Open issues | Open PRs | Last push |
| --- | --- | --- | ---: | ---: | --- |
| `conxian-business` | Python | Portfolio governance / control plane | 100 | 0 | 2026-12-21 |
| `conxian-gateway` | Rust | Redis middleware, ISO 20022 bridge | 35 | 4 | 2026-12-22 |
| `conxius-platform` | TypeScript | Dev/ops + org-wide rulesets | 25 | 3 | 2026-12-22 |
| `conxius-enclave-sdk` | Rust | TEE/hardware signing SDK (source of truth for crypto) | 16 | 10 | 2026-12-20 |
| `.github-private` | Python | Central "Map and Guide" (private) | 13 | 0 | 2026-12-20 |
| `.github` | Python | Public defaults / doc guidance | 12 | 2 | 2026-12-20 |
| `conxian-nexus` | Rust | Postgres/Redis delivery runtime (`sqlx`+`redis`) | 9 | 2 | 2026-12-20 |
| `conxian_market` | TypeScript | Discovery / deployment / settlement / escrow | 9 | 2 | 2026-12-20 |
| `conxius-wallet` | TypeScript | Android-first, offline-first sovereign wallet | 8 | 9 | 2026-12-21 |
| `lib-conxian-core` | Rust | Shared protocol primitives | 5 | 3 | 2026-12-22 |
| `conxian-labs-site` | HTML | Marketing site | 4 | 5 | 2026-12-20 |
| `conxian-tenant0-access` | Python | Tenant-0 vault and access (private) | 4 | 1 | 2026-12-22 |
| `conxian.github.io` | HTML | GitHub Pages | 1 | 1 | 2026-12-20 |
| `conxian-org-site` | MDX | Org site | 1 | 4 | 2026-12-20 |
| `dual-spiral-research-extension` | JavaScript | Research extension | 0 | 0 | 2026-12-20 |
| `governance-provider` | — | Governance taxonomy publisher (placeholder; publishes nothing, so the platform taxonomy lock stays fail-closed) | 0 | 0 | 2026-12-20 |

**Totals: 242 open issues, 46 open PRs.**

> No PR can merge org-wide until the GitHub Actions billing lock lifts (2027-01-05).
> Every workflow job fails before starting with "your account is locked due to a
> billing issue", so the PR column is queued work, not throughput.

## 2. Dependency chain (already wired)

```
conxian-nexus  ──►  lib-conxian-core (full-sdk)  ──►  conxius-enclave-sdk (optional `enclave`)
```

`ReplayStore`/`IdempotencyStore` traits live in the SDK; production backends belong
in `conxian-nexus`, not in the SDK library.

## 3. Cross-repo state just changed (Session 63)

- **SDK #321 merged** (`bitcoin 0.32.102` + `secp256k1 0.33.1`, yanked crate removed).
  This was the blocker for downstream lockfile resolution.
- **conxian-nexus PR #250 merged** — `IdempotencyStore` is now in nexus `main`.
  The earlier note ("ready-for-review; blocked by #320") is resolved.
- **`lib-conxian-core` PR #280** merged (2026-08-30): "align enclave-sdk references
  and re-export metadata" — the downstream re-alignment for #321, alongside #281
  (converge on SDK v2.0.17).
- **AWS KMS release key created + verified** (see §6): `kms:CreateKey`/`Encrypt`
  (`RSAES_OAEP_SHA_256`) and `ec2:RunInstances` confirmed on the designated IAM user.

## 4. Phased execution order

### Phase 0 — DONE this session
- SDK: dependency convergence (#321), Fedimint DLEQ crypto (#323), docs/gap sync + research (#322), governance (branch protection `SEC-005`), CodeQL triage.

### Phase 1 — Immediate, unblocked (cross-repo, Rust)
1. **`conxian-nexus` #251** — wire `IdempotencyStore` to Neon `Conxian Nexus` (`DATABASE_URL` + migration) + live-DB conformance suite mirroring `tests/durable_replay_conformance.rs`.
2. **`lib-conxian-core` PR #280** — review/merge the #321 re-alignment.
3. **SDK #242 (KMS half)** — bind the newly created KMS key into the Nitro release boundary (local qualification; key already exists).
4. **SDK** — record AWS capability evidence (connectivity + permission map + KMS key hash).

### Phase 2 — Provider/runtime evidence (external-heavy)
- **SDK #242** — AWS Nitro live attestation: `ec2:RunInstances` confirmed; launch `m5.xlarge` w/ enclave, build EIF from `enclave-poc/`, run `nitro-cli run-enclave`.
- **SDK #241** — Android KeyMint/StrongBox + Play Integrity (device required).
- **SDK #200** — WASM runtime evidence (headless Chromium/Node lanes; build already verified).

### Phase 3 — Product / market / business (org-wide)
- **`Conxian`** #532 (partnership security/legal), #530 (partnership gateway + Stacks.js SDK), #529 (partner usage ledger).
- **`conxian-business`** #938 (BOS-001 Gate 6 mainnet handoff), #989 (position research), #940 (FIBO ontology provenance).
- **`conxian-gateway`** #189 (BitVM3 garbled-circuit adapter) + 3 dependabot PRs (#348/#349/#350).
- **`conxius-wallet`** #444 (P0 value-op gate), #357 (tech debt), #356 (CI/CD baseline).
- **`conxius-platform`** #1223 (org-wide rulesets), #1212 (stale branch review), #1168 (Founder Rights research).
- **`conxian_market`** #8 (Treasury Dashboard) · **`conxian_ui`** #161 (preview) · **`conxian.github.io`** #3 (Pages deploy).
- **`.github`** #60 (license portfolio), #53 (repo presentation), #47 (security boundary).

## 5. Costs & "zero-to-cash" alignment

| Item | Cost | State |
| --- | --- | --- |
| AWS KMS key (`alias/conxian-nitro-release`, RSA_2048) | ~$1/mo + API | ✅ created & verified |
| AWS EC2 Nitro (`m5.xlarge`, eu-central-1) | ~$0.19/hr while running | not launched (needs consent) |
| Neon `Conxian Nexus` (pg17) | existing | already provisioned |
| All other work | software-only | no new spend |

Zero-to-cash note: the value path is **SDK (sign/attest) → lib-core → nexus
(idempotent settlement) → gateway (ISO 20022) → business (control plane) →
wallet/market (product)**. Phases 1–2 unblock the crypto/settlement spine; Phase 3
is where the business/market surfaces monetize it. Nothing in Phase 1 requires new
spend beyond the already-created KMS key.

## 6. AWS capability evidence (Session 63)

- Identity: `arn:aws:iam::<AWS_ACCOUNT_ID>:user/<IAM_USER>` (account `<AWS_ACCOUNT_ID>`).
- `ec2:RunInstances` ✅ (dry-run) · `ec2:DescribeImages/DescribeInstanceTypes` ✅.
- `kms:CreateKey/CreateAlias/DescribeKey/Encrypt(RSAES_OAEP_SHA_256)/GetPublicKey` ✅ (exercised).
- `kms:ListKeys/ListAliases` ✅ (read).
- `iam:SimulatePrincipalPolicy` / `ListAttachedUserPolicies` / `ListGroups` ❌ (cannot self-enumerate policy).
- KMS key: `RSA_2048`, `ENCRYPT_DECRYPT`, region `eu-central-1`, alias `alias/conxian-nitro-release`.
- `kms_key_identifier_hash` (SHA-256 of key ARN — matches the SDK's hash-only binding convention):
  `3023bd69185b63a2d3e28853def2a77f50fc11cf0ab7698c546716fbc86771e7`

## 7. Repos affected by Phase 1 (alignment)

- **Rust spine**: `conxius-enclave-sdk` → `lib-conxian-core` → `conxian-nexus` → `conxian-gateway` (all pinned through the #321 dependency line).
- **Downstream**: any repo consuming `lib-conxian-core`/`conxian-nexus` (gateway, business) picks up the idempotency + dependency changes transitively.
