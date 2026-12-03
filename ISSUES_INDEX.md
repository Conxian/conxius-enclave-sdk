# Conxius Enclave SDK Issues Index

> Snapshot generated from the GitHub API at `2026-11-21T14:30:00Z`.
>
> **Partial sync (2026-12-02)**: issues #889–#892 and #896 were added by hand, with
> local mirrors in `issues/0889.md`–`0892.md` and `issues/0896.md`. The rest of this file is unchanged from
> the 2026-11-21 snapshot and is stale — GitHub reports 62 issues (13 open) and
> 826 PRs, against 41/288 mirrored locally. Run `scripts/sync_issues.sh` for a
> full refresh rather than trusting the counts below.

> **Snapshot semantics:** This file is a point-in-time copy, not the live tracker. GitHub Issues is authoritative; open [the live issue list](https://github.com/Conxian/conxius-enclave-sdk/issues?q=is%3Aissue) before acting. Closed entries record a GitHub outcome only and do not establish implementation completeness, production readiness, security review, release acceptance, or support. See [PRODUCTION_READINESS.md](./PRODUCTION_READINESS.md).

## Summary

- **Total Issues**: 63
- **Open Issues**: 14
- **Closed Issues**: 49

## Open Issues

- [ ] [**#202**](https://github.com/Conxian/conxius-enclave-sdk/issues/202): [P0] Complete independent security review and release acceptance evidence
  - Labels: documentation, release, provenance, quality, priority-critical, type:change, priority:P0, state:intake
  - Assigned: botshelomokoka

- [ ] [**#240**](https://github.com/Conxian/conxius-enclave-sdk/issues/240): [P0] Operationalize attestation roots, collateral, revocation, and distributed replay
  - Labels: enhancement, cryptography, priority-critical, type:change, priority:P0, state:intake
  - Assigned: botshelomokoka

- [ ] [**#241**](https://github.com/Conxian/conxius-enclave-sdk/issues/241): [P0] Qualify Android KeyMint/StrongBox authorization and Play Integrity verification
  - Labels: enhancement, cryptography, priority-critical, type:research, priority:P0, state:intake
  - Assigned: botshelomokoka

- [ ] [**#509**](https://github.com/Conxian/conxius-enclave-sdk/issues/509): Turnkey KMaaS: pre-attested TEE compute + hardware-enforced threshold signing
  - Labels: type:change, priority:P3, state:intake
  - Assigned: unassigned

- [ ] [**#559**](https://github.com/Conxian/conxius-enclave-sdk/issues/559): P0: Qualify decentralized signing with community-verifiable evidence
  - Labels: type:research, priority:P0, state:intake
  - Assigned: unassigned

- [ ] [**#583**](https://github.com/Conxian/conxius-enclave-sdk/issues/583): P0: Qualify live hardware provider collateral and StrongBox offline boundaries (Hole 2.1)
  - Labels: type:research, priority:P0, state:intake
  - Assigned: unassigned

- [ ] [**#676**](https://github.com/Conxian/conxius-enclave-sdk/issues/676): P1: Adopt org-wide business operations evidence contract
  - Labels: type:governance, priority:P2, state:intake
  - Assigned: unassigned

- [ ] [**#701**](https://github.com/Conxian/conxius-enclave-sdk/issues/701): P4: Prepare enclave-sdk foundation donation package (FINOS/LFDT anchor)
  - Labels: type:finance, priority:P3, state:intake
  - Assigned: unassigned

- [ ] [**#720**](https://github.com/Conxian/conxius-enclave-sdk/issues/720): Open call: independent co-signer for the 2-of-3 FROST release key (join the ceremony)
  - Labels: type:governance, priority:P0, state:intake, evidence:required
  - Assigned: unassigned

- [ ] [**#889**](https://github.com/Conxian/conxius-enclave-sdk/issues/889): [P2] Track post-quantum Bitcoin maturation: QSB/PQB, wallet-rescue, BIP-360
  - Labels: bitcoin, research, protocol, type:research, priority:P2, state:intake
  - Assigned: unassigned

- [ ] [**#890**](https://github.com/Conxian/conxius-enclave-sdk/issues/890): [P2] Require quantum-exposure acknowledgement for value-bearing spends from key-exposed output classes
  - Labels: bitcoin, cryptography, attestation, type:change, priority:P2, state:intake
  - Assigned: unassigned

- [ ] [**#891**](https://github.com/Conxian/conxius-enclave-sdk/issues/891): [P3] Reconcile QSB reference script size (8,703 vs 9,923 bytes)
  - Labels: documentation, good first issue, technical-debt, bitcoin, priority:P3, state:intake
  - Assigned: unassigned

- [ ] [**#892**](https://github.com/Conxian/conxius-enclave-sdk/issues/892): [P3] Extend the QSB verifier to cover PQB `signature` and `timeline` stages
  - Labels: bitcoin, cryptography, research, type:change, priority:P3, state:intake
  - Assigned: unassigned

- [ ] [**#896**](https://github.com/Conxian/conxius-enclave-sdk/issues/896): [P2] `dev` and `staged` have no required status checks: documented CI gate is not enforced below `main`
  - Labels: ci-cd, github_actions, type:risk, priority:P2, state:intake, evidence:required
  - Assigned: unassigned

## Recently Closed Issues

- [x] [**#747**](https://github.com/Conxian/conxius-enclave-sdk/issues/747): [P2] F7: positional participant-id coupling breaks custom-id ceremonies; doc/API drift (closed 2026-11-21)
- [x] [**#746**](https://github.com/Conxian/conxius-enclave-sdk/issues/746): [P1] F6: value-bearing response replays across operation contexts (binding evidence omits context) (closed 2026-11-21)
- [x] [**#745**](https://github.com/Conxian/conxius-enclave-sdk/issues/745): [P1] F4: coordinator key_package custody breaks the no-full-key invariant; signing requires all n operators (closed 2026-11-21)
- [x] [**#744**](https://github.com/Conxian/conxius-enclave-sdk/issues/744): [P0] F3: threshold attestation composition lacks participant/device distinctness binding (closed 2026-11-21)
- [x] [**#558**](https://github.com/Conxian/conxius-enclave-sdk/issues/558): P0: Restore fail-closed PR #552 and publish truthful support inventory (closed 2026-11-21)

---

Refresh this snapshot with `./scripts/sync_issues.sh`, or read the live list directly.
