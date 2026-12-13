# Deploy and rollback runbook — conxius-enclave-sdk

**Scope:** Conxius Enclave SDK services listed in [`SERVICE_CATALOGUE.md`](SERVICE_CATALOGUE.md).
**Owner:** `conxian-labs-operations`. **Last reviewed:** 2026-12-13.

This is the routine deploy and rollback path. It is not a production-acceptance
record and not an incident policy; see `conxian-business/docs/ITIL_OPERATING_MODEL.md`.

---

## 1. Preconditions

- The change is merged through the repository's promotion route and every required
  check is green on the exact commit being deployed.
- The change record states type, service(s), risk, rollback and verification.
- Credentials come from the repository's approved secret store. Never paste a
  secret into a workflow, issue or chat.

## 2. Deploy

1. Dispatch `.github/workflows/release-strict.yml` against the intended revision.
2. Watch the run to completion; do not start a second deploy while one is running.
3. Capture the run ID as the deploy evidence.

## 3. Verify

| Service | Probe |
|---|---|
| `conxius-enclave-sdk` | n/a (library) |
| `nitro-provisioning` | n/a |
| `threshold-dkg` | n/a |

- Confirm the deployed version matches the intended commit or tag.
- If a probe fails twice in a row, stop and roll back. Do not retry a failing
  deploy more than once without new information.

## 4. Rollback

1. Follow `docs/operations/RELEASE_RECOVERY_RUNBOOK.md`.
2. Do not re-run `dkg-ceremony.yml` against a live ceremony; start a new one.
3. Record the affected crate version and the recovery decision.

After rollback: re-run the probes, record the rollback run ID, and open a problem
record if the cause is not understood.

## 5. References

- Deploy workflow: `.github/workflows/release-strict.yml`
- Related records and commands:
- `RELEASING.md`
- `docs/operations/RELEASE_RECOVERY_RUNBOOK.md`
- `docs/operations/PUBLIC_OPERATIONS_RUNBOOK.md`

## 6. Post-deploy

- Attach the deploy and verification evidence to the change record.
- Record any residual risk with an owner and review date.
- An incident is declared only when a live service is degraded; a failed deploy
  that never served traffic is a change failure.
