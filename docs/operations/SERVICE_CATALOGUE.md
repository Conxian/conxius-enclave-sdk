# Service catalogue — conxius-enclave-sdk

Public-safe view of the services this repository owns. The canonical service
record, owner and SLO targets live in the access-gated business registry
(`conxian-business/docs/ITIL_OPERATING_MODEL.md`).

| Service | Role | Criticality | Public health | SLO target | Runbook |
|---|---|---|---|---|---|
| `conxius-enclave-sdk` | Hardware enclave SDK crate | high | n/a (library) | not declared in this repository | `docs/operations/ENCLAVE_RELEASE_ROLLBACK_RUNBOOK.md` |
| `nitro-provisioning` | Nitro enclave provisioning | high | n/a | not declared in this repository | `docs/operations/ENCLAVE_RELEASE_ROLLBACK_RUNBOOK.md` |
| `threshold-dkg` | Threshold DKG ceremony | high | n/a | not declared in this repository | `docs/operations/ENCLAVE_RELEASE_ROLLBACK_RUNBOOK.md` |

## Measurement caveat

Every SLO target is not yet independently measured. It is a declared target
until an independent measurement window exists. A healthy endpoint is not a
measured SLO, and a green workflow is not production acceptance.

## Boundary

- The repository observes, builds and ships; it does not take custody of funds.
- No customer data, secrets, contracts, payment records or exploit detail appears
  in this catalogue.
- Health endpoints listed here are liveness probes. They do not prove provider
  health, chain finality or qualification.
