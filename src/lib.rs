//! # conxius-enclave-sdk
//!
//! Hardware-backed security primitives for the broader Conxian ecosystem.
//! The SDK provides a high-integrity root of trust for wallet, signing,
//! attestation, and policy flows, with a Bitcoin-rooted universal-chain
//! capability surface.
//!
//! ## Capability surface
//!
//! * [`enclave`] — attestation, hardware provider classification, replay
//!   protection, and verifiers (AWS Nitro, PKCS#11, Android KeyMint, TPM 2.0).
//! * [`protocol`] — Bitcoin, Lightning, Babylon BTC staking, x402 M2M payments,
//!   bridges (settlement rails), and chain abstraction.
//! * [`signing`] — key management and signer backends.
//! * [`licensing`] — digital license terms and zero-manual-onboarding
//!   verification (Ed25519-signed license claims, API-key minting, seat
//!   allocation, and capability gating).
//!
//! ## Status
//!
//! Stable (conditional). Value-bearing signing and settlement remain gated on
//! the release-signing contract and independent cryptographic review. See
//! [`PRODUCTION_READINESS.md`](https://github.com/Conxian/conxius-enclave-sdk/blob/main/PRODUCTION_READINESS.md).
//!
//! ## Feature flags
//!
//! * `frost-crypto` — threshold signing (FROST); still resolves `crypto-bigint`
//!   transitively via `frost-secp256k1-tr`.
//! * `sdk-development-simulators` / `sdk-mock-cloud-enclave` — dev-only opt-ins.

pub mod config;
pub mod enclave;
pub mod protocol;
pub mod serde_big_array;
pub mod signing;
pub mod state;
pub mod telemetry;
pub mod wasm_support;

pub use protocol::licensing;

#[cfg(target_arch = "wasm32")]
pub mod wasm_bindings;

/// Convenience alias used throughout the SDK for fallible operations.
pub type ConclaveResult<T> = Result<T, ConclaveError>;

/// Protocol that the SDK names but cannot yet perform value-bearing operations on.
///
/// Used as the `protocol` field of [`ConclaveError::ProtocolUnsupported`]. Each
/// variant corresponds to a protocol module whose value-bearing path is gated
/// behind independent cryptographic review (see `PRODUCTION_READINESS.md`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, thiserror::Error,
)]
pub enum UnsupportedProtocol {
    #[error("FROST")]
    Frost,
    #[error("Fedimint")]
    Fedimint,
    #[error("Ark")]
    Ark,
    #[error("BitVM2")]
    BitVm2,
    #[error("Quantum-Safe Bitcoin")]
    Qsb,
}

/// Operation within a known protocol that cannot yet be performed.
///
/// Used as the `operation` field of [`ConclaveError::ProtocolUnsupported`]. The
/// variants are intentionally broad so they remain stable as individual
/// implementations mature.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, thiserror::Error,
)]
pub enum UnsupportedOperation {
    #[error("key package generation")]
    KeyPackageGeneration,
    #[error("DKG")]
    Dkg,
    #[error("threshold signing")]
    ThresholdSigning,
    #[error("federation registration or joining")]
    FederationMembership,
    #[error("minting")]
    Minting,
    #[error("note verification")]
    NoteVerification,
    #[error("DLEQ proof generation or verification")]
    DleqProof,
    #[error("threshold signature aggregation or validation")]
    ThresholdAggregation,
    #[error("V-UTXO key derivation")]
    VutxoKeyDerivation,
    #[error("V-UTXO recovery scan")]
    RecoveryScan,
    #[error("vTXO tree construction")]
    VtxoTreeConstruction,
    #[error("forfeit construction")]
    ForfeitConstruction,
    #[error("forfeit signing")]
    ForfeitSigning,
    #[error("commitment posting")]
    CommitmentPosting,
    #[error("challenge submission")]
    ChallengeSubmission,
    #[error("challenge resolution")]
    ChallengeResolution,
    #[error("challenge status")]
    ChallengeStatus,
    #[error("challenge-window evaluation")]
    ChallengeWindow,
    #[error("candidate grinding")]
    CandidateGrinding,
    #[error("transaction assembly")]
    TransactionAssembly,
    #[error("miner-direct submission")]
    MinerDirectSubmission,
}

/// Why a protocol/operation combination is unsupported.
///
/// Currently the only reason is `NoAuditedImplementation`. When a provider
/// implementation completes independent cryptographic review, the corresponding
/// [`UnsupportedProtocol`]/[`UnsupportedOperation`] pair will be removed from
/// this error path.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, thiserror::Error,
)]
pub enum UnsupportedReason {
    #[error("no audited implementation is available")]
    NoAuditedImplementation,
}

/// Secret-safe validation failures shared by the protocol boundary models.
///
/// These variants intentionally carry no caller-provided payload. That keeps
/// `Debug`, `Display`, and serde output safe when a boundary rejects malformed
/// or replayed protocol data.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, thiserror::Error,
)]
pub enum BoundaryValidationError {
    #[error("threshold is out of bounds")]
    InvalidThreshold,
    #[error("identifier is invalid")]
    InvalidIdentifier,
    #[error("identifier is duplicated")]
    DuplicateIdentifier,
    #[error("encoding version is unsupported")]
    InvalidEncodingVersion,
    #[error("opaque envelope is invalid")]
    InvalidEnvelope,
    #[error("submission is duplicated")]
    DuplicateSubmission,
    #[error("session owner is not authorized")]
    SessionOwnershipViolation,
    #[error("replayed observation conflicts with the recorded observation")]
    ReplayConflict,
    #[error("state transition is invalid")]
    InvalidStateTransition,
    #[error("external observation is invalid")]
    InvalidObservation,
    #[error("challenge window is invalid")]
    InvalidChallengeWindow,
}

/// Top-level error type returned by all SDK operations.
///
/// Variants are designed to be safe to log and transmit: none carry raw key
/// material, plaintext secrets, or caller-controlled byte buffers that could
/// leak sensitive data through `Debug` or `Display`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, thiserror::Error)]
pub enum ConclaveError {
    #[error("Hardware Enclave Error: {0}")]
    EnclaveFailure(String),
    #[error("Attestation verification failed: {0}")]
    Attestation(String),
    #[error("Cryptographic operation failed: {0}")]
    CryptoError(String),
    #[error("Invalid Payload provided")]
    InvalidPayload,
    #[error("clock rollback detected")]
    ClockRollback,
    #[error("trusted security clock unavailable")]
    ClockUnavailable,
    #[error("Invalid configuration: {0}")]
    InvalidConfiguration(String),
    #[error("ISO 20022 Error: {0}")]
    IsoError(String),
    #[error("Network error: {0}")]
    NetworkError(String),
    #[error("Rail Error: {0}")]
    RailError(String),
    #[error("BIP-322 error: {0}")]
    Bip322(#[from] protocol::bip322::Bip322Error),
    #[error("Unsupported Chain or Feature: {0}")]
    Unsupported(String),
    #[error("{protocol} {operation} is unsupported: {reason}")]
    ProtocolUnsupported {
        protocol: UnsupportedProtocol,
        operation: UnsupportedOperation,
        reason: UnsupportedReason,
    },
    #[error("protocol boundary validation failed: {0}")]
    BoundaryValidation(BoundaryValidationError),
    #[error("Unsupported WASM runtime: {0}")]
    UnsupportedRuntime(String),
    #[error("Unsupported WASM provider: {0}")]
    UnsupportedProvider(String),
    #[error("WASM secret export is forbidden")]
    SecretExportForbidden,
}

/// Convenience constructor for [`ConclaveError::ProtocolUnsupported`].
///
/// Always sets the reason to [`UnsupportedReason::NoAuditedImplementation`] so
/// call sites cannot accidentally supply a weaker rationale.
pub(crate) fn protocol_unsupported(
    protocol: UnsupportedProtocol,
    operation: UnsupportedOperation,
) -> ConclaveError {
    ConclaveError::ProtocolUnsupported {
        protocol,
        operation,
        reason: UnsupportedReason::NoAuditedImplementation,
    }
}

#[cfg(target_arch = "wasm32")]
impl From<ConclaveError> for wasm_bindgen::JsValue {
    fn from(err: ConclaveError) -> Self {
        wasm_bindgen::JsValue::from_str(&err.to_string())
    }
}
