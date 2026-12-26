//! Canonical BN254 Groth16 conformance consumer (`conxius-enclave-sdk#1083`).
//!
//! Third implementation of the `nexus-state-transition-v1` wire contract, after
//! `conxian-nexus` (producer) and `conxian-gateway` (second consumer). The point
//! is not a new circuit: it is that the same published JSON produces the same
//! statement hash, verification-key id and proof digest here as it does in the
//! other two repositories.
//!
//! The BLS12-381 path in [`crate::protocol::bitvm2`] is a separate, labelled
//! capability. This module refuses it with a typed error rather than treating a
//! foreign-curve statement as unverifiable-but-acceptable.
//!
//! Domain strings are the shared `CONXIAN-GROTH16-*` contract domains, byte for
//! byte. `conxian-nexus#972` resolved the proof-digest domain in favour of the
//! shared string, so digests compose across repositories; a repository-scoped
//! domain here would reintroduce exactly the divergence that issue closed.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use thiserror::Error;

#[cfg(feature = "groth16-bn254")]
use ark_bn254::{Bn254, Fr};
#[cfg(feature = "groth16-bn254")]
use ark_ff::PrimeField;
#[cfg(feature = "groth16-bn254")]
use ark_groth16::{prepare_verifying_key, Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
#[cfg(feature = "groth16-bn254")]
use ark_serialize::CanonicalDeserialize;
#[cfg(feature = "groth16-bn254")]
use std::io::Cursor;

/// Canonical statement encoding domain, shared with Nexus and Gateway.
pub const STATEMENT_ENCODING_DOMAIN: &[u8] = b"CONXIAN-GROTH16-STATEMENT-ENCODING-V1";
/// Statement hash domain, shared with Nexus and Gateway.
pub const STATEMENT_HASH_DOMAIN: &[u8] = b"CONXIAN-GROTH16-STATEMENT-HASH-V1";
/// Verification-key id domain, shared with Nexus and Gateway.
pub const VERIFICATION_KEY_ID_DOMAIN: &[u8] = b"CONXIAN-GROTH16-VERIFICATION-KEY-ID-V1";
/// Proof digest domain. Shared, not repository-scoped: see `conxian-nexus#972`.
pub const PROOF_DIGEST_DOMAIN: &[u8] = b"CONXIAN-GROTH16-PROOF-DIGEST-V1";

/// Circuit identifier of the published state-transition vector.
pub const NEXUS_STATE_TRANSITION_CIRCUIT_ID: &str = "conxian-nexus-state-transition-bn254-v1";
/// Gateway envelope schema version this module accepts.
pub const GROTH16_SCHEMA_VERSION: u16 = 1;
/// Public-input slots reserved by the Nexus profile.
pub const NEXUS_STATE_TRANSITION_PUBLIC_INPUTS: usize = 12;
/// A compressed BN254 Groth16 proof is 128 bytes.
pub const GROTH16_COMPRESSED_PROOF_BYTES: usize = 128;
/// Upper bound on trusted verification-key bytes, matching the other two repos.
pub const MAX_VERIFICATION_KEY_BYTES: usize = 1024 * 1024;

const FIELD_ENCODING_BN254_BIG_ENDIAN_32: u8 = 1;

/// BN254 scalar modulus in fixed-width big-endian form.
const BN254_SCALAR_MODULUS: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x4e, 0x3e, 0x1f, 0x59, 0x3f, 0x00, 0x00, 0x01,
];

/// Rejection classes declared by the published conformance vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectionClass {
    StatementRejected,
    PublicInputsRejected,
    KeyRejected,
    BlockContextRejected,
    ProofRejected,
}

impl RejectionClass {
    /// The string the vector uses in `negative[].expect`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StatementRejected => "statement_rejected",
            Self::PublicInputsRejected => "public_inputs_rejected",
            Self::KeyRejected => "key_rejected",
            Self::BlockContextRejected => "block_context_rejected",
            Self::ProofRejected => "proof_rejected",
        }
    }
}

#[derive(Debug, Error)]
pub enum Groth16Bn254Error {
    #[error("unsupported envelope schema version {0}")]
    UnsupportedSchemaVersion(u16),
    #[error("unsupported curve `{0}`: this path verifies BN254 only")]
    UnsupportedCurve(String),
    #[error("invalid circuit id")]
    InvalidCircuitId,
    #[error("circuit id mismatch: expected `{expected}`, found `{found}`")]
    CircuitMismatch { expected: String, found: String },
    #[error("malformed {field}: {reason}")]
    MalformedHex { field: &'static str, reason: String },
    #[error("envelope is not a canonical schema-v1 envelope: {0}")]
    MalformedEnvelope(String),
    #[error("raw witness material is not accepted over this boundary")]
    RawWitnessProvided,
    #[error("expected {expected} public inputs, found {found}")]
    PublicInputCount { expected: usize, found: usize },
    #[error("public input {index} is not a canonical BN254 scalar")]
    NonCanonicalPublicInput { index: usize },
    #[error("public input {slot} does not match the derived statement")]
    PublicInputMismatch { slot: usize },
    #[error("statement hash mismatch")]
    StatementHashMismatch,
    #[error("invalid verification key: {0}")]
    InvalidVerificationKey(String),
    #[error("verification key id does not match the key bytes")]
    VerificationKeyIdMismatch,
    #[error("verification key is not registered")]
    VerificationKeyNotFound,
    #[error("verification key is registered but disabled")]
    VerificationKeyDisabled,
    #[error("invalid block context: {0}")]
    InvalidBlockContext(String),
    #[error("proof anchor height {anchor_height} is above the current height {current_height}")]
    ProofFromFuture {
        current_height: u64,
        anchor_height: u64,
    },
    #[error("proof expired: current height {current_height} exceeds {max_valid_height}")]
    ProofExpired {
        current_height: u64,
        max_valid_height: u64,
    },
    #[error("current block height must be non-zero")]
    InvalidCurrentBlockHeight,
    #[error("invalid proof encoding: {0}")]
    InvalidProofEncoding(String),
    #[error("proof is rejected by the pairing check")]
    ProofRejected,
    #[error("pairing verification failed: {0}")]
    PairingVerification(String),
    #[error("BN254 verification is unavailable: build with the `groth16-bn254` feature")]
    VerificationUnavailable,
}

impl Groth16Bn254Error {
    /// Map onto the class the published vector declares for this defect.
    pub fn rejection_class(&self) -> RejectionClass {
        match self {
            Self::StatementHashMismatch => RejectionClass::StatementRejected,
            Self::PublicInputMismatch { .. }
            | Self::PublicInputCount { .. }
            | Self::NonCanonicalPublicInput { .. } => RejectionClass::PublicInputsRejected,
            Self::VerificationKeyNotFound
            | Self::VerificationKeyDisabled
            | Self::VerificationKeyIdMismatch
            | Self::InvalidVerificationKey(_) => RejectionClass::KeyRejected,
            Self::InvalidBlockContext(_)
            | Self::ProofFromFuture { .. }
            | Self::ProofExpired { .. }
            | Self::InvalidCurrentBlockHeight => RejectionClass::BlockContextRejected,
            Self::ProofRejected
            | Self::InvalidProofEncoding(_)
            | Self::PairingVerification(_)
            | Self::MalformedEnvelope(_)
            | Self::RawWitnessProvided
            | Self::UnsupportedCurve(_)
            | Self::UnsupportedSchemaVersion(_)
            | Self::InvalidCircuitId
            | Self::CircuitMismatch { .. }
            | Self::MalformedHex { .. }
            | Self::VerificationUnavailable => RejectionClass::ProofRejected,
        }
    }
}

/// Curve tag as it appears in the canonical encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Groth16Curve {
    Bn254,
}

impl Groth16Curve {
    fn tag(self) -> u8 {
        match self {
            Self::Bn254 => 1,
        }
    }
}

/// Bitcoin network as it appears in the canonical encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitcoinNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

impl BitcoinNetwork {
    pub fn parse(value: &str) -> Result<Self, Groth16Bn254Error> {
        match value {
            "mainnet" => Ok(Self::Mainnet),
            "testnet" => Ok(Self::Testnet),
            "signet" => Ok(Self::Signet),
            "regtest" => Ok(Self::Regtest),
            other => Err(Groth16Bn254Error::InvalidBlockContext(format!(
                "unsupported Bitcoin network `{other}`"
            ))),
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Mainnet => 1,
            Self::Testnet => 2,
            Self::Signet => 3,
            Self::Regtest => 4,
        }
    }
}

/// Block context the statement is anchored to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcoinBlockContext {
    pub network: BitcoinNetwork,
    pub block_height: u64,
    pub block_hash: [u8; 32],
    pub max_valid_height: Option<u64>,
}

impl BitcoinBlockContext {
    fn validate_at(&self, current_height: u64) -> Result<(), Groth16Bn254Error> {
        if self.block_height == 0 || self.block_hash == [0; 32] {
            return Err(Groth16Bn254Error::InvalidBlockContext(
                "anchor height and block hash must be non-zero".to_owned(),
            ));
        }
        if current_height < self.block_height {
            return Err(Groth16Bn254Error::ProofFromFuture {
                current_height,
                anchor_height: self.block_height,
            });
        }
        if let Some(max_height) = self.max_valid_height {
            if max_height < self.block_height {
                return Err(Groth16Bn254Error::InvalidBlockContext(
                    "max_valid_height must be at least block_height".to_owned(),
                ));
            }
            if current_height > max_height {
                return Err(Groth16Bn254Error::ProofExpired {
                    current_height,
                    max_valid_height: max_height,
                });
            }
        }
        Ok(())
    }
}

/// State roots supplied by the transition layer, never read from caller-supplied
/// public-input slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NexusStateTransition {
    pub prev_state_root: [u8; 32],
    pub next_state_root: [u8; 32],
}

/// 32-byte canonical scalar, validated to be below the BN254 modulus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldElement([u8; 32]);

impl FieldElement {
    /// Reject non-canonical encodings: a value at or above the modulus would be
    /// silently reduced by a field implementation, so two distinct 32-byte
    /// encodings could otherwise verify the same statement.
    pub fn from_bytes(bytes: [u8; 32], index: usize) -> Result<Self, Groth16Bn254Error> {
        if bytes >= BN254_SCALAR_MODULUS {
            return Err(Groth16Bn254Error::NonCanonicalPublicInput { index });
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Verification-key identifier: the domain-separated digest of the key bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerificationKeyId(pub [u8; 32]);

impl VerificationKeyId {
    pub fn from_key_bytes(bytes: &[u8]) -> Result<Self, Groth16Bn254Error> {
        if bytes.is_empty() || bytes.len() > MAX_VERIFICATION_KEY_BYTES {
            return Err(Groth16Bn254Error::InvalidVerificationKey(format!(
                "verification key must contain 1..={MAX_VERIFICATION_KEY_BYTES} bytes"
            )));
        }
        Ok(Self(domain_separated_hash(
            VERIFICATION_KEY_ID_DOMAIN,
            bytes,
        )))
    }
}

/// Canonical Gateway schema-v1 Groth16 envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalGroth16Envelope {
    pub schema_version: u16,
    pub curve: Groth16Curve,
    pub circuit_id: String,
    pub verification_key_id: VerificationKeyId,
    pub public_inputs: Vec<FieldElement>,
    pub witness_commitment: [u8; 32],
    pub block_context: BitcoinBlockContext,
    pub proof: Vec<u8>,
    pub statement_hash: [u8; 32],
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEnvelope {
    schema_version: u16,
    curve: String,
    circuit_id: String,
    verification_key_id: String,
    public_inputs: Vec<String>,
    witness_commitment: String,
    block_context: RawBlockContext,
    proof: String,
    statement_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBlockContext {
    network: String,
    block_height: u64,
    block_hash: String,
    max_valid_height: Option<u64>,
}

/// Parse a canonical envelope. Structural defects are rejected before any
/// cryptographic work, so a malformed envelope never reaches the digest path.
pub fn parse_envelope(
    value: &serde_json::Value,
) -> Result<CanonicalGroth16Envelope, Groth16Bn254Error> {
    if value.get("witness").is_some() || value.get("raw_witness").is_some() {
        return Err(Groth16Bn254Error::RawWitnessProvided);
    }
    let raw: RawEnvelope = serde_json::from_value(value.clone())
        .map_err(|error| Groth16Bn254Error::MalformedEnvelope(error.to_string()))?;
    if raw.schema_version != GROTH16_SCHEMA_VERSION {
        return Err(Groth16Bn254Error::UnsupportedSchemaVersion(
            raw.schema_version,
        ));
    }
    let curve = match raw.curve.as_str() {
        "bn254" => Groth16Curve::Bn254,
        other => return Err(Groth16Bn254Error::UnsupportedCurve(other.to_owned())),
    };
    if raw.public_inputs.len() != NEXUS_STATE_TRANSITION_PUBLIC_INPUTS {
        return Err(Groth16Bn254Error::PublicInputCount {
            expected: NEXUS_STATE_TRANSITION_PUBLIC_INPUTS,
            found: raw.public_inputs.len(),
        });
    }
    let public_inputs = raw
        .public_inputs
        .iter()
        .enumerate()
        .map(|(index, value)| {
            decode_fixed_hex(value, "public input")
                .and_then(|bytes| FieldElement::from_bytes(bytes, index))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if raw.proof.len() != GROTH16_COMPRESSED_PROOF_BYTES * 2 {
        return Err(Groth16Bn254Error::InvalidProofEncoding(format!(
            "proof must be exactly {} hexadecimal characters",
            GROTH16_COMPRESSED_PROOF_BYTES * 2
        )));
    }
    Ok(CanonicalGroth16Envelope {
        schema_version: raw.schema_version,
        curve,
        circuit_id: raw.circuit_id,
        verification_key_id: VerificationKeyId(decode_fixed_hex(
            &raw.verification_key_id,
            "verification_key_id",
        )?),
        public_inputs,
        witness_commitment: decode_fixed_hex(&raw.witness_commitment, "witness_commitment")?,
        block_context: BitcoinBlockContext {
            network: BitcoinNetwork::parse(&raw.block_context.network)?,
            block_height: raw.block_context.block_height,
            block_hash: decode_fixed_hex(&raw.block_context.block_hash, "block_hash")?,
            max_valid_height: raw.block_context.max_valid_height,
        },
        proof: decode_hex(&raw.proof, "proof")?,
        statement_hash: decode_fixed_hex(&raw.statement_hash, "statement_hash")?,
    })
}

/// Trusted verification keys, supplied at start-up rather than by the caller of
/// a verification request.
#[derive(Debug, Default)]
pub struct TrustedVerificationKeys {
    entries: HashMap<[u8; 32], TrustedKey>,
}

#[derive(Debug)]
struct TrustedKey {
    circuit_id: String,
    enabled: bool,
    #[cfg(feature = "groth16-bn254")]
    prepared: PreparedVerifyingKey<Bn254>,
}

impl TrustedVerificationKeys {
    /// Register key bytes under their derived id. The id is recomputed here, so
    /// a mislabelled key cannot be registered.
    pub fn register(
        &mut self,
        circuit_id: &str,
        key_bytes: &[u8],
    ) -> Result<VerificationKeyId, Groth16Bn254Error> {
        validate_circuit_id(circuit_id)?;
        let id = VerificationKeyId::from_key_bytes(key_bytes)?;
        #[cfg(feature = "groth16-bn254")]
        let prepared = {
            let vk = deserialize_exact::<VerifyingKey<Bn254>>(
                key_bytes,
                Groth16Bn254Error::InvalidVerificationKey,
            )?;
            prepare_verifying_key(&vk)
        };
        if let Some(existing) = self.entries.get(&id.0) {
            if existing.circuit_id != circuit_id {
                return Err(Groth16Bn254Error::CircuitMismatch {
                    expected: existing.circuit_id.clone(),
                    found: circuit_id.to_owned(),
                });
            }
            return Ok(id);
        }
        self.entries.insert(
            id.0,
            TrustedKey {
                circuit_id: circuit_id.to_owned(),
                enabled: true,
                #[cfg(feature = "groth16-bn254")]
                prepared,
            },
        );
        Ok(id)
    }

    fn resolve(
        &self,
        envelope: &CanonicalGroth16Envelope,
    ) -> Result<&TrustedKey, Groth16Bn254Error> {
        let entry = self
            .entries
            .get(&envelope.verification_key_id.0)
            .ok_or(Groth16Bn254Error::VerificationKeyNotFound)?;
        if !entry.enabled {
            return Err(Groth16Bn254Error::VerificationKeyDisabled);
        }
        if entry.circuit_id != envelope.circuit_id {
            return Err(Groth16Bn254Error::CircuitMismatch {
                expected: entry.circuit_id.clone(),
                found: envelope.circuit_id.clone(),
            });
        }
        Ok(entry)
    }
}

/// Verified-statement receipt. Deliberately not a signature: signing is a
/// separate capability, and the receipt id domain is still Nexus-scoped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationReceipt {
    pub statement_hash: [u8; 32],
    pub verification_key_id: VerificationKeyId,
    pub proof_digest: [u8; 32],
}

/// BN254 Groth16 verifier over the canonical statement encoding.
///
/// Without the `groth16-bn254` feature every verification fails closed with
/// [`Groth16Bn254Error::VerificationUnavailable`].
#[derive(Debug, Clone, Default)]
pub struct Bn254Groth16Verifier {
    _private: (),
}

impl Bn254Groth16Verifier {
    pub fn new() -> Self {
        Self { _private: () }
    }

    /// Verify `envelope` against an explicitly supplied transition and the
    /// trusted keys for the envelope's circuit.
    pub fn verify(
        &self,
        trusted: &TrustedVerificationKeys,
        transition: &NexusStateTransition,
        envelope: &CanonicalGroth16Envelope,
        current_block_height: u64,
    ) -> Result<VerificationReceipt, Groth16Bn254Error> {
        if current_block_height == 0 {
            return Err(Groth16Bn254Error::InvalidCurrentBlockHeight);
        }
        if envelope.schema_version != GROTH16_SCHEMA_VERSION {
            return Err(Groth16Bn254Error::UnsupportedSchemaVersion(
                envelope.schema_version,
            ));
        }
        if envelope.curve != Groth16Curve::Bn254 {
            return Err(Groth16Bn254Error::UnsupportedCurve(
                "only BN254 is canonical".to_owned(),
            ));
        }
        validate_circuit_id(&envelope.circuit_id)?;

        // Block context is validated before the slot derivation so an
        // out-of-window anchor reports as a context failure, not as a
        // public-input divergence.
        envelope.block_context.validate_at(current_block_height)?;

        if envelope.public_inputs.len() != NEXUS_STATE_TRANSITION_PUBLIC_INPUTS {
            return Err(Groth16Bn254Error::PublicInputCount {
                expected: NEXUS_STATE_TRANSITION_PUBLIC_INPUTS,
                found: envelope.public_inputs.len(),
            });
        }
        let derived = derive_public_inputs(
            transition,
            &envelope.block_context,
            envelope.witness_commitment,
        )?;
        if envelope.public_inputs.as_slice() != derived.as_slice() {
            let slot = envelope
                .public_inputs
                .iter()
                .zip(derived.iter())
                .position(|(found, expected)| found != expected)
                .unwrap_or(0);
            return Err(Groth16Bn254Error::PublicInputMismatch { slot });
        }

        let computed_hash = statement_hash(envelope)?;
        if computed_hash != envelope.statement_hash {
            return Err(Groth16Bn254Error::StatementHashMismatch);
        }

        let trusted_key = trusted.resolve(envelope)?;

        #[cfg(feature = "groth16-bn254")]
        {
            let proof = deserialize_exact::<Proof<Bn254>>(
                &envelope.proof,
                Groth16Bn254Error::InvalidProofEncoding,
            )?;
            let inputs = envelope
                .public_inputs
                .iter()
                .map(|input| Fr::from_be_bytes_mod_order(input.as_bytes()))
                .collect::<Vec<_>>();
            let valid = Groth16::<Bn254>::verify_proof(&trusted_key.prepared, &proof, &inputs)
                .map_err(|error| Groth16Bn254Error::PairingVerification(error.to_string()))?;
            if !valid {
                return Err(Groth16Bn254Error::ProofRejected);
            }
            Ok(VerificationReceipt {
                statement_hash: computed_hash,
                verification_key_id: envelope.verification_key_id,
                proof_digest: proof_digest(&envelope.proof),
            })
        }

        // The boundary checks above still run, so a malformed statement is
        // reported as malformed rather than as a missing feature.
        #[cfg(not(feature = "groth16-bn254"))]
        {
            let _ = (trusted_key, computed_hash);
            Err(Groth16Bn254Error::VerificationUnavailable)
        }
    }
}

/// Derive the exact Nexus profile-v1 input vector. Every 32-byte root or hash is
/// split into high/low 128-bit limbs without field reduction.
pub fn derive_public_inputs(
    transition: &NexusStateTransition,
    context: &BitcoinBlockContext,
    witness_commitment: [u8; 32],
) -> Result<[FieldElement; NEXUS_STATE_TRANSITION_PUBLIC_INPUTS], Groth16Bn254Error> {
    let [prev_hi, prev_lo] = split_32(transition.prev_state_root);
    let [next_hi, next_lo] = split_32(transition.next_state_root);
    let [block_hi, block_lo] = split_32(context.block_hash);
    let [witness_hi, witness_lo] = split_32(witness_commitment);
    Ok([
        prev_hi,
        prev_lo,
        next_hi,
        next_lo,
        field_from_u64(context.network.tag() as u64),
        field_from_u64(context.block_height),
        block_hi,
        block_lo,
        field_from_u64(u64::from(context.max_valid_height.is_some())),
        field_from_u64(context.max_valid_height.unwrap_or(0)),
        witness_hi,
        witness_lo,
    ])
}

/// Reproduce the statement hash the producer published.
pub fn statement_hash(envelope: &CanonicalGroth16Envelope) -> Result<[u8; 32], Groth16Bn254Error> {
    Ok(domain_separated_hash(
        STATEMENT_HASH_DOMAIN,
        &canonical_statement_encode(envelope)?,
    ))
}

/// Reproduce the proof digest on the shared contract domain.
pub fn proof_digest(proof: &[u8]) -> [u8; 32] {
    domain_separated_hash(PROOF_DIGEST_DOMAIN, proof)
}

fn canonical_statement_encode(
    envelope: &CanonicalGroth16Envelope,
) -> Result<Vec<u8>, Groth16Bn254Error> {
    validate_circuit_id(&envelope.circuit_id)?;
    if envelope.public_inputs.len() != NEXUS_STATE_TRANSITION_PUBLIC_INPUTS {
        return Err(Groth16Bn254Error::PublicInputCount {
            expected: NEXUS_STATE_TRANSITION_PUBLIC_INPUTS,
            found: envelope.public_inputs.len(),
        });
    }
    let mut encoded = Vec::new();
    encoded.extend_from_slice(STATEMENT_ENCODING_DOMAIN);
    encoded.extend_from_slice(&envelope.schema_version.to_be_bytes());
    encoded.push(envelope.curve.tag());
    encoded.push(FIELD_ENCODING_BN254_BIG_ENDIAN_32);
    append_len(&mut encoded, envelope.circuit_id.as_bytes());
    encoded.extend_from_slice(&envelope.verification_key_id.0);
    append_u32(&mut encoded, envelope.public_inputs.len());
    for input in &envelope.public_inputs {
        encoded.extend_from_slice(input.as_bytes());
    }
    encoded.extend_from_slice(&envelope.witness_commitment);
    encoded.push(envelope.block_context.network.tag());
    encoded.extend_from_slice(&envelope.block_context.block_height.to_be_bytes());
    encoded.extend_from_slice(&envelope.block_context.block_hash);
    match envelope.block_context.max_valid_height {
        Some(height) => {
            encoded.push(1);
            encoded.extend_from_slice(&height.to_be_bytes());
        }
        None => encoded.push(0),
    }
    Ok(encoded)
}

fn split_32(bytes: [u8; 32]) -> [FieldElement; 2] {
    let mut high = [0u8; 32];
    let mut low = [0u8; 32];
    high[16..].copy_from_slice(&bytes[..16]);
    low[16..].copy_from_slice(&bytes[16..]);
    [
        FieldElement::from_bytes(high, 0).expect("high limb of a 128-bit split is canonical"),
        FieldElement::from_bytes(low, 0).expect("low limb of a 128-bit split is canonical"),
    ]
}

fn field_from_u64(value: u64) -> FieldElement {
    let mut bytes = [0u8; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    FieldElement::from_bytes(bytes, 0).expect("u64 is below the BN254 scalar modulus")
}

fn validate_circuit_id(value: &str) -> Result<(), Groth16Bn254Error> {
    if value.is_empty()
        || value.len() > 128
        || !value.is_ascii()
        || value.chars().any(|character| !character.is_ascii_graphic())
    {
        return Err(Groth16Bn254Error::InvalidCircuitId);
    }
    Ok(())
}

fn domain_separated_hash(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update((payload.len() as u32).to_be_bytes());
    hasher.update(payload);
    hasher.finalize().into()
}

fn append_len(target: &mut Vec<u8>, bytes: &[u8]) {
    append_u32(target, bytes.len());
    target.extend_from_slice(bytes);
}

fn append_u32(target: &mut Vec<u8>, value: usize) {
    target.extend_from_slice(&(value as u32).to_be_bytes());
}

fn decode_hex(value: &str, field: &'static str) -> Result<Vec<u8>, Groth16Bn254Error> {
    hex::decode(value).map_err(|error| Groth16Bn254Error::MalformedHex {
        field,
        reason: error.to_string(),
    })
}

fn decode_fixed_hex<const N: usize>(
    value: &str,
    field: &'static str,
) -> Result<[u8; N], Groth16Bn254Error> {
    if value.len() != N * 2 {
        return Err(Groth16Bn254Error::MalformedHex {
            field,
            reason: format!("expected exactly {} hexadecimal characters", N * 2),
        });
    }
    let bytes = decode_hex(value, field)?;
    bytes
        .try_into()
        .map_err(|_| Groth16Bn254Error::MalformedHex {
            field,
            reason: "unexpected length".to_owned(),
        })
}

#[cfg(feature = "groth16-bn254")]
fn deserialize_exact<T: CanonicalDeserialize>(
    bytes: &[u8],
    wrap: fn(String) -> Groth16Bn254Error,
) -> Result<T, Groth16Bn254Error> {
    let mut cursor = Cursor::new(bytes);
    T::deserialize_compressed(&mut cursor).map_err(|error| wrap(error.to_string()))
}
