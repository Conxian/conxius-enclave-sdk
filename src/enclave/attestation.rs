use der::Decode;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
#[cfg(any(test, feature = "development-simulators"))]
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;

use crate::{ConclaveError, ConclaveResult};

#[cfg(test)]
pub const MAX_ATTESTATION_AGE_SECS: u64 = 300;
#[cfg(not(test))]
const MAX_ATTESTATION_AGE_SECS: u64 = 300;

#[cfg(test)]
pub const MAX_ATTESTATION_FUTURE_SKEW_SECS: u64 = 30;
#[cfg(not(test))]
const MAX_ATTESTATION_FUTURE_SKEW_SECS: u64 = 30;

/// Version of the canonical signed attestation envelope.
///
/// v3 adds the threshold-composition participant list (finding F3, #744) to the
/// signed envelope; v2 composites are rejected because they could not carry
/// participant/device distinctness evidence.
pub const ATTESTATION_ENVELOPE_VERSION: u16 = 3;

/// Provider-bound policy encoding. v3 adds the threshold operator-set pin
/// (finding F3, #744); earlier versions are not accepted as v3 aliases.
pub const ATTESTATION_POLICY_DIGEST_VERSION: u16 = 3;
pub const ATTESTATION_POLICY_DIGEST_DOMAIN: &str = "CONXIAN-ATTESTATION-POLICY/v3";

/// Provider identifiers understood by the attestation contract.
///
/// A variant means the SDK can name and policy-bind the provider. It does not
/// mean that a production verifier or signer for that provider is available.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum HardwareProviderType {
    IntelSgx,
    AndroidStrongBox,
    AwsNitro,
    Tpm20,
    AppleSecureEnclave,
    AmdSevSnp,
    ArmTrustZone,
    Keystone,
    Pkcs11Hsm,
    WebAuthnFido2,
}

impl HardwareProviderType {
    /// Canonical string identifier for the hardware provider type.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::IntelSgx => "INTEL_SGX_DCAP",
            Self::AndroidStrongBox => "ANDROID_STRONGBOX",
            Self::AwsNitro => "AWS_NITRO",
            Self::Tpm20 => "TPM_20",
            Self::AppleSecureEnclave => "APPLE_SECURE_ENCLAVE",
            Self::AmdSevSnp => "AMD_SEV_SNP",
            Self::ArmTrustZone => "ARM_TRUSTZONE",
            Self::Keystone => "KEYSTONE_RISCV",
            Self::Pkcs11Hsm => "PKCS11_HSM",
            Self::WebAuthnFido2 => "WEBAUTHN_FIDO2",
        }
    }

    /// Parse an exact provider identifier or an unambiguous legacy alias.
    ///
    /// Different attestation technologies and generic API/vendor labels cannot
    /// identify a provider. Parsing is inventory classification, not evidence.
    pub fn from_str_token(token: &str) -> Option<Self> {
        match token.trim() {
            "INTEL_SGX_DCAP" | "INTEL_SGX" | "SGX" => Some(Self::IntelSgx),
            "ANDROID_STRONGBOX" | "STRONGBOX" => Some(Self::AndroidStrongBox),
            "AWS_NITRO" | "NITRO" => Some(Self::AwsNitro),
            "TPM_20" | "TPM20" | "TPM" => Some(Self::Tpm20),
            "APPLE_SECURE_ENCLAVE" | "APPLE_SE" => Some(Self::AppleSecureEnclave),
            "AMD_SEV_SNP" => Some(Self::AmdSevSnp),
            "ARM_TRUSTZONE" | "ARM_TZ" | "TRUSTZONE" => Some(Self::ArmTrustZone),
            "KEYSTONE_RISCV" | "RISCV_KEYSTONE" => Some(Self::Keystone),
            "PKCS11_HSM" | "PKCS11" => Some(Self::Pkcs11Hsm),
            "WEBAUTHN_FIDO2" | "WEBAUTHN" | "FIDO2" => Some(Self::WebAuthnFido2),
            _ => None,
        }
    }

    /// Whether the provider represents a cloud TEE (AWS Nitro, Intel SGX, AMD SEV).
    pub fn is_cloud_tee(&self) -> bool {
        matches!(self, Self::AwsNitro | Self::IntelSgx | Self::AmdSevSnp)
    }

    /// Whether the provider represents a mobile secure enclave (StrongBox, Apple SE).
    pub fn is_mobile_enclave(&self) -> bool {
        matches!(self, Self::AndroidStrongBox | Self::AppleSecureEnclave)
    }

    /// Whether the provider represents an HSM or TPM module.
    pub fn is_hsm_or_tpm(&self) -> bool {
        matches!(self, Self::Pkcs11Hsm | Self::Tpm20)
    }

    /// Whether the provider uses RISC-V or ARM architectures.
    pub fn is_riscv_or_arm(&self) -> bool {
        matches!(self, Self::Keystone | Self::ArmTrustZone)
    }

    /// Claimed attestation tier used for policy construction and test fixtures.
    ///
    /// The provider verifier must independently establish this tier from
    /// authentic evidence before any report is accepted.
    pub fn policy_level_hint(&self) -> Option<AttestationLevel> {
        match self {
            Self::AndroidStrongBox | Self::AppleSecureEnclave => Some(AttestationLevel::StrongBox),
            Self::AwsNitro | Self::IntelSgx | Self::AmdSevSnp => Some(AttestationLevel::CloudTEE),
            Self::ArmTrustZone | Self::Keystone => Some(AttestationLevel::TEE),
            Self::Pkcs11Hsm | Self::Tpm20 | Self::WebAuthnFido2 => None,
        }
    }

    /// Driver interface specification reference.
    pub fn driver_interface_spec(&self) -> &'static str {
        match self {
            Self::IntelSgx => "Intel SGX DCAP / ECDSA Quote Specification",
            Self::AndroidStrongBox => "Android KeyMint v4 / StrongBox Keymaster SE API",
            Self::AwsNitro => "AWS Nitro Security Module (NSM) / COSE CBOR Attestation",
            Self::Tpm20 => "TCG TPM 2.0 Library Specification v1.85 / tpm2-pkcs11",
            Self::AppleSecureEnclave => "Apple DeviceCheck App Attest / Secure Enclave API",
            Self::AmdSevSnp => "AMD SEV-SNP Firmware ABI Spec / SVSM Interface",
            Self::ArmTrustZone => "Arm PSA Initial Attestation / TrustZone integration profile",
            Self::Keystone => "Keystone RISC-V TEE Enclave Framework / PMP Security Monitor",
            Self::Pkcs11Hsm => "OASIS PKCS#11 v3.2 Cryptographic Token Interface",
            Self::WebAuthnFido2 => "W3C WebAuthn Level 3 / FIDO Alliance MDS 3.1.1",
        }
    }
}

/// Hardware assurance tier claimed by an attestation report.
///
/// A higher tier indicates a stronger isolation guarantee. Policy verification
/// is required to establish the tier from authentic evidence; the report's
/// self-declared level is never trusted on its own.
///
/// - `Software` — no hardware isolation; accepted only by the crate-internal
///   test fixture.
/// - `TEE` — generic trusted execution environment; accepted only by the
///   crate-internal test fixture in the current release.
/// - `StrongBox` — Android StrongBox/KeyMint hardware-backed key storage.
/// - `CloudTEE` — cloud-hosted TEE (AWS Nitro, Intel SGX, AMD SEV-SNP).
/// - `Threshold` — composed M-of-N report whose share reports each satisfy the
///   single-mechanism policy.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum AttestationLevel {
    Software,
    TEE,
    StrongBox,
    CloudTEE,
    Threshold,
}

/// Category of an attestation report payload.
///
/// Currently only `DeviceIntegrity` reports are supported. The variant is
/// encoded in the signed envelope so a future report type cannot be confused
/// with an existing one.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum AttestationReportType {
    DeviceIntegrity,
}

/// Purpose bound into attestation evidence.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum AttestationPurpose {
    Sign,
    Verify,
}

impl AttestationPurpose {
    /// Stable string token used in the signed attestation envelope.
    pub fn canonical_token(self) -> &'static str {
        match self {
            Self::Sign => "PURPOSE_SIGN",
            Self::Verify => "PURPOSE_VERIFY",
        }
    }
}

/// Algorithm bound into attestation evidence.
///
/// The current evidence envelope is signed with Ed25519. The other variants
/// are retained as typed policy vocabulary for provider implementations that
/// will be added in a later checkpoint; production policy still requires the
/// exact algorithm declared by its configuration.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum AttestationAlgorithm {
    Ed25519,
    EcdsaSecp256k1,
    SchnorrSecp256k1,
}

impl AttestationAlgorithm {
    /// Stable string token used in the signed attestation envelope.
    pub fn canonical_token(self) -> &'static str {
        match self {
            Self::Ed25519 => "ALGORITHM_ED25519",
            Self::EcdsaSecp256k1 => "ALGORITHM_ECDSA_SECP256K1",
            Self::SchnorrSecp256k1 => "ALGORITHM_SCHNORR_SECP256K1",
        }
    }
}

/// Typed extension tokens used by the signed envelope and policy checks.
///
/// Unknown provider tokens are retained as `Opaque` so they remain covered by
/// the signature, but they can never satisfy a production policy requirement.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AttestationExtension {
    PurposeSign,
    PurposeVerify,
    AlgorithmEd25519,
    AlgorithmEcdsaSecp256k1,
    AlgorithmSchnorrSecp256k1,
    HardwareBacked,
    SecureBootEnabled,
    TeeEnabled,
    HardwareRootOfTrust,
    Simulated,
    SimulatedSoftwareOnly,
    PlatformCloud,
    OsVersion(String),
    ProviderIntelSgx,
    ProviderAndroidStrongBox,
    ProviderAwsNitro,
    ProviderTpm20,
    ProviderAppleSecureEnclave,
    ProviderAmdSevSnp,
    ProviderArmTrustZone,
    ProviderKeystone,
    ProviderPkcs11Hsm,
    ProviderWebAuthnFido2,
    Opaque(String),
    /// Framework metadata only; cannot identify a physical hardware provider.
    ProviderPhalaDstack,
}

impl AttestationExtension {
    fn from_token(token: &str) -> Option<Self> {
        if token.is_empty() || token.contains('|') || token.chars().any(char::is_control) {
            return None;
        }

        Some(match token {
            "PURPOSE_SIGN" => Self::PurposeSign,
            "PURPOSE_VERIFY" => Self::PurposeVerify,
            "ALGORITHM_ED25519" => Self::AlgorithmEd25519,
            "ALGORITHM_EC" | "ALGORITHM_ECDSA_SECP256K1" => Self::AlgorithmEcdsaSecp256k1,
            "ALGORITHM_SCHNORR_SECP256K1" => Self::AlgorithmSchnorrSecp256k1,
            "HARDWARE_BACKED" => Self::HardwareBacked,
            "SECURE_BOOT_ENABLED" => Self::SecureBootEnabled,
            "TEE_ENABLED" => Self::TeeEnabled,
            "HARDWARE_ROOT_OF_TRUST" => Self::HardwareRootOfTrust,
            "SIMULATED" => Self::Simulated,
            "SIMULATED_SOFTWARE_ONLY" => Self::SimulatedSoftwareOnly,
            "PLATFORM_CLOUD" => Self::PlatformCloud,
            "PROVIDER_INTEL_SGX" => Self::ProviderIntelSgx,
            "PROVIDER_ANDROID_STRONGBOX" => Self::ProviderAndroidStrongBox,
            "PROVIDER_AWS_NITRO" => Self::ProviderAwsNitro,
            "PROVIDER_TPM20" => Self::ProviderTpm20,
            "PROVIDER_APPLE_SECURE_ENCLAVE" => Self::ProviderAppleSecureEnclave,
            "PROVIDER_AMD_SEV_SNP" => Self::ProviderAmdSevSnp,
            "PROVIDER_ARM_TRUSTZONE" => Self::ProviderArmTrustZone,
            "PROVIDER_KEYSTONE" => Self::ProviderKeystone,
            "PROVIDER_PKCS11_HSM" => Self::ProviderPkcs11Hsm,
            "PROVIDER_WEBAUTHN_FIDO2" => Self::ProviderWebAuthnFido2,
            "PROVIDER_PHALA_DSTACK" => Self::ProviderPhalaDstack,
            value if value.starts_with("OS_VERSION_") && value.len() > "OS_VERSION_".len() => {
                Self::OsVersion(value["OS_VERSION_".len()..].to_string())
            }
            value => Self::Opaque(value.to_string()),
        })
    }

    fn canonical_parts(&self) -> (u8, Option<&str>) {
        match self {
            Self::PurposeSign => (1, None),
            Self::AlgorithmEd25519 => (2, None),
            Self::AlgorithmEcdsaSecp256k1 => (3, None),
            Self::HardwareBacked => (4, None),
            Self::SecureBootEnabled => (5, None),
            Self::TeeEnabled => (6, None),
            Self::HardwareRootOfTrust => (7, None),
            Self::Simulated => (8, None),
            Self::SimulatedSoftwareOnly => (9, None),
            Self::PlatformCloud => (10, None),
            Self::OsVersion(version) => (11, Some(version.as_str())),
            Self::AlgorithmSchnorrSecp256k1 => (12, None),
            Self::PurposeVerify => (13, None),
            Self::ProviderIntelSgx => (20, None),
            Self::ProviderAndroidStrongBox => (21, None),
            Self::ProviderAwsNitro => (22, None),
            Self::ProviderTpm20 => (23, None),
            Self::ProviderAppleSecureEnclave => (24, None),
            Self::ProviderAmdSevSnp => (25, None),
            Self::ProviderArmTrustZone => (26, None),
            Self::ProviderKeystone => (27, None),
            Self::ProviderPkcs11Hsm => (28, None),
            Self::ProviderWebAuthnFido2 => (29, None),
            Self::ProviderPhalaDstack => (30, None),
            Self::Opaque(token) => (255, Some(token.as_str())),
        }
    }

    /// Returns the [`AttestationPurpose`] this extension encodes, if any.
    pub fn purpose(&self) -> Option<AttestationPurpose> {
        match self {
            Self::PurposeSign => Some(AttestationPurpose::Sign),
            Self::PurposeVerify => Some(AttestationPurpose::Verify),
            _ => None,
        }
    }

    /// Returns the [`AttestationAlgorithm`] this extension encodes, if any.
    pub fn algorithm(&self) -> Option<AttestationAlgorithm> {
        match self {
            Self::AlgorithmEd25519 => Some(AttestationAlgorithm::Ed25519),
            Self::AlgorithmEcdsaSecp256k1 => Some(AttestationAlgorithm::EcdsaSecp256k1),
            Self::AlgorithmSchnorrSecp256k1 => Some(AttestationAlgorithm::SchnorrSecp256k1),
            _ => None,
        }
    }
}

impl From<String> for AttestationExtension {
    fn from(token: String) -> Self {
        Self::from_token(&token).unwrap_or(Self::Opaque(token))
    }
}

impl From<&str> for AttestationExtension {
    fn from(token: &str) -> Self {
        Self::from_token(token).unwrap_or_else(|| Self::Opaque(token.to_string()))
    }
}

pub(crate) fn parse_extension_data(data: &str) -> Option<Vec<AttestationExtension>> {
    if data.is_empty() {
        return None;
    }

    data.split('|')
        .map(AttestationExtension::from_token)
        .collect()
}

fn append_len_prefixed(output: &mut Vec<u8>, value: &[u8]) -> Option<()> {
    let length = u32::try_from(value.len()).ok()?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
    Some(())
}

fn append_digest_component(output: &mut Vec<u8>, value: &[u8]) -> ConclaveResult<()> {
    let length = u32::try_from(value.len()).map_err(|_| ConclaveError::InvalidPayload)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}

/// Versioned domain separator for value-bearing signer identity evidence.
pub const VALUE_BEARING_BINDING_VERSION: u16 = 2;
pub const VALUE_BEARING_BINDING_DOMAIN: &str = "CONXIAN-VALUE-BEARING-BINDING/v2";

/// A single participant/device binding inside a composed threshold report.
///
/// Finding F3 (#744): the composite M-of-N was self-declared JSON with no
/// participant list, so one device could satisfy the quorum by presenting the
/// same share report M times. Each entry names a FROST participant identifier
/// and the device public key that signed its share report. The verifier
/// requires the declared `device_public_key` to equal the share report's signed
/// leaf key, the device keys to be pairwise distinct among the counted shares,
/// and (when the policy pins the ceremony) the participant ids to be a subset of
/// the ceremony operator set with `shares.len() <= N`. A single device key can
/// therefore never occupy more than one slot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThresholdParticipantEvidence {
    pub participant_id: u16,
    /// Hex of the device's attestation leaf public key (the key that signed the
    /// matching share report). Distinct participants must present distinct keys.
    pub device_public_key: String,
}

impl ThresholdParticipantEvidence {
    /// Constructs a participant entry binding `participant_id` to `device_public_key`.
    ///
    /// `participant_id` must be non-zero (FROST identifiers start at 1).
    /// `device_public_key` must be the raw bytes of the Ed25519 verifying key
    /// that signed the corresponding share report; the verifier checks this
    /// binding to prevent one device from occupying multiple slots.
    pub fn new(participant_id: u16, device_public_key: &[u8]) -> ConclaveResult<Self> {
        if participant_id == 0 || device_public_key.is_empty() {
            return Err(ConclaveError::InvalidPayload);
        }
        Ok(Self {
            participant_id,
            device_public_key: hex::encode(device_public_key),
        })
    }

    fn device_key_bytes(&self) -> Option<Vec<u8>> {
        hex::decode(&self.device_public_key).ok()
    }
}

fn hash_binding_component(label: &str, value: &[u8]) -> ConclaveResult<[u8; 32]> {
    let mut canonical = Vec::new();
    append_len_prefixed(&mut canonical, VALUE_BEARING_BINDING_DOMAIN.as_bytes())
        .ok_or(ConclaveError::InvalidPayload)?;
    canonical.extend_from_slice(&VALUE_BEARING_BINDING_VERSION.to_be_bytes());
    append_len_prefixed(&mut canonical, label.as_bytes()).ok_or(ConclaveError::InvalidPayload)?;
    append_len_prefixed(&mut canonical, value).ok_or(ConclaveError::InvalidPayload)?;
    Ok(Sha256::digest(canonical).into())
}

/// Signed hashes binding a value-bearing request to the provider's operation
/// key and authorization context.
///
/// The raw key identifier and derivation path are deliberately not carried in
/// provider evidence. Each component is hashed with a versioned, labelled
/// domain separator, and the complete representation is included in the
/// signed attestation envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignerKeyBindingEvidence {
    pub version: u16,
    pub requested_key_id_hash: [u8; 32],
    pub requested_derivation_path_hash: [u8; 32],
    pub expected_public_key_hash: [u8; 32],
    pub returned_public_key_hash: [u8; 32],
    pub operation_digest_hash: [u8; 32],
    /// Hash of the `OperationContext` (domain + purpose + context payload).
    /// Finding F6 (#746): without this, a response captured for one context
    /// verified verbatim against a different context that shared the message
    /// digest.
    #[serde(default)]
    pub operation_context_hash: [u8; 32],
    pub operation_purpose_hash: [u8; 32],
    pub purpose_hash: [u8; 32],
    pub algorithm_hash: [u8; 32],
}

impl SignerKeyBindingEvidence {
    // Keep each security-relevant component explicit at this boundary so the
    // request-to-evidence mapping remains reviewable.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        requested_key_id: &str,
        requested_derivation_path: &str,
        expected_public_key: &[u8],
        returned_public_key: &[u8],
        operation_digest: &[u8],
        operation_context_hash: &[u8; 32],
        operation_purpose: &str,
        purpose: AttestationPurpose,
        algorithm: AttestationAlgorithm,
    ) -> ConclaveResult<Self> {
        if requested_key_id.is_empty()
            || requested_derivation_path.is_empty()
            || expected_public_key.is_empty()
            || returned_public_key.is_empty()
            || operation_digest.is_empty()
            || operation_purpose.is_empty()
            || *operation_context_hash == [0u8; 32]
        {
            return Err(ConclaveError::InvalidPayload);
        }

        Ok(Self {
            version: VALUE_BEARING_BINDING_VERSION,
            requested_key_id_hash: hash_binding_component(
                "requested-key-id",
                requested_key_id.as_bytes(),
            )?,
            requested_derivation_path_hash: hash_binding_component(
                "requested-derivation-path",
                requested_derivation_path.as_bytes(),
            )?,
            expected_public_key_hash: hash_binding_component(
                "expected-public-key",
                expected_public_key,
            )?,
            returned_public_key_hash: hash_binding_component(
                "returned-public-key",
                returned_public_key,
            )?,
            operation_digest_hash: hash_binding_component("operation-digest", operation_digest)?,
            operation_context_hash: *operation_context_hash,
            operation_purpose_hash: hash_binding_component(
                "operation-purpose",
                operation_purpose.as_bytes(),
            )?,
            purpose_hash: hash_binding_component("purpose", purpose.canonical_token().as_bytes())?,
            algorithm_hash: hash_binding_component(
                "algorithm",
                algorithm.canonical_token().as_bytes(),
            )?,
        })
    }

    fn canonical_signed_bytes(&self) -> Option<Vec<u8>> {
        if self.version != VALUE_BEARING_BINDING_VERSION {
            return None;
        }

        let mut output = Vec::with_capacity(2 + 9 * 32);
        output.extend_from_slice(VALUE_BEARING_BINDING_DOMAIN.as_bytes());
        output.push(0);
        output.extend_from_slice(&self.version.to_be_bytes());
        output.extend_from_slice(&self.requested_key_id_hash);
        output.extend_from_slice(&self.requested_derivation_path_hash);
        output.extend_from_slice(&self.expected_public_key_hash);
        output.extend_from_slice(&self.returned_public_key_hash);
        output.extend_from_slice(&self.operation_digest_hash);
        output.extend_from_slice(&self.operation_context_hash);
        output.extend_from_slice(&self.operation_purpose_hash);
        output.extend_from_slice(&self.purpose_hash);
        output.extend_from_slice(&self.algorithm_hash);
        Some(output)
    }
}

fn level_tag(level: AttestationLevel) -> u8 {
    match level {
        AttestationLevel::Software => 0,
        AttestationLevel::TEE => 1,
        AttestationLevel::StrongBox => 2,
        AttestationLevel::CloudTEE => 3,
        AttestationLevel::Threshold => 4,
    }
}

fn hardware_provider_tag(provider: HardwareProviderType) -> u8 {
    match provider {
        HardwareProviderType::IntelSgx => 1,
        HardwareProviderType::AndroidStrongBox => 2,
        HardwareProviderType::AwsNitro => 3,
        HardwareProviderType::Tpm20 => 4,
        HardwareProviderType::AppleSecureEnclave => 5,
        HardwareProviderType::AmdSevSnp => 6,
        HardwareProviderType::ArmTrustZone => 7,
        HardwareProviderType::Keystone => 8,
        HardwareProviderType::Pkcs11Hsm => 9,
        HardwareProviderType::WebAuthnFido2 => 10,
    }
}

fn attestation_extension_provider(
    extension: &AttestationExtension,
) -> Option<HardwareProviderType> {
    match extension {
        AttestationExtension::ProviderIntelSgx => Some(HardwareProviderType::IntelSgx),
        AttestationExtension::ProviderAndroidStrongBox => {
            Some(HardwareProviderType::AndroidStrongBox)
        }
        AttestationExtension::ProviderAwsNitro => Some(HardwareProviderType::AwsNitro),
        AttestationExtension::ProviderTpm20 => Some(HardwareProviderType::Tpm20),
        AttestationExtension::ProviderAppleSecureEnclave => {
            Some(HardwareProviderType::AppleSecureEnclave)
        }
        AttestationExtension::ProviderAmdSevSnp => Some(HardwareProviderType::AmdSevSnp),
        AttestationExtension::ProviderArmTrustZone => Some(HardwareProviderType::ArmTrustZone),
        AttestationExtension::ProviderKeystone => Some(HardwareProviderType::Keystone),
        AttestationExtension::ProviderPkcs11Hsm => Some(HardwareProviderType::Pkcs11Hsm),
        AttestationExtension::ProviderWebAuthnFido2 => Some(HardwareProviderType::WebAuthnFido2),
        _ => None,
    }
}

/// Status of the provider-specific verifier behind an attestation policy.
///
/// `Unavailable` is the only production status in this release. Real Android,
/// Nitro, DCAP, and SEV verification are intentionally not simulated here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderVerifierStatus {
    Unavailable,
    #[cfg(test)]
    TestOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProviderVerifier {
    Unavailable,
    #[cfg(test)]
    TestFixture {
        trusted_roots: Vec<String>,
        leaf_public_keys: Vec<[u8; 32]>,
    },
}

/// Verification policy for attestation evidence.
///
/// Production policy configuration cannot install arbitrary string trust roots.
/// Until a provider-specific verifier is implemented, production verification
/// remains unavailable and fails closed. A future provider implementation must
/// expose typed authenticated verifier configuration at the provider-neutral
/// collateral/provider verifier boundary instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationPolicy {
    allowed_levels: Vec<AttestationLevel>,
    max_age_secs: u64,
    max_future_skew_secs: u64,
    required_purpose: AttestationPurpose,
    required_algorithm: AttestationAlgorithm,
    required_extensions: Vec<AttestationExtension>,
    expected_hardware_provider: Option<HardwareProviderType>,
    /// Operator identifiers published by the threshold ceremony's
    /// `PublicKeyPackage`. When set, a composed threshold report's declared
    /// participants must exactly cover this set (finding F3, #744).
    threshold_operator_ids: Option<Vec<u16>>,
    provider_verifier: ProviderVerifier,
}

impl Default for AttestationPolicy {
    fn default() -> Self {
        Self::production()
    }
}

impl AttestationPolicy {
    /// Returns the default fail-closed production policy.
    pub fn production() -> Self {
        Self {
            // Generic TEE labels are not sufficient hardware evidence. Real
            // provider verification is still required for these levels too.
            allowed_levels: vec![AttestationLevel::StrongBox, AttestationLevel::CloudTEE],
            max_age_secs: MAX_ATTESTATION_AGE_SECS,
            max_future_skew_secs: MAX_ATTESTATION_FUTURE_SKEW_SECS,
            required_purpose: AttestationPurpose::Sign,
            required_algorithm: AttestationAlgorithm::Ed25519,
            required_extensions: vec![AttestationExtension::PurposeSign],
            expected_hardware_provider: None,
            threshold_operator_ids: None,
            provider_verifier: ProviderVerifier::Unavailable,
        }
    }

    #[cfg(test)]
    pub(crate) fn test_fixture() -> Self {
        Self {
            allowed_levels: vec![
                AttestationLevel::Software,
                AttestationLevel::TEE,
                AttestationLevel::StrongBox,
                AttestationLevel::CloudTEE,
            ],
            max_age_secs: MAX_ATTESTATION_AGE_SECS,
            max_future_skew_secs: MAX_ATTESTATION_FUTURE_SKEW_SECS,
            required_purpose: AttestationPurpose::Sign,
            required_algorithm: AttestationAlgorithm::Ed25519,
            required_extensions: vec![AttestationExtension::PurposeSign],
            expected_hardware_provider: None,
            threshold_operator_ids: None,
            provider_verifier: ProviderVerifier::TestFixture {
                trusted_roots: vec![
                    "CONCLAVE_ROOT_CA_V1".to_string(),
                    "CONCLAVE_CLOUD_ROOT_CA_V1".to_string(),
                    "GOOGLE_STRONGBOX_ROOT_V1".to_string(),
                    "AWS_NITRO_ROOT_V1".to_string(),
                ],
                leaf_public_keys: vec![
                    test_signing_key().verifying_key().to_bytes(),
                    test_device_signing_key(1).verifying_key().to_bytes(),
                    test_device_signing_key(2).verifying_key().to_bytes(),
                    test_device_signing_key(3).verifying_key().to_bytes(),
                    test_device_signing_key(4).verifying_key().to_bytes(),
                ],
            },
        }
    }

    /// Returns a policy restricted to the supplied hardware-backed levels.
    pub fn with_allowed_levels(
        mut self,
        allowed_levels: Vec<AttestationLevel>,
    ) -> ConclaveResult<Self> {
        if allowed_levels.is_empty() || allowed_levels.contains(&AttestationLevel::Software) {
            return Err(ConclaveError::Unsupported(
                "software-only attestation cannot satisfy production policy".to_string(),
            ));
        }

        self.allowed_levels = allowed_levels;
        Ok(self)
    }

    /// Returns a policy using explicit freshness limits.
    pub fn with_freshness_window(
        mut self,
        max_age_secs: u64,
        max_future_skew_secs: u64,
    ) -> ConclaveResult<Self> {
        if max_age_secs > MAX_ATTESTATION_AGE_SECS
            || max_future_skew_secs > MAX_ATTESTATION_FUTURE_SKEW_SECS
        {
            return Err(ConclaveError::Unsupported(
                "attestation freshness limits cannot be weaker than production defaults"
                    .to_string(),
            ));
        }

        self.max_age_secs = max_age_secs;
        self.max_future_skew_secs = max_future_skew_secs;
        Ok(self)
    }
    /// Returns a policy requiring the specified signing purpose.
    ///
    /// Replaces any previously set purpose extension so the required extension
    /// list never contains two purpose tokens simultaneously.
    pub fn with_required_purpose(mut self, purpose: AttestationPurpose) -> Self {
        self.required_purpose = purpose;
        self.required_extensions
            .retain(|extension| extension.purpose().is_none());
        self.required_extensions.push(match purpose {
            AttestationPurpose::Sign => AttestationExtension::PurposeSign,
            AttestationPurpose::Verify => AttestationExtension::PurposeVerify,
        });
        self
    }

    /// Returns a policy requiring the specified signing algorithm.
    pub fn with_required_algorithm(mut self, algorithm: AttestationAlgorithm) -> Self {
        self.required_algorithm = algorithm;
        self
    }

    /// Returns a policy requiring exact typed extension tokens in addition to
    /// the mandatory signing-purpose marker.
    pub fn with_required_extensions<T>(
        mut self,
        required_extensions: Vec<T>,
    ) -> ConclaveResult<Self>
    where
        T: Into<AttestationExtension>,
    {
        for extension in required_extensions {
            let extension = extension.into();
            if matches!(&extension, AttestationExtension::Opaque(token) if token.trim().is_empty())
            {
                return Err(ConclaveError::InvalidPayload);
            }
            if !self.required_extensions.contains(&extension) {
                self.required_extensions.push(extension);
            }
        }

        Ok(self)
    }

    #[cfg(test)]
    pub(crate) fn with_test_trusted_roots(
        mut self,
        trusted_roots: Vec<String>,
    ) -> ConclaveResult<Self> {
        if trusted_roots.is_empty() || trusted_roots.iter().any(|root| root.trim().is_empty()) {
            return Err(ConclaveError::InvalidPayload);
        }

        self.provider_verifier = ProviderVerifier::TestFixture {
            trusted_roots,
            leaf_public_keys: vec![test_signing_key().verifying_key().to_bytes()],
        };
        Ok(self)
    }

    /// Hardware assurance tiers this policy accepts.
    pub fn allowed_levels(&self) -> &[AttestationLevel] {
        &self.allowed_levels
    }

    /// Maximum age (in seconds) a report may have relative to the wall clock.
    pub fn max_age_secs(&self) -> u64 {
        self.max_age_secs
    }

    /// Maximum number of seconds a report's timestamp may be ahead of the wall clock.
    pub fn max_future_skew_secs(&self) -> u64 {
        self.max_future_skew_secs
    }

    /// Signing purpose this policy requires in the report's extension list.
    pub fn required_purpose(&self) -> AttestationPurpose {
        self.required_purpose
    }

    /// Signing algorithm this policy requires in the report's extension list.
    pub fn required_algorithm(&self) -> AttestationAlgorithm {
        self.required_algorithm
    }

    /// Extension tokens every accepted report must carry.
    pub fn required_extensions(&self) -> &[AttestationExtension] {
        &self.required_extensions
    }

    /// Binds an expected hardware provider type requirement to the policy.
    pub fn with_hardware_provider(mut self, provider: HardwareProviderType) -> Self {
        self.expected_hardware_provider = Some(provider);
        self
    }

    /// Returns the expected hardware provider requirement, if configured.
    pub fn expected_hardware_provider(&self) -> Option<HardwareProviderType> {
        self.expected_hardware_provider
    }

    /// Restricts composed threshold reports to the ceremony's operator set.
    /// The declared participants must exactly cover these identifiers.
    pub fn with_threshold_operator_ids(mut self, ids: Vec<u16>) -> ConclaveResult<Self> {
        if ids.is_empty() || ids.contains(&0) {
            return Err(ConclaveError::InvalidPayload);
        }
        let unique: std::collections::BTreeSet<u16> = ids.iter().copied().collect();
        if unique.len() != ids.len() {
            return Err(ConclaveError::InvalidPayload);
        }
        self.threshold_operator_ids = Some(ids);
        Ok(self)
    }

    /// Returns the ceremony operator set the policy pins, if any.
    pub(crate) fn threshold_operator_ids(&self) -> Option<&[u16]> {
        self.threshold_operator_ids.as_deref()
    }

    /// Returns the canonical digest of every attestation-policy input that
    /// affects verification. Rail replay reservations retain only this digest,
    /// never the policy contents or provider evidence.
    pub(crate) fn canonical_digest(&self) -> ConclaveResult<[u8; 32]> {
        let mut canonical = Vec::new();
        canonical.extend_from_slice(ATTESTATION_POLICY_DIGEST_DOMAIN.as_bytes());
        canonical.extend_from_slice(&ATTESTATION_POLICY_DIGEST_VERSION.to_be_bytes());

        let mut allowed_levels = self
            .allowed_levels
            .iter()
            .map(|level| level_tag(*level))
            .collect::<Vec<_>>();
        allowed_levels.sort_unstable();
        append_digest_component(&mut canonical, &allowed_levels)?;
        canonical.extend_from_slice(&self.max_age_secs.to_be_bytes());
        canonical.extend_from_slice(&self.max_future_skew_secs.to_be_bytes());
        canonical.push(match self.required_purpose {
            AttestationPurpose::Sign => 1,
            AttestationPurpose::Verify => 2,
        });
        canonical.push(match self.required_algorithm {
            AttestationAlgorithm::Ed25519 => 1,
            AttestationAlgorithm::EcdsaSecp256k1 => 2,
            AttestationAlgorithm::SchnorrSecp256k1 => 3,
        });

        let mut required_extensions = self
            .required_extensions
            .iter()
            .map(|extension| {
                let (tag, value) = extension.canonical_parts();
                let mut encoded = vec![tag];
                encoded.extend_from_slice(value.unwrap_or_default().as_bytes());
                encoded
            })
            .collect::<Vec<_>>();
        required_extensions.sort();
        for extension in required_extensions {
            append_digest_component(&mut canonical, &extension)?;
        }

        canonical.push(
            self.expected_hardware_provider
                .map(hardware_provider_tag)
                .unwrap_or(0),
        );

        // Threshold operator-set pinning is part of the policy identity.
        match &self.threshold_operator_ids {
            None => canonical.push(0),
            Some(ids) => {
                canonical.push(1);
                let mut ids = ids.clone();
                ids.sort_unstable();
                for id in ids {
                    canonical.extend_from_slice(&id.to_be_bytes());
                }
            }
        }

        match &self.provider_verifier {
            ProviderVerifier::Unavailable => canonical.push(0),
            #[cfg(test)]
            ProviderVerifier::TestFixture {
                trusted_roots,
                leaf_public_keys,
            } => {
                canonical.push(1);
                let mut trusted_roots = trusted_roots.clone();
                trusted_roots.sort();
                for root in trusted_roots {
                    append_digest_component(&mut canonical, root.as_bytes())?;
                }
                let mut leaf_keys = leaf_public_keys.clone();
                leaf_keys.sort_unstable();
                for key in leaf_keys {
                    append_digest_component(&mut canonical, &key)?;
                }
            }
        }

        Ok(Sha256::digest(canonical).into())
    }

    /// Returns the current status of the provider-specific verifier.
    ///
    /// `Unavailable` is the only status in production releases. Use this to
    /// surface the limitation in upstream diagnostics rather than silently
    /// failing closed without explanation.
    pub fn provider_verifier_status(&self) -> ProviderVerifierStatus {
        match self.provider_verifier {
            ProviderVerifier::Unavailable => ProviderVerifierStatus::Unavailable,
            #[cfg(test)]
            ProviderVerifier::TestFixture { .. } => ProviderVerifierStatus::TestOnly,
        }
    }

    fn is_test_fixture(&self) -> bool {
        #[cfg(test)]
        {
            matches!(self.provider_verifier, ProviderVerifier::TestFixture { .. })
        }

        #[cfg(not(test))]
        {
            false
        }
    }

    fn verify_provider_evidence(&self, _report: &DeviceIntegrityReport) -> bool {
        match &self.provider_verifier {
            ProviderVerifier::Unavailable => false,
            #[cfg(test)]
            ProviderVerifier::TestFixture {
                trusted_roots,
                leaf_public_keys,
            } => {
                if !_report.certificate_chain_is_well_formed() {
                    return false;
                }

                let leaf_matches = _report
                    .certificate_chain
                    .first()
                    .and_then(|entry| hex::decode(entry).ok())
                    .and_then(|key| <[u8; 32]>::try_from(key).ok())
                    .is_some_and(|key| leaf_public_keys.contains(&key));
                let root_matches = _report
                    .certificate_chain
                    .last()
                    .is_some_and(|root| trusted_roots.iter().any(|trusted| trusted == root));

                leaf_matches && root_matches
            }
        }
    }

    /// Verify that a given Unix-epoch timestamp (typically from a device
    /// integrity report) falls within the policy's freshness window.
    ///
    /// Returns `Ok(())` when `report_timestamp_secs` is within the allowed
    /// age and future-skew bounds, or a `CryptoError` otherwise.
    pub fn verify_freshness(&self, report_timestamp_secs: u64) -> ConclaveResult<()> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if report_timestamp_secs > now + self.max_future_skew_secs {
            return Err(ConclaveError::CryptoError(
                "attestation report timestamp is in the future".into(),
            ));
        }
        if now > report_timestamp_secs + self.max_age_secs {
            return Err(ConclaveError::CryptoError(
                "attestation report has expired".into(),
            ));
        }
        Ok(())
    }
}

/// Signed, versioned attestation report produced by a hardware enclave.
///
/// The report covers the device's integrity level, challenge nonce, operation
/// public key, extension tokens, and certificate chain under a single Ed25519
/// signature. For threshold (M-of-N) compositions, the top-level report
/// carries per-share sub-reports in `threshold_shares` instead of a signature
/// of its own.
///
/// Use [`DeviceIntegrityReport::verify_with_policy`] to verify a report against
/// an explicit [`AttestationPolicy`], or [`DeviceIntegrityReport::verify`] for
/// the production-default policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceIntegrityReport {
    pub report_version: u16,
    pub report_type: AttestationReportType,
    pub level: AttestationLevel,
    pub challenge_nonce: Vec<u8>,
    pub signature: Vec<u8>,
    /// Public key used for the value-bearing operation. This field is covered
    /// by the attestation-leaf signature and is checked against the provider's
    /// operation signature key at the typed signing boundary.
    pub attested_operation_public_key: Vec<u8>,
    /// Optional signed request binding. Legacy non-value-bearing reports omit
    /// this field and retain their historical canonical encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key_binding: Option<SignerKeyBindingEvidence>,
    /// Threshold M-of-N: minimum signers required. Only present when
    /// `level == AttestationLevel::Threshold`; the total N is
    /// `threshold_shares.len()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_min_signers: Option<u16>,
    /// Per-share integrity reports from each hardware participant. Only present
    /// for composed threshold reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_shares: Option<Vec<DeviceIntegrityReport>>,
    /// Participant/device distinctness evidence (finding F3, #744). Only present
    /// for composed threshold reports. Each entry binds a FROST participant
    /// identifier to the device key that signed its share report; the verifier
    /// requires pairwise-distinct device keys among the counted shares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_participants: Option<Vec<ThresholdParticipantEvidence>>,
    /// Full certificate/identity chain. The first entry is the leaf public key
    /// as hex in the currently supported software/test envelope.
    pub certificate_chain: Vec<String>,
    pub timestamp: u64,
    /// Legacy transport representation retained for compatibility. It is
    /// parsed exactly and signed alongside `extensions`; it is not trusted by
    /// substring matching.
    pub extension_data: String,
    /// Exact typed extension tokens covered by the signed envelope.
    pub extensions: Vec<AttestationExtension>,
}

impl DeviceIntegrityReport {
    /// Returns a single provider claim from unverified report metadata.
    ///
    /// This does not validate the report or establish hardware provenance.
    /// Missing, duplicate and conflicting declarations remain indeterminate.
    pub fn claimed_hardware_provider(&self) -> Option<HardwareProviderType> {
        let mut providers = self
            .extensions
            .iter()
            .filter_map(attestation_extension_provider);
        let provider = providers.next()?;
        if providers.next().is_some() {
            return None;
        }
        Some(provider)
    }

    /// Verifies the integrity report with the production policy.
    pub fn verify(&self, expected_nonce: &[u8]) -> bool {
        self.verify_with_policy(expected_nonce, &AttestationPolicy::production())
    }

    /// Verifies this report against an explicit fail-closed policy.
    pub fn verify_with_policy(&self, expected_nonce: &[u8], policy: &AttestationPolicy) -> bool {
        self.verify_with_policy_result(expected_nonce, policy)
            .is_ok()
    }

    /// Fallible crate-internal verification used by security-sensitive callers.
    /// Clock acquisition errors are preserved as typed failures instead of being
    /// converted into a timestamp or a verifier call.
    pub(crate) fn verify_with_policy_result(
        &self,
        expected_nonce: &[u8],
        policy: &AttestationPolicy,
    ) -> ConclaveResult<()> {
        self.verify_with_trusted_clock(
            expected_nonce,
            policy,
            crate::enclave::trusted_unix_time_secs(),
        )
    }

    fn verify_with_trusted_clock(
        &self,
        expected_nonce: &[u8],
        policy: &AttestationPolicy,
        trusted_now_secs: ConclaveResult<u64>,
    ) -> ConclaveResult<()> {
        let now_secs = trusted_now_secs?;
        if self.verify_at_time_impl(expected_nonce, now_secs, policy) {
            Ok(())
        } else {
            Err(ConclaveError::Unsupported(
                "attestation report failed cryptographic or policy verification".to_string(),
            ))
        }
    }

    /// Verifies at a specific timestamp using the internal test-only fixture
    /// policy. This convenience method is not available to downstream users.
    #[cfg(test)]
    pub fn verify_at_time(&self, expected_nonce: &[u8], now_secs: u64) -> bool {
        self.verify_at_time_with_policy(
            expected_nonce,
            now_secs,
            &AttestationPolicy::test_fixture(),
        )
    }

    /// Verifies at a caller-supplied timestamp using an explicit policy.
    ///
    /// Production callers should use [`Self::verify_with_policy_result`], which
    /// samples the wall clock once. This crate-visible variant lets protocol
    /// code share that exact timestamp with related checks and lets tests
    /// exercise freshness boundaries without sampling the wall clock twice.
    pub(crate) fn verify_at_time_with_policy(
        &self,
        expected_nonce: &[u8],
        now_secs: u64,
        policy: &AttestationPolicy,
    ) -> bool {
        if self.level == AttestationLevel::Threshold {
            self.verify_threshold_composition(expected_nonce, now_secs, policy)
        } else {
            self.verify_at_time_impl(expected_nonce, now_secs, policy)
        }
    }

    /// Verify a composed threshold report. A threshold report carries no single
    /// signer envelope: instead, at least `threshold_min_signers` of its
    /// `threshold_shares` must each pass the single-mechanism policy against the
    /// same nonce. The composed report must also carry the expected
    /// purpose/algorithm and a non-empty aggregated operation key.
    ///
    /// Finding F3 (#744): counting valid share reports alone let one device
    /// satisfy the quorum by repeating its own report. The participant list
    /// (`threshold_participants`) closes this by requiring:
    ///  - one participant entry per share, with distinct participant ids;
    ///  - the participant ids to exactly cover the operator set of the ceremony
    ///    public key package when one is supplied (so shares cannot be minted
    ///    under identifiers outside the threshold key);
    ///  - a pairwise-distinct `device_public_key` per counted share (one device
    ///    key cannot occupy two slots);
    ///  - each participant's `device_public_key` to match the leaf key that
    ///    actually signed the corresponding share report; and
    ///  - the count of shares that are *both* valid and distinct to reach the
    ///    threshold, capped at the ceremony's N.
    fn verify_threshold_composition(
        &self,
        expected_nonce: &[u8],
        now_secs: u64,
        policy: &AttestationPolicy,
    ) -> bool {
        let shares = match &self.threshold_shares {
            Some(shares) if !shares.is_empty() => shares,
            _ => return false,
        };
        let participants = match &self.threshold_participants {
            Some(participants) if !participants.is_empty() => participants,
            _ => return false,
        };
        // One participant binding per share report; a mismatch means the
        // composition is internally inconsistent and cannot be trusted.
        if participants.len() != shares.len() {
            return false;
        }
        let min = match self.threshold_min_signers {
            Some(m) if m > 0 && (m as usize) <= shares.len() => m as usize,
            _ => return false,
        };

        if self.challenge_nonce != expected_nonce {
            return false;
        }
        if self.attested_operation_public_key.is_empty()
            || self.attested_operation_public_key.len() > 65
        {
            return false;
        }

        // Participant ids must be pairwise distinct.
        let mut seen_ids = std::collections::BTreeSet::new();
        for participant in participants {
            if participant.participant_id == 0 || !seen_ids.insert(participant.participant_id) {
                return false;
            }
        }

        // When the policy pins the ceremony's operator set, every declared
        // participant must be a ceremony member and the total cannot exceed N.
        // A t-of-n signing is a subset, so this is subset membership plus a
        // cap, not exact coverage.
        if let Some(expected_ids) = policy.threshold_operator_ids() {
            if shares.len() > expected_ids.len()
                || !seen_ids.iter().all(|id| expected_ids.contains(id))
            {
                return false;
            }
        }

        // Bind each share report to its participant's device key and count only
        // shares that are valid *and* carry a device key not already counted.
        let mut seen_device_keys = std::collections::BTreeSet::new();
        let mut valid = 0usize;
        for (share, participant) in shares.iter().zip(participants.iter()) {
            if !share.verify_at_time_impl(expected_nonce, now_secs, policy) {
                continue;
            }
            let device_key = match participant.device_key_bytes() {
                Some(key) if !key.is_empty() => key,
                _ => return false,
            };
            // The device key that signed this share must be the one the
            // participant declares; otherwise the binding is decorative.
            let leaf = share
                .certificate_chain
                .first()
                .and_then(|entry| hex::decode(entry).ok());
            if leaf.as_deref() != Some(device_key.as_slice()) {
                return false;
            }
            if !seen_device_keys.insert(device_key) {
                // The same device key backs two shares: refuse the whole
                // composition rather than silently under-counting.
                return false;
            }
            valid += 1;
        }
        if valid < min {
            return false;
        }

        let purposes = self
            .extensions
            .iter()
            .filter_map(AttestationExtension::purpose)
            .collect::<Vec<_>>();
        let algorithms = self
            .extensions
            .iter()
            .filter_map(AttestationExtension::algorithm)
            .collect::<Vec<_>>();
        purposes.len() == 1
            && purposes.first().copied() == Some(policy.required_purpose)
            && algorithms.len() == 1
            && algorithms.first().copied() == Some(policy.required_algorithm)
    }

    fn verify_at_time_impl(
        &self,
        expected_nonce: &[u8],
        now_secs: u64,
        policy: &AttestationPolicy,
    ) -> bool {
        if self.signature.is_empty()
            || self.attested_operation_public_key.is_empty()
            || self.attested_operation_public_key.len() > 65
            || !self.certificate_chain_is_well_formed()
        {
            return false;
        }

        // The canonical envelope rejects missing/unknown versions, malformed
        // typed extensions, and any field mismatch before cryptographic use.
        let canonical = match self.canonical_signed_bytes() {
            Some(canonical) => canonical,
            None => return false,
        };

        if self.challenge_nonce != expected_nonce {
            return false;
        }

        let is_fresh = if self.timestamp > now_secs {
            self.timestamp
                .checked_sub(now_secs)
                .is_some_and(|future_skew| future_skew <= policy.max_future_skew_secs)
        } else {
            now_secs
                .checked_sub(self.timestamp)
                .is_some_and(|age| age <= policy.max_age_secs)
        };
        if !is_fresh {
            return false;
        }

        if !self.verify_signature(&canonical) {
            return false;
        }

        // This is the provider-verifier boundary. There is deliberately no
        // generic DER subject parser or string-root fallback in production.
        if !policy.verify_provider_evidence(self) {
            return false;
        }

        if let Some(expected_provider) = policy.expected_hardware_provider {
            let providers = self
                .extensions
                .iter()
                .filter_map(attestation_extension_provider)
                .collect::<Vec<_>>();
            if providers.as_slice() != [expected_provider] {
                return false;
            }
        }

        if !policy.allowed_levels.contains(&self.level) {
            return false;
        }

        if policy
            .required_extensions
            .iter()
            .any(|required| !self.extensions.contains(required))
        {
            return false;
        }

        let is_hardened = match self.level {
            AttestationLevel::StrongBox | AttestationLevel::CloudTEE => {
                self.extensions
                    .contains(&AttestationExtension::HardwareBacked)
                    && self
                        .extensions
                        .contains(&AttestationExtension::SecureBootEnabled)
            }
            // Generic TEE is accepted only by the crate-internal test fixture;
            // the default production policy excludes it and has no verifier.
            AttestationLevel::TEE => policy.is_test_fixture(),
            // Software reports are accepted only by this crate-internal test
            // fixture so protocol cryptographic tests can exercise the common
            // boundary without presenting simulator evidence as hardware.
            AttestationLevel::Software => policy.is_test_fixture(),
            // Composed threshold reports are verified by
            // `verify_threshold_composition`, not this single-mechanism path.
            AttestationLevel::Threshold => false,
        };

        let purposes = self
            .extensions
            .iter()
            .filter_map(AttestationExtension::purpose)
            .collect::<Vec<_>>();
        let algorithms = self
            .extensions
            .iter()
            .filter_map(AttestationExtension::algorithm)
            .collect::<Vec<_>>();
        let has_expected_purpose =
            purposes.len() == 1 && purposes.first().copied() == Some(policy.required_purpose);
        let has_expected_algorithm =
            algorithms.len() == 1 && algorithms.first().copied() == Some(policy.required_algorithm);

        is_hardened && has_expected_purpose && has_expected_algorithm
    }

    fn canonical_signed_bytes(&self) -> Option<Vec<u8>> {
        if self.report_version != ATTESTATION_ENVELOPE_VERSION
            || self.report_type != AttestationReportType::DeviceIntegrity
            || self.certificate_chain.is_empty()
        {
            return None;
        }

        let parsed_extensions = parse_extension_data(&self.extension_data)?;
        if parsed_extensions != self.extensions {
            return None;
        }

        let mut output = Vec::new();
        output.extend_from_slice(b"CONXIAN-ATTESTATION-ENVELOPE\0");
        output.extend_from_slice(&self.report_version.to_be_bytes());
        output.push(1); // DeviceIntegrity report type
        output.push(level_tag(self.level));
        append_len_prefixed(&mut output, &self.challenge_nonce)?;
        append_len_prefixed(&mut output, &self.attested_operation_public_key)?;
        if let Some(binding) = &self.signer_key_binding {
            output.push(1);
            let binding_bytes = binding.canonical_signed_bytes()?;
            append_len_prefixed(&mut output, &binding_bytes)?;
        }
        output.extend_from_slice(&self.timestamp.to_be_bytes());

        let extension_count = u32::try_from(self.extensions.len()).ok()?;
        output.extend_from_slice(&extension_count.to_be_bytes());
        for extension in &self.extensions {
            let (tag, value) = extension.canonical_parts();
            output.push(tag);
            append_len_prefixed(&mut output, value.unwrap_or_default().as_bytes())?;
        }

        // Include the exact legacy field too, so every serialized report field
        // remains covered even when a caller mutates representation details.
        append_len_prefixed(&mut output, self.extension_data.as_bytes())?;

        let chain_count = u32::try_from(self.certificate_chain.len()).ok()?;
        output.extend_from_slice(&chain_count.to_be_bytes());
        for chain_entry in &self.certificate_chain {
            append_len_prefixed(&mut output, chain_entry.as_bytes())?;
        }

        Some(output)
    }

    fn certificate_chain_is_well_formed(&self) -> bool {
        if self.certificate_chain.len() < 2
            || self.certificate_chain.iter().any(|entry| entry.is_empty())
        {
            return false;
        }

        let leaf = match self
            .certificate_chain
            .first()
            .and_then(|entry| hex::decode(entry).ok())
        {
            Some(leaf) => leaf,
            None => return false,
        };
        if leaf.len() != 32 {
            return false;
        }

        if self.certificate_chain.len() > 2 {
            for intermediate in &self.certificate_chain[1..self.certificate_chain.len() - 1] {
                let der = match hex::decode(intermediate) {
                    Ok(der) => der,
                    Err(_) => return false,
                };
                if Certificate::from_der(&der).is_err() {
                    return false;
                }
            }
        }

        true
    }

    fn verify_signature(&self, canonical: &[u8]) -> bool {
        let raw_pubkey = match self
            .certificate_chain
            .first()
            .and_then(|entry| hex::decode(entry).ok())
        {
            Some(raw_pubkey) if raw_pubkey.len() == 32 => raw_pubkey,
            _ => return false,
        };

        let bytes: [u8; 32] = match raw_pubkey.try_into() {
            Ok(bytes) => bytes,
            Err(_) => return false,
        };
        let verifying_key = match VerifyingKey::from_bytes(&bytes) {
            Ok(verifying_key) => verifying_key,
            Err(_) => return false,
        };
        let signature = match Signature::from_slice(&self.signature) {
            Ok(signature) => signature,
            Err(_) => return false,
        };

        verifying_key.verify(canonical, &signature).is_ok()
    }

    #[cfg(any(test, feature = "development-simulators"))]
    pub(crate) fn sign_with_ed25519_key(&mut self, signing_key: &SigningKey) -> ConclaveResult<()> {
        let canonical = self
            .canonical_signed_bytes()
            .ok_or(ConclaveError::InvalidPayload)?;
        self.signature = signing_key.sign(&canonical).to_bytes().to_vec();
        Ok(())
    }

    /// Generates a hardware-bound fingerprint for this device identity.
    pub fn get_device_fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        for cert in &self.certificate_chain {
            hasher.update(cert.as_bytes());
        }
        hasher.update(&self.attested_operation_public_key);
        for extension in &self.extensions {
            let (tag, value) = extension.canonical_parts();
            hasher.update([tag]);
            if let Some(value) = value {
                hasher.update(value.as_bytes());
            }
        }
        hex::encode(hasher.finalize())
    }
}

#[cfg(test)]
pub(crate) fn test_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32])
}

/// Deterministic device key for threshold-composition tests. `slot` must be
/// `1..=4`; each slot yields a distinct key so tests can model independent
/// hardware participants.
#[cfg(test)]
pub(crate) fn test_device_signing_key(slot: u8) -> SigningKey {
    assert!((1..=4).contains(&slot), "device slot must be 1..=4");
    let mut seed = [0x11u8; 32];
    seed[0] = slot;
    SigningKey::from_bytes(&seed)
}

#[cfg(test)]
mod tests {
    #[test]
    fn dstack_framework_is_not_a_hardware_identity() {
        for token in ["PHALA_DSTACK", "DSTACK"] {
            assert_eq!(super::HardwareProviderType::from_str_token(token), None);
        }
        assert_eq!(
            super::attestation_extension_provider(
                &super::AttestationExtension::ProviderPhalaDstack
            ),
            None
        );
        let mut report = valid_report(1, super::AttestationLevel::CloudTEE);
        report.extensions = vec![super::AttestationExtension::ProviderPhalaDstack];
        assert_eq!(report.claimed_hardware_provider(), None);
    }

    use super::{
        parse_extension_data, test_signing_key, AttestationAlgorithm, AttestationExtension,
        AttestationLevel, AttestationPolicy, AttestationPurpose, AttestationReportType,
        DeviceIntegrityReport, SignerKeyBindingEvidence, MAX_ATTESTATION_AGE_SECS,
    };
    use ed25519_dalek::SigningKey;
    use std::time::{Duration, SystemTime};

    #[test]
    fn production_policy_digest_uses_v3_known_vector() {
        assert_eq!(super::ATTESTATION_POLICY_DIGEST_VERSION, 3);
        assert_eq!(
            super::ATTESTATION_POLICY_DIGEST_DOMAIN,
            "CONXIAN-ATTESTATION-POLICY/v3"
        );
        let actual = hex::encode(
            AttestationPolicy::production()
                .canonical_digest()
                .expect("policy digest"),
        );
        assert_eq!(
            actual,
            "99689c577b290a4d01554d9405e1959dec840bd5e2688353c547ef7ac01daea4"
        );
        assert_ne!(
            actual, "a70ee922a269eebb7b4aea95199c0f5b2ddfbe83d7014d425f178b53a33c252a",
            "v2 must not alias the v3 operator-set-bound digest"
        );
        assert_ne!(
            actual, "b40365a05a2a11c791c57ff78deddf7565456f820c45ea73f1839257529e1465",
            "legacy v1 must not alias v3"
        );
    }

    fn valid_report(timestamp: u64, level: AttestationLevel) -> DeviceIntegrityReport {
        let signing_key = test_signing_key();
        let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let nonce = vec![1, 2, 3, 4];
        let mut extension_data = "PURPOSE_SIGN|ALGORITHM_ED25519|OS_VERSION_14".to_string();
        if level == AttestationLevel::StrongBox || level == AttestationLevel::CloudTEE {
            extension_data.push_str("|HARDWARE_BACKED|SECURE_BOOT_ENABLED");
        }
        let extensions = parse_extension_data(&extension_data).expect("valid extensions");

        let mut report = DeviceIntegrityReport {
            report_version: super::ATTESTATION_ENVELOPE_VERSION,
            report_type: AttestationReportType::DeviceIntegrity,
            threshold_min_signers: None,
            threshold_shares: None,
            threshold_participants: None,
            level,
            challenge_nonce: nonce,
            signature: Vec::new(),
            attested_operation_public_key: signing_key.verifying_key().to_bytes().to_vec(),
            signer_key_binding: None,
            certificate_chain: vec![pubkey_hex, "CONCLAVE_ROOT_CA_V1".to_string()],
            timestamp,
            extension_data,
            extensions,
        };
        report
            .sign_with_ed25519_key(&signing_key)
            .expect("fixture should sign");
        report
    }

    /// Build a single-mechanism report signed by a specific deterministic
    /// device key, so threshold-composition tests can present distinct devices.
    fn valid_device_report(
        device_slot: u8,
        timestamp: u64,
        level: AttestationLevel,
    ) -> DeviceIntegrityReport {
        let signing_key = super::test_device_signing_key(device_slot);
        let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let nonce = vec![1, 2, 3, 4];
        let mut extension_data = "PURPOSE_SIGN|ALGORITHM_ED25519|OS_VERSION_14".to_string();
        if level == AttestationLevel::StrongBox || level == AttestationLevel::CloudTEE {
            extension_data.push_str("|HARDWARE_BACKED|SECURE_BOOT_ENABLED");
        }
        let extensions = parse_extension_data(&extension_data).expect("valid extensions");

        let mut report = DeviceIntegrityReport {
            report_version: super::ATTESTATION_ENVELOPE_VERSION,
            report_type: AttestationReportType::DeviceIntegrity,
            threshold_min_signers: None,
            threshold_shares: None,
            threshold_participants: None,
            level,
            challenge_nonce: nonce,
            signature: Vec::new(),
            attested_operation_public_key: signing_key.verifying_key().to_bytes().to_vec(),
            signer_key_binding: None,
            certificate_chain: vec![pubkey_hex, "CONCLAVE_ROOT_CA_V1".to_string()],
            timestamp,
            extension_data,
            extensions,
        };
        report
            .sign_with_ed25519_key(&signing_key)
            .expect("fixture should sign");
        report
    }

    /// Derive the participant list from a set of share reports, using each
    /// share's signed leaf key as its device public key (participant ids 1..=n).
    fn participants_for(
        shares: &[DeviceIntegrityReport],
    ) -> Vec<super::ThresholdParticipantEvidence> {
        shares
            .iter()
            .enumerate()
            .map(|(index, share)| {
                let leaf = share
                    .certificate_chain
                    .first()
                    .and_then(|entry| hex::decode(entry).ok())
                    .expect("share must carry a leaf key");
                super::ThresholdParticipantEvidence::new((index + 1) as u16, &leaf)
                    .expect("participant evidence")
            })
            .collect()
    }

    #[test]
    fn verify_accepts_report_within_freshness_window() {
        let now_secs: u64 = 1_000_000;
        let report = valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);

        assert!(report.verify_at_time(&[1, 2, 3, 4], now_secs));
    }

    #[test]
    fn verify_rejects_clock_failure_before_provider_evidence() {
        let now_secs: u64 = 1_000_000;
        let report = valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);
        let pre_epoch = SystemTime::UNIX_EPOCH
            .checked_sub(Duration::from_secs(1))
            .expect("pre-epoch fixture should be representable");

        assert_eq!(
            report.verify_with_trusted_clock(
                &[1, 2, 3, 4],
                &AttestationPolicy::test_fixture(),
                crate::enclave::trusted_unix_time_secs_at(pre_epoch),
            ),
            Err(crate::ConclaveError::ClockUnavailable)
        );
    }

    #[test]
    fn verify_accepts_strongbox_report() {
        let now_secs: u64 = 1_000_000;
        let report = valid_report(now_secs.saturating_sub(60), AttestationLevel::StrongBox);

        assert!(report.verify_at_time(&[1, 2, 3, 4], now_secs));
    }

    fn threshold_report(shares: Vec<DeviceIntegrityReport>, min: u16) -> DeviceIntegrityReport {
        let participants = participants_for(&shares);
        threshold_report_with_participants(shares, participants, min)
    }

    fn threshold_report_with_participants(
        shares: Vec<DeviceIntegrityReport>,
        participants: Vec<super::ThresholdParticipantEvidence>,
        min: u16,
    ) -> DeviceIntegrityReport {
        let nonce = vec![1, 2, 3, 4];
        let extensions = parse_extension_data("PURPOSE_SIGN|ALGORITHM_ED25519").unwrap();
        DeviceIntegrityReport {
            report_version: super::ATTESTATION_ENVELOPE_VERSION,
            report_type: AttestationReportType::DeviceIntegrity,
            threshold_min_signers: Some(min),
            threshold_shares: Some(shares),
            threshold_participants: Some(participants),
            level: AttestationLevel::Threshold,
            challenge_nonce: nonce,
            signature: Vec::new(),
            attested_operation_public_key: vec![0xAA; 32],
            signer_key_binding: None,
            certificate_chain: Vec::new(),
            timestamp: 1_000_000,
            extension_data: "PURPOSE_SIGN|ALGORITHM_ED25519".to_string(),
            extensions,
        }
    }

    #[test]
    fn verify_accepts_threshold_composition_m_of_n() {
        let now_secs: u64 = 1_000_000;
        let ts = now_secs.saturating_sub(60);
        let shares = vec![
            valid_device_report(1, ts, AttestationLevel::StrongBox),
            valid_device_report(2, ts, AttestationLevel::CloudTEE),
            valid_device_report(3, ts, AttestationLevel::StrongBox),
        ];
        let report = threshold_report(shares, 2);
        let policy = AttestationPolicy::test_fixture();
        assert!(report.verify_at_time_with_policy(&[1, 2, 3, 4], now_secs, &policy));
    }

    #[test]
    fn verify_rejects_threshold_composition_below_quorum() {
        let now_secs: u64 = 1_000_000;
        let ts = now_secs.saturating_sub(60);
        // Only one distinct device backs a valid report; the other two are
        // stale (wrong nonce), so distinct-valid count is 1 < 2.
        let mut share2 = valid_device_report(2, ts, AttestationLevel::StrongBox);
        let mut share3 = valid_device_report(3, ts, AttestationLevel::StrongBox);
        share2.challenge_nonce = vec![9, 9, 9, 9];
        share3.challenge_nonce = vec![9, 9, 9, 9];
        let shares = vec![
            valid_device_report(1, ts, AttestationLevel::StrongBox),
            share2,
            share3,
        ];
        let report = threshold_report(shares, 2);
        let policy = AttestationPolicy::test_fixture();
        assert!(!report.verify_at_time_with_policy(&[1, 2, 3, 4], now_secs, &policy));
    }

    #[test]
    fn verify_rejects_threshold_composition_with_cloned_device_reports() {
        // Finding F3 (#744): three byte-identical share reports signed by one
        // device must not satisfy 2-of-3.
        let now_secs: u64 = 1_000_000;
        let ts = now_secs.saturating_sub(60);
        let shares = vec![
            valid_device_report(1, ts, AttestationLevel::StrongBox),
            valid_device_report(1, ts, AttestationLevel::StrongBox),
            valid_device_report(1, ts, AttestationLevel::StrongBox),
        ];
        let report = threshold_report(shares, 2);
        let policy = AttestationPolicy::test_fixture();
        assert!(!report.verify_at_time_with_policy(&[1, 2, 3, 4], now_secs, &policy));
    }

    #[test]
    fn verify_rejects_threshold_composition_with_missing_participants() {
        let now_secs: u64 = 1_000_000;
        let ts = now_secs.saturating_sub(60);
        let shares = vec![
            valid_device_report(1, ts, AttestationLevel::StrongBox),
            valid_device_report(2, ts, AttestationLevel::StrongBox),
        ];
        let mut report = threshold_report(shares, 2);
        report.threshold_participants = None;
        let policy = AttestationPolicy::test_fixture();
        assert!(!report.verify_at_time_with_policy(&[1, 2, 3, 4], now_secs, &policy));
    }

    #[test]
    fn verify_rejects_threshold_composition_with_duplicate_participant_ids() {
        let now_secs: u64 = 1_000_000;
        let ts = now_secs.saturating_sub(60);
        let shares = vec![
            valid_device_report(1, ts, AttestationLevel::StrongBox),
            valid_device_report(2, ts, AttestationLevel::StrongBox),
        ];
        let participants = vec![
            super::ThresholdParticipantEvidence::new(1, &[0x11; 32]).unwrap(),
            super::ThresholdParticipantEvidence::new(1, &[0x22; 32]).unwrap(),
        ];
        let report = threshold_report_with_participants(shares, participants, 2);
        let policy = AttestationPolicy::test_fixture();
        assert!(!report.verify_at_time_with_policy(&[1, 2, 3, 4], now_secs, &policy));
    }

    #[test]
    fn verify_rejects_threshold_composition_with_mismatched_participant_count() {
        let now_secs: u64 = 1_000_000;
        let ts = now_secs.saturating_sub(60);
        let shares = vec![
            valid_device_report(1, ts, AttestationLevel::StrongBox),
            valid_device_report(2, ts, AttestationLevel::StrongBox),
        ];
        // Only one participant for two shares: internally inconsistent.
        let participants = vec![super::ThresholdParticipantEvidence::new(1, &[0x11; 32]).unwrap()];
        let report = threshold_report_with_participants(shares, participants, 2);
        let policy = AttestationPolicy::test_fixture();
        assert!(!report.verify_at_time_with_policy(&[1, 2, 3, 4], now_secs, &policy));
    }

    #[test]
    fn verify_rejects_threshold_composition_with_participant_outside_ceremony() {
        let now_secs: u64 = 1_000_000;
        let ts = now_secs.saturating_sub(60);
        let shares = vec![
            valid_device_report(1, ts, AttestationLevel::StrongBox),
            valid_device_report(2, ts, AttestationLevel::StrongBox),
        ];
        let report = threshold_report(shares, 2);
        // Ceremony only contains participants 1..=3; participant id 9 is foreign.
        let policy = AttestationPolicy::test_fixture()
            .with_threshold_operator_ids(vec![1, 2, 3])
            .expect("valid operator ids");
        // Re-label the second participant to a foreign id while keeping its key.
        let mut tampered = report.clone();
        if let Some(participants) = tampered.threshold_participants.as_mut() {
            participants[1].participant_id = 9;
        }
        assert!(report.verify_at_time_with_policy(&[1, 2, 3, 4], now_secs, &policy));
        assert!(!tampered.verify_at_time_with_policy(&[1, 2, 3, 4], now_secs, &policy));
    }

    #[test]
    fn verify_rejects_threshold_composition_exceeding_ceremony_size() {
        let now_secs: u64 = 1_000_000;
        let ts = now_secs.saturating_sub(60);
        let shares = vec![
            valid_device_report(1, ts, AttestationLevel::StrongBox),
            valid_device_report(2, ts, AttestationLevel::StrongBox),
            valid_device_report(3, ts, AttestationLevel::StrongBox),
        ];
        let report = threshold_report(shares, 2);
        // A 3-share composition cannot come from a 2-operator ceremony.
        let policy = AttestationPolicy::test_fixture()
            .with_threshold_operator_ids(vec![1, 2])
            .expect("valid operator ids");
        assert!(!report.verify_at_time_with_policy(&[1, 2, 3, 4], now_secs, &policy));
    }

    #[test]
    fn verify_rejects_threshold_composition_when_participant_key_mismatches_share() {
        // The participant's declared device key must be the key that signed the
        // share; a decorative/forged key list is rejected.
        let now_secs: u64 = 1_000_000;
        let ts = now_secs.saturating_sub(60);
        let shares = vec![
            valid_device_report(1, ts, AttestationLevel::StrongBox),
            valid_device_report(2, ts, AttestationLevel::StrongBox),
        ];
        let participants = vec![
            super::ThresholdParticipantEvidence::new(1, &[0x11; 32]).unwrap(),
            super::ThresholdParticipantEvidence::new(2, &[0x22; 32]).unwrap(),
        ];
        let report = threshold_report_with_participants(shares, participants, 2);
        let policy = AttestationPolicy::test_fixture();
        assert!(!report.verify_at_time_with_policy(&[1, 2, 3, 4], now_secs, &policy));
    }

    #[test]
    fn production_policy_rejects_generic_tee_and_is_unavailable() {
        let now_secs: u64 = 1_000_000;
        let report = valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);
        let policy = AttestationPolicy::production();

        assert!(!report.verify_at_time_with_policy(&[1, 2, 3, 4], now_secs, &policy));
        assert_eq!(
            policy.provider_verifier_status(),
            super::ProviderVerifierStatus::Unavailable
        );
        assert!(!policy.allowed_levels().contains(&AttestationLevel::TEE));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn nitro_offline_policy_does_not_promote_production_provider_status() {
        let offline_policy = crate::enclave::nitro::NitroAttestationPolicy::new(
            crate::enclave::nitro::NitroPcrPolicy::new([(
                0,
                [1; crate::enclave::nitro::NITRO_SHA384_PCR_BYTES],
            )])
            .expect("offline PCR policy"),
        );
        let _ = offline_policy;
        assert_eq!(
            AttestationPolicy::production().provider_verifier_status(),
            super::ProviderVerifierStatus::Unavailable
        );
    }

    #[test]
    fn typed_policy_rejects_wrong_purpose_and_algorithm() {
        let now_secs: u64 = 1_000_000;
        let signing_key = test_signing_key();

        let mut wrong_purpose = valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);
        wrong_purpose.extension_data = "PURPOSE_VERIFY|ALGORITHM_ED25519|OS_VERSION_14".to_string();
        wrong_purpose.extensions =
            parse_extension_data(&wrong_purpose.extension_data).expect("valid extensions");
        wrong_purpose
            .sign_with_ed25519_key(&signing_key)
            .expect("fixture should sign");
        assert!(!wrong_purpose.verify_at_time(&[1, 2, 3, 4], now_secs));

        let mut wrong_algorithm = valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);
        wrong_algorithm.extension_data =
            "PURPOSE_SIGN|ALGORITHM_ECDSA_SECP256K1|OS_VERSION_14".to_string();
        wrong_algorithm.extensions =
            parse_extension_data(&wrong_algorithm.extension_data).expect("valid extensions");
        wrong_algorithm
            .sign_with_ed25519_key(&signing_key)
            .expect("fixture should sign");
        assert!(!wrong_algorithm.verify_at_time(&[1, 2, 3, 4], now_secs));
    }

    #[test]
    fn verify_rejects_stale_report() {
        let now_secs: u64 = 1_000_000;
        let stale_timestamp = now_secs.saturating_sub(MAX_ATTESTATION_AGE_SECS + 1);
        let report = valid_report(stale_timestamp, AttestationLevel::TEE);

        assert!(!report.verify_at_time(&[1, 2, 3, 4], now_secs));
    }

    #[test]
    fn verify_rejects_invalid_signature() {
        let now_secs: u64 = 1_000_000;
        let mut report = valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);
        report.signature[0] ^= 0xFF;

        assert!(!report.verify_at_time(&[1, 2, 3, 4], now_secs));
    }

    #[test]
    fn verify_rejects_untrusted_root() {
        let now_secs: u64 = 1_000_000;
        let mut report = valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);
        report.certificate_chain[1] = "UNKNOWN_ROOT".to_string();

        assert!(!report.verify_at_time(&[1, 2, 3, 4], now_secs));
    }

    #[test]
    fn attacker_key_with_trusted_label_is_rejected() {
        let now_secs: u64 = 1_000_000;
        let attacker_key = SigningKey::from_bytes(&[0x24; 32]);
        let mut report = valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);
        report.certificate_chain[0] = hex::encode(attacker_key.verifying_key().to_bytes());
        report
            .sign_with_ed25519_key(&attacker_key)
            .expect("attacker can sign its forged envelope");

        assert!(!report.verify_at_time(&[1, 2, 3, 4], now_secs));
    }

    #[test]
    fn changing_signed_security_fields_invalidates_report() {
        let now_secs: u64 = 1_000_000;

        let mut level_changed = valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);
        level_changed.level = AttestationLevel::StrongBox;
        assert!(!level_changed.verify_at_time(&[1, 2, 3, 4], now_secs));

        let mut extension_changed =
            valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);
        extension_changed.extensions[0] = AttestationExtension::HardwareBacked;
        assert!(!extension_changed.verify_at_time(&[1, 2, 3, 4], now_secs));

        let mut leaf_changed = valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);
        leaf_changed.certificate_chain[0] = hex::encode([0x11; 32]);
        assert!(!leaf_changed.verify_at_time(&[1, 2, 3, 4], now_secs));

        let mut chain_changed = valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);
        chain_changed
            .certificate_chain
            .push("SWAPPED_CHAIN_ENTRY".to_string());
        assert!(!chain_changed.verify_at_time(&[1, 2, 3, 4], now_secs));
    }

    #[test]
    fn changing_signed_value_bearing_binding_invalidates_report() {
        let now_secs: u64 = 1_000_000;
        let signing_key = test_signing_key();
        let mut report = valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);
        report.signer_key_binding = Some(
            SignerKeyBindingEvidence::new(
                "fixture-key",
                "m/44'/501'/0'/0/0",
                &report.attested_operation_public_key,
                &report.attested_operation_public_key,
                &[0xA5; 32],
                &[0x5A; 32],
                "TRANSACTION",
                AttestationPurpose::Sign,
                AttestationAlgorithm::Ed25519,
            )
            .expect("fixture binding should construct"),
        );
        report
            .sign_with_ed25519_key(&signing_key)
            .expect("fixture should sign");
        assert!(report.verify_at_time(&[1, 2, 3, 4], now_secs));

        report
            .signer_key_binding
            .as_mut()
            .expect("fixture binding")
            .requested_key_id_hash[0] ^= 0x01;
        assert!(!report.verify_at_time(&[1, 2, 3, 4], now_secs));
    }

    #[test]
    fn malformed_certificate_chain_is_rejected() {
        let now_secs: u64 = 1_000_000;
        let mut report = valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);
        report.certificate_chain.insert(1, String::new());

        assert!(!report.verify_at_time(&[1, 2, 3, 4], now_secs));
    }

    #[test]
    fn extension_matching_is_exact_not_substring_based() {
        let now_secs: u64 = 1_000_000;
        let signing_key = test_signing_key();
        let mut report = valid_report(now_secs.saturating_sub(60), AttestationLevel::StrongBox);
        report.extension_data =
            "PURPOSE_SIGNED|ALGORITHM_ED25519|HARDWARE_BACKED_EXTRA|SECURE_BOOT_ENABLED_EXTRA"
                .to_string();
        report.extensions = parse_extension_data(&report.extension_data).expect("opaque tokens");
        report
            .sign_with_ed25519_key(&signing_key)
            .expect("fixture should sign");

        assert!(!report.verify_at_time(&[1, 2, 3, 4], now_secs));
    }

    #[test]
    fn report_type_and_version_are_signed() {
        let now_secs: u64 = 1_000_000;
        let mut report = valid_report(now_secs.saturating_sub(60), AttestationLevel::TEE);
        report.report_version = 99;
        assert!(!report.verify_at_time(&[1, 2, 3, 4], now_secs));
    }
}
