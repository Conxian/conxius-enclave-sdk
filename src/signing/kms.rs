//! AWS KMS release-quorum (ECC_NIST_P256 / ECDSA_SHA_256) verification.
//!
//! The Conxian KMS 2-of-3 quorum (`alias/conxian-release-1/2/3`) signs releases with
//! `ECC_NIST_P256` keys using `ECDSA_SHA_256`. KMS `Sign` returns an ASN.1 DER ECDSA
//! signature and `GetPublicKey` returns the DER SubjectPublicKeyInfo encoding of the
//! NIST P-256 public key (uncompressed SEC1 point inside the BIT STRING). This module
//! verifies those artifacts offline, so the crate can check the quorum in-process instead
//! of shelling out to `aws kms verify`.
//!
//! Native-only: `p256` is not compiled into the WASM surface.

use crate::ConclaveError;
use der::Decode;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use x509_cert::spki::SubjectPublicKeyInfoOwned;

/// Verify an AWS KMS `ECDSA_SHA_256` signature over `message`.
///
/// * `signature_der` — raw ASN.1 DER ECDSA signature (base64-decoded KMS `Signature` field).
/// * `public_key_spki_der` — raw DER SubjectPublicKeyInfo public key (base64-decoded KMS
///   `PublicKey` field). The NIST P-256 point is the uncompressed SEC1 encoding.
///
/// Returns `Ok(true)` when the signature verifies, `Ok(false)` when it does not, and
/// `Err` when either input is not a valid DER P-256 artifact.
pub fn verify_kms_ecdsa_p256(
    message: &[u8],
    signature_der: &[u8],
    public_key_spki_der: &[u8],
) -> Result<bool, ConclaveError> {
    let signature = Signature::from_der(signature_der)
        .map_err(|_| ConclaveError::CryptoError("invalid KMS ECDSA DER signature".to_string()))?;
    let spki = SubjectPublicKeyInfoOwned::from_der(public_key_spki_der)
        .map_err(|_| ConclaveError::CryptoError("invalid KMS P-256 SPKI public key".to_string()))?;
    let public_key = spki.subject_public_key.as_bytes().ok_or_else(|| {
        ConclaveError::CryptoError("non-zero unused bits in KMS P-256 key".to_string())
    })?;
    let verifying_key = VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|_| ConclaveError::CryptoError("invalid KMS P-256 SEC1 point".to_string()))?;
    Ok(verifying_key.verify(message, &signature).is_ok())
}

#[cfg(test)]
mod tests {
    use super::verify_kms_ecdsa_p256;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use x509_cert::spki::EncodePublicKey;

    fn signing_key() -> SigningKey {
        SigningKey::from_slice(&[7u8; 32]).expect("valid scalar")
    }

    fn der_signature(signature: &p256::ecdsa::Signature) -> Vec<u8> {
        der::Encode::to_der(&signature.to_der()).expect("DER")
    }

    #[test]
    fn verifies_kms_style_der_signature_and_spki_key() {
        let signing_key = signing_key();
        let message = b"conxian-release-quorum-test";
        let signature: p256::ecdsa::Signature = signing_key.sign(message);
        let spki = signing_key
            .verifying_key()
            .to_public_key_der()
            .expect("SPKI");

        assert!(
            verify_kms_ecdsa_p256(message, &der_signature(&signature), spki.as_bytes()).unwrap()
        );
    }

    #[test]
    fn rejects_tampered_message() {
        let signing_key = signing_key();
        let message = b"conxian-release-quorum-test";
        let signature: p256::ecdsa::Signature = signing_key.sign(message);
        let spki = signing_key
            .verifying_key()
            .to_public_key_der()
            .expect("SPKI");

        assert!(
            !verify_kms_ecdsa_p256(b"tampered", &der_signature(&signature), spki.as_bytes())
                .unwrap()
        );
    }

    #[test]
    fn rejects_malformed_der() {
        let signing_key = signing_key();
        let spki = signing_key
            .verifying_key()
            .to_public_key_der()
            .expect("SPKI");
        assert!(
            verify_kms_ecdsa_p256(b"msg", &[0x30, 0x03, 0x02, 0x01, 0x00], spki.as_bytes())
                .is_err()
        );
    }
}
