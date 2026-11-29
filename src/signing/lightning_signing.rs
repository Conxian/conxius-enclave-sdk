//! Lightning Network signing integration (Phase 2+).
//!
//! BOLT 12 offer signing, BIP-353 Human Readable Names,
//! and LNURL-auth attestation through the UCS.

use crate::signing::ucs::UniversalChainSigner;
use crate::{ConclaveError, ConclaveResult};
use secp256k1::{ecdsa::Signature, Message, PublicKey};

/// Signs Lightning protocol messages through the UCS.
pub struct LightningSigner<'a, S: UniversalChainSigner> {
    signer: &'a S,
}

impl<'a, S: UniversalChainSigner> LightningSigner<'a, S> {
    pub fn new(signer: &'a S) -> Self {
        Self { signer }
    }

    /// Sign a BOLT 12 offer.
    ///
    /// BOLT 12 offers use Schnorr signatures over the offer
    /// TLV merkle root.
    pub fn sign_bolt12_offer(
        &self,
        offer_digest: [u8; 32],
        derivation_path: &str,
        key_id: &str,
    ) -> ConclaveResult<String> {
        self.signer
            .sign_bitcoin_taproot(offer_digest, derivation_path, key_id, None)
    }

    /// Sign a BIP-353 Human Readable Name resolution.
    ///
    /// BIP-353 uses DNSSEC-style proofs with Bitcoin keys.
    pub fn sign_bip353_resolution(
        &self,
        name_hash: [u8; 32],
        derivation_path: &str,
        key_id: &str,
    ) -> ConclaveResult<String> {
        self.signer
            .sign_bitcoin_taproot(name_hash, derivation_path, key_id, None)
    }

    /// Sign an LNURL-auth challenge.
    ///
    /// LNURL-auth uses ECDSA over secp256k1 with a linking
    /// key derived from the LNURL path.
    pub fn sign_lnurl_auth(
        &self,
        challenge: [u8; 32],
        derivation_path: &str,
        key_id: &str,
    ) -> ConclaveResult<String> {
        // LNURL-auth uses legacy ECDSA (not Taproot)
        self.signer
            .sign_bitcoin_ecdsa(challenge, derivation_path, key_id)
    }

    /// Sign a Lightning commitment transaction.
    pub fn sign_commitment_tx(
        &self,
        commitment_sighash: [u8; 32],
        derivation_path: &str,
        key_id: &str,
    ) -> ConclaveResult<String> {
        self.signer
            .sign_bitcoin_taproot(commitment_sighash, derivation_path, key_id, None)
    }
}

/// Verify an LNURL-auth (LUD-04) response and return the linking-key identity.
///
/// The wallet signs the 32-byte `k1` challenge directly (ECDSA over secp256k1:
/// the 32 bytes are the message digest) and returns a DER signature plus its
/// 33-byte compressed public key. This proves the key signed this challenge; it
/// does not enforce freshness or single use, so callers MUST reject replayed
/// `k1`s and expired challenges.
pub fn verify_lnurl_auth(
    k1: &[u8; 32],
    sig_der: &[u8],
    key_compressed: &[u8],
) -> ConclaveResult<String> {
    let public_key =
        PublicKey::from_slice(key_compressed).map_err(|_| ConclaveError::InvalidPayload)?;
    let signature = Signature::from_der(sig_der).map_err(|_| ConclaveError::InvalidPayload)?;
    secp256k1::ecdsa::verify(&signature, Message::from_digest(*k1), &public_key)
        .map_err(|_| ConclaveError::CryptoError("lnurl-auth: invalid signature".into()))?;
    Ok(hex::encode(public_key.serialize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::SecretKey;

    #[test]
    fn lightning_signer_constructs() {
        let _ = LightningSigner::<crate::signing::ucs::EnclaveUniversalSigner>::new;
    }

    fn lnurl_vector() -> ([u8; 32], Vec<u8>, Vec<u8>, String) {
        let secret = SecretKey::from_secret_bytes([0x11u8; 32]).expect("secret key");
        let public = PublicKey::from_secret_key(&secret);
        let k1 = [0x42u8; 32];
        let signature = secp256k1::ecdsa::sign(Message::from_digest(k1), &secret);
        let key = public.serialize().to_vec();
        let identity = hex::encode(&key);
        (k1, signature.serialize_der().to_vec(), key, identity)
    }

    #[test]
    fn lnurl_auth_verifies_valid_signature_and_returns_identity() {
        let (k1, der, key, identity) = lnurl_vector();
        assert_eq!(verify_lnurl_auth(&k1, &der, &key).unwrap(), identity);
    }

    #[test]
    fn lnurl_auth_rejects_wrong_challenge_key_or_signature() {
        let (k1, der, key, _) = lnurl_vector();
        assert!(verify_lnurl_auth(&[0x43u8; 32], &der, &key).is_err());
        let other =
            PublicKey::from_secret_key(&SecretKey::from_secret_bytes([0x22u8; 32]).unwrap());
        assert!(verify_lnurl_auth(&k1, &der, &other.serialize()).is_err());
        let mut tampered = der.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(verify_lnurl_auth(&k1, &tampered, &key).is_err());
    }

    #[test]
    fn lnurl_auth_rejects_malformed_inputs() {
        let (k1, der, key, _) = lnurl_vector();
        assert!(verify_lnurl_auth(&k1, &[], &key).is_err());
        assert!(verify_lnurl_auth(&k1, &der, &[0x02u8; 33]).is_err());
        assert!(verify_lnurl_auth(&k1, &der, &[0x00u8; 10]).is_err());
    }
}
