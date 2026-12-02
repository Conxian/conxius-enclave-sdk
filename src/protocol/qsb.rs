//! Quantum-Safe Bitcoin (QSB) verification boundary.
//!
//! QSB authorises a legacy Bitcoin spend with hash preimage resistance instead
//! of a discrete-log assumption. A hardcoded ECDSA signature is checked against
//! a transaction-derived key, and `RIPEMD160(key)` is then interpreted as a
//! second DER-encoded signature that must verify. The spend only exists if the
//! hash happens to be structurally valid DER, so forging it costs hash work
//! rather than a Shor break of secp256k1.
//!
//! This module is verification-only. It re-derives the checks a caller needs in
//! order to accept or reject a claimed QSB result without trusting a grinder's
//! self-report:
//!
//! - the hash-to-signature gate on a 20-byte `RIPEMD160` output;
//! - the per-candidate ECDSA public-key recovery `Q = u1·G + u2·R`, its digest,
//!   and the configured difficulty gate.
//!
//! It does not grind candidates, assemble scripts, sign, or submit to a miner.
//! QSB protects one transaction construction; it is not a network upgrade, it
//! does not retrofit resistance onto existing outputs, and it cannot help an
//! output whose public key is already on chain. Nothing here makes a key this
//! SDK manages quantum-safe.
//!
//! References:
//! - [QSB paper and reference implementation](https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions)
//! - [QSB grinding benchmark](https://github.com/Layr-Labs/quantum-safe-bitcoin-challenge)
//! - [PQB, which reuses the same hash-to-DER `lottery` stage](https://github.com/fireblocks-labs/pqb)
//! - [BIP-66 strict DER](https://github.com/bitcoin/bips/blob/master/bip-0066.mediawiki)

use crate::protocol::control_model_adapter::CoreBip110Limits;
use crate::{
    protocol_unsupported, ConclaveError, ConclaveResult, UnsupportedOperation, UnsupportedProtocol,
};
use bitcoin::hashes::{ripemd160, Hash as _};
use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::Message;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Minimum DER body: `30 06 02 01 xx 02 01 xx` plus the sighash byte.
pub const MIN_DER_SIGNATURE_BYTES: usize = 9;

/// `RIPEMD160` output length, which is the DER signature QSB interprets.
pub const HASH_TO_SIGNATURE_BYTES: usize = 20;

/// BIP-66 structural DER validity, for a signature that carries a trailing
/// sighash byte.
///
/// The sighash byte itself is unconstrained: `SCRIPT_VERIFY_STRICTENC` is a
/// relay policy, and QSB spends are submitted outside policy. This is the
/// consensus-level check, not the policy-level one.
pub fn is_der_encoded_signature(data: &[u8]) -> bool {
    if data.len() < MIN_DER_SIGNATURE_BYTES || data[0] != 0x30 {
        return false;
    }

    // The declared body length must account for every byte but the sighash flag.
    if usize::from(data[1]) + 3 != data.len() {
        return false;
    }

    let body_end = data.len() - 1;
    let mut idx = 2;

    for _ in 0..2 {
        if idx >= body_end || data[idx] != 0x02 {
            return false;
        }
        idx += 1;

        if idx >= body_end {
            return false;
        }
        let int_len = usize::from(data[idx]);
        idx += 1;

        if int_len == 0 || idx + int_len > body_end {
            return false;
        }
        // Minimal encoding: a leading zero is only legal when the next byte
        // would otherwise read as negative.
        if int_len > 1 && data[idx] == 0x00 && data[idx + 1] & 0x80 == 0 {
            return false;
        }
        // Integers are unsigned, so the high bit must be clear.
        if data[idx] & 0x80 != 0 {
            return false;
        }
        idx += int_len;
    }

    idx == body_end
}

/// The QSB hash-to-signature puzzle: a 20-byte `RIPEMD160` output is a hit only
/// when it is also a structurally valid DER signature.
///
/// This is the `lottery` stage that QSB and Fireblocks' PQB share, so it applies
/// to both constructions rather than to one implementation.
pub fn satisfies_hash_to_signature_puzzle(hash: &[u8]) -> bool {
    hash.len() == HASH_TO_SIGNATURE_BYTES && is_der_encoded_signature(hash)
}

/// Number of leading zero bits in a big-endian digest.
pub fn leading_zero_bits(digest: &[u8]) -> usize {
    let mut count = 0;
    for byte in digest {
        if *byte == 0 {
            count += 8;
            continue;
        }
        count += byte.leading_zeros() as usize;
        break;
    }
    count
}

/// Which condition a recovered key has to satisfy.
///
/// The two variants are not interchangeable. [`Self::HashToSignature`] is the
/// protocol gate over the `RIPEMD160` digest. [`Self::LeadingZeroBits`] is the
/// public grinding benchmark's tunable surrogate over the `SHA-256` digest; it
/// exists to make throughput measurable and is not a QSB validity rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "gate", rename_all = "snake_case")]
pub enum QsbValidityGate {
    /// Protocol gate: `RIPEMD160(compressed key)` must be valid DER.
    HashToSignature,
    /// Benchmark surrogate: at least `bits` leading zero bits.
    LeadingZeroBits { bits: u8 },
}

impl QsbValidityGate {
    pub fn accepts(&self, key: &QsbRecoveredKey) -> bool {
        match self {
            Self::HashToSignature => satisfies_hash_to_signature_puzzle(&key.ripemd160_digest()),
            Self::LeadingZeroBits { bits } => {
                leading_zero_bits(&key.sha256_digest()) >= usize::from(*bits)
            }
        }
    }
}

/// The fixed `(r, s)` pair that an ECDSA recovery problem pins for every
/// candidate. Only the sighash digest varies per candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QsbRecoveryProblem {
    pub r: [u8; 32],
    pub s: [u8; 32],
}

/// A key recovered from a candidate, with the digests QSB gates on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QsbRecoveredKey {
    #[serde(with = "compressed_key_serde")]
    pub compressed: [u8; 33],
}

mod compressed_key_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(key: &[u8; 33], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(key))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 33], D::Error> {
        let encoded = String::deserialize(deserializer)?;
        hex::decode(&encoded)
            .map_err(serde::de::Error::custom)?
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected a 33-byte compressed key"))
    }
}

impl QsbRecoveredKey {
    pub fn sha256_digest(&self) -> [u8; 32] {
        Sha256::digest(self.compressed).into()
    }

    pub fn ripemd160_digest(&self) -> [u8; 20] {
        ripemd160::Hash::hash(&self.compressed).to_byte_array()
    }
}

/// A candidate that satisfies the gate, together with the parity that produced
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QsbHit {
    pub recovery_id: u8,
    pub key: QsbRecoveredKey,
}

impl QsbRecoveryProblem {
    /// QSB evaluates both parities for every candidate.
    pub const RECOVERY_IDS: [u8; 2] = [0, 1];

    /// Recovers `Q = u1·G + u2·R` with `u1 = -z·r⁻¹` and `u2 = s·r⁻¹`, which is
    /// the ECDSA public-key recovery form.
    pub fn recover(&self, sighash: [u8; 32], recovery_id: u8) -> ConclaveResult<QsbRecoveredKey> {
        if recovery_id > 1 {
            return Err(ConclaveError::InvalidPayload);
        }

        let mut compact = [0u8; 64];
        compact[..32].copy_from_slice(&self.r);
        compact[32..].copy_from_slice(&self.s);

        let signature =
            RecoverableSignature::from_compact(&compact, RecoveryId::from_u8_masked(recovery_id))
                .map_err(|_| ConclaveError::InvalidPayload)?;
        let public_key = signature
            .recover_ecdsa(Message::from_digest(sighash))
            .map_err(|_| ConclaveError::InvalidPayload)?;

        Ok(QsbRecoveredKey {
            compressed: public_key.serialize(),
        })
    }

    /// Re-derives a claimed hit. Returns `None` when neither parity satisfies
    /// the gate, so a caller cannot accept an unverified claim.
    pub fn evaluate(&self, sighash: [u8; 32], gate: QsbValidityGate) -> Option<QsbHit> {
        Self::RECOVERY_IDS.into_iter().find_map(|recovery_id| {
            let key = self.recover(sighash, recovery_id).ok()?;
            gate.accepts(&key).then_some(QsbHit { recovery_id, key })
        })
    }
}

/// The script envelope a QSB spend has to fit inside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QsbScriptBudget {
    pub script_bytes: usize,
    pub non_push_opcodes: usize,
}

impl QsbScriptBudget {
    /// Legacy script size limit that bounds the whole construction.
    pub const MAX_SCRIPT_BYTES: usize = 10_000;
    /// Non-push opcode limit, which caps how many selections a round can spend.
    pub const MAX_NON_PUSH_OPCODES: usize = 201;
    /// P2SH caps a redeem script at 520 bytes.
    pub const P2SH_REDEEM_SCRIPT_LIMIT: usize = 520;
    /// Dummy signatures the reference construction commits to.
    pub const MAX_DUMMY_SIGNATURES: usize = 150;
    /// Script length of the reference construction shipped with the paper
    /// (`pipeline/qsb_scriptpubkey.hex`).
    pub const REFERENCE_SCRIPT_BYTES: usize = 8_703;

    pub const fn within_script_limit(&self) -> bool {
        self.script_bytes <= Self::MAX_SCRIPT_BYTES
    }

    pub const fn within_opcode_limit(&self) -> bool {
        self.non_push_opcodes <= Self::MAX_NON_PUSH_OPCODES
    }

    /// A script past the P2SH redeem limit can only be published bare in the
    /// `scriptPubKey`, which is what makes a QSB output non-standard.
    pub const fn requires_bare_output(&self) -> bool {
        self.script_bytes > Self::P2SH_REDEEM_SCRIPT_LIMIT
    }

    /// Reports the collision between QSB's on-chain data requirement and the
    /// BIP-110 reduced-data limits this SDK models.
    ///
    /// QSB needs a multi-kilobyte bare `scriptPubKey`; BIP-110 caps a non-
    /// `OP_RETURN` `scriptPubKey` at 34 bytes. The two proposals cannot both be
    /// satisfied, which is why a QSB integration cannot survive BIP-110
    /// activation as written.
    pub fn bip110_conflict(&self) -> QsbBip110Conflict {
        let limits = CoreBip110Limits::canonical();
        QsbBip110Conflict {
            script_bytes: self.script_bytes,
            bip110_max_script_pubkey_bytes: limits.max_script_pubkey_bytes,
            compatible: self.script_bytes <= limits.max_script_pubkey_bytes,
        }
    }
}

/// The measured outcome of comparing a QSB script against BIP-110 limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QsbBip110Conflict {
    pub script_bytes: usize,
    pub bip110_max_script_pubkey_bytes: usize,
    pub compatible: bool,
}

/// Bitcoin output classes, grouped by what a discrete-log break would expose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BitcoinOutputClass {
    P2pk,
    P2pkh,
    P2sh,
    P2wpkh,
    P2wsh,
    P2trKeyPath,
    P2trScriptPath,
    OpReturn,
}

/// What QSB can do for an output class.
///
/// This is an advisory classification derived from the output semantics and
/// from the exclusions the QSB authors state. It is not consensus, and it is
/// not a security assessment of any particular key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QsbMigrationClass {
    /// The key is not yet public, so the holder can still move the coins into a
    /// hash-locked output.
    Migratable,
    /// The output already carries the key in the clear, so a discrete-log break
    /// drains it regardless of any later migration.
    KeyAlreadyExposed,
    /// No spend path that QSB authorises.
    OutOfScope,
}

impl BitcoinOutputClass {
    pub const fn qsb_migration(self) -> QsbMigrationClass {
        match self {
            Self::P2pk => QsbMigrationClass::KeyAlreadyExposed,
            Self::P2pkh | Self::P2sh | Self::P2wpkh | Self::P2wsh => QsbMigrationClass::Migratable,
            // The tweaked output key is stored unhashed, so it is exposed at rest.
            Self::P2trKeyPath => QsbMigrationClass::KeyAlreadyExposed,
            Self::P2trScriptPath | Self::OpReturn => QsbMigrationClass::OutOfScope,
        }
    }
}

/// The QSB operations this SDK deliberately does not perform.
///
/// Grinding, script assembly, and miner-direct submission are all outside the
/// enclave's scope. They fail closed rather than returning a partial result.
pub struct QsbManager;

impl QsbManager {
    pub fn grind_candidates(&self) -> ConclaveResult<()> {
        Err(protocol_unsupported(
            UnsupportedProtocol::Qsb,
            UnsupportedOperation::CandidateGrinding,
        ))
    }

    pub fn assemble_transaction(&self) -> ConclaveResult<()> {
        Err(protocol_unsupported(
            UnsupportedProtocol::Qsb,
            UnsupportedOperation::TransactionAssembly,
        ))
    }

    pub fn submit_to_miner(&self) -> ConclaveResult<()> {
        Err(protocol_unsupported(
            UnsupportedProtocol::Qsb,
            UnsupportedOperation::MinerDirectSubmission,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::SecretKey;

    fn minimal_der() -> [u8; 9] {
        // 30 06 02 01 01 02 01 01 | sighash
        [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01]
    }

    #[test]
    fn accepts_well_formed_der_for_any_sighash_byte() {
        assert!(is_der_encoded_signature(&minimal_der()));
        for sighash in [0x00u8, 0x01, 0x02, 0x03, 0x81, 0xff] {
            let mut sig = minimal_der();
            sig[8] = sighash;
            assert!(is_der_encoded_signature(&sig), "sighash {sighash:#04x}");
        }
    }

    #[test]
    fn rejects_malformed_der() {
        // Wrong outer tag.
        let mut sig = minimal_der();
        sig[0] = 0x31;
        assert!(!is_der_encoded_signature(&sig));

        // Declared body length disagrees with the buffer.
        let mut sig = minimal_der();
        sig[1] = 0x07;
        assert!(!is_der_encoded_signature(&sig));

        // Unnecessary leading zero on r.
        let padded = [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01, 0x01];
        assert!(!is_der_encoded_signature(&padded));

        // Negative integer.
        let negative = [0x30, 0x06, 0x02, 0x01, 0x81, 0x02, 0x01, 0x01, 0x01];
        assert!(!is_der_encoded_signature(&negative));

        // Zero-length integer.
        let empty_int = [0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01, 0x01];
        assert!(!is_der_encoded_signature(&empty_int));

        // Shorter than the DER minimum.
        assert!(!is_der_encoded_signature(&[0x30, 0x06]));
    }

    #[test]
    fn hash_to_signature_puzzle_is_scoped_to_the_ripemd160_length() {
        // 30 11 | 02 08 <r> | 02 05 <s> | sighash  -> exactly 20 bytes.
        let mut hash = [0u8; HASH_TO_SIGNATURE_BYTES];
        hash[0] = 0x30;
        hash[1] = 0x11;
        hash[2] = 0x02;
        hash[3] = 0x08;
        hash[4..12].copy_from_slice(&[0x11; 8]);
        hash[12] = 0x02;
        hash[13] = 0x05;
        hash[14..19].copy_from_slice(&[0x22; 5]);
        hash[19] = 0x01;

        assert!(satisfies_hash_to_signature_puzzle(&hash));

        // The same bytes at the wrong length are not a hit.
        assert!(!satisfies_hash_to_signature_puzzle(&hash[..19]));
        assert!(!satisfies_hash_to_signature_puzzle(&[0x30; 32]));
    }

    #[test]
    fn leading_zero_bits_counts_across_zero_bytes() {
        let mut digest = [0u8; 32];
        digest[2] = 0x0f;
        assert_eq!(leading_zero_bits(&digest), 20);
        assert_eq!(leading_zero_bits(&[0u8; 32]), 256);
        assert_eq!(leading_zero_bits(&[0xffu8; 32]), 0);
        assert_eq!(leading_zero_bits(&[0x01]), 7);
    }

    fn signed_problem() -> (QsbRecoveryProblem, [u8; 32], [u8; 33]) {
        let secret = SecretKey::from_secret_bytes([0x11; 32]).expect("valid secret key");
        let digest = [0x5a; 32];
        let recoverable =
            RecoverableSignature::sign_ecdsa_recoverable(Message::from_digest(digest), &secret);
        let (_, compact) = recoverable.serialize_compact();

        let mut problem = QsbRecoveryProblem {
            r: [0u8; 32],
            s: [0u8; 32],
        };
        problem.r.copy_from_slice(&compact[..32]);
        problem.s.copy_from_slice(&compact[32..]);

        (problem, digest, secret.public_key().serialize())
    }

    #[test]
    fn recovers_the_signing_key_across_both_parities() {
        let (problem, digest, expected) = signed_problem();

        let matched = QsbRecoveryProblem::RECOVERY_IDS
            .into_iter()
            .filter_map(|id| problem.recover(digest, id).ok())
            .filter(|key| key.compressed == expected)
            .count();
        assert_eq!(matched, 1, "exactly one parity recovers the signer");
    }

    #[test]
    fn recovery_is_bound_to_the_sighash() {
        let (problem, digest, expected) = signed_problem();
        let mut other = digest;
        other[0] ^= 0xff;

        let recovered = QsbRecoveryProblem::RECOVERY_IDS
            .into_iter()
            .filter_map(|id| problem.recover(other, id).ok())
            .any(|key| key.compressed == expected);
        assert!(
            !recovered,
            "a different sighash must not recover the signer"
        );
    }

    #[test]
    fn rejects_out_of_range_recovery_ids() {
        let (problem, digest, _) = signed_problem();
        assert!(problem.recover(digest, 2).is_err());
        assert!(problem.recover(digest, 255).is_err());
    }

    #[test]
    fn benchmark_gate_finds_the_hit_and_protocol_gate_rejects_random_keys() {
        let (problem, digest, expected) = signed_problem();

        // A zero-bit threshold accepts whatever recovers first.
        let hit = problem
            .evaluate(digest, QsbValidityGate::LeadingZeroBits { bits: 0 })
            .expect("zero-bit gate always hits");
        assert!(QsbRecoveryProblem::RECOVERY_IDS.contains(&hit.recovery_id));

        // An unreachable threshold must not report a hit.
        assert!(problem
            .evaluate(digest, QsbValidityGate::LeadingZeroBits { bits: 250 })
            .is_none());

        // The protocol gate is a ~2^-46 event, so a normal key cannot satisfy it.
        let key = QsbRecoveredKey {
            compressed: expected,
        };
        assert!(!QsbValidityGate::HashToSignature.accepts(&key));
        assert_eq!(key.ripemd160_digest().len(), HASH_TO_SIGNATURE_BYTES);
    }

    #[test]
    fn reference_construction_needs_a_bare_output() {
        let budget = QsbScriptBudget {
            script_bytes: QsbScriptBudget::REFERENCE_SCRIPT_BYTES,
            non_push_opcodes: QsbScriptBudget::MAX_NON_PUSH_OPCODES,
        };

        assert!(budget.within_script_limit());
        assert!(budget.within_opcode_limit());
        assert!(budget.requires_bare_output());
    }

    #[test]
    fn reference_construction_cannot_satisfy_bip110() {
        let conflict = QsbScriptBudget {
            script_bytes: QsbScriptBudget::REFERENCE_SCRIPT_BYTES,
            non_push_opcodes: 0,
        }
        .bip110_conflict();

        assert_eq!(
            conflict.bip110_max_script_pubkey_bytes,
            CoreBip110Limits::canonical().max_script_pubkey_bytes
        );
        assert!(!conflict.compatible);
        assert!(conflict.script_bytes > conflict.bip110_max_script_pubkey_bytes);
    }

    #[test]
    fn oversize_scripts_are_reported() {
        let budget = QsbScriptBudget {
            script_bytes: QsbScriptBudget::MAX_SCRIPT_BYTES + 1,
            non_push_opcodes: QsbScriptBudget::MAX_NON_PUSH_OPCODES + 1,
        };
        assert!(!budget.within_script_limit());
        assert!(!budget.within_opcode_limit());
    }

    #[test]
    fn taproot_key_path_is_exposed_at_rest() {
        assert_eq!(
            BitcoinOutputClass::P2trKeyPath.qsb_migration(),
            QsbMigrationClass::KeyAlreadyExposed
        );
        assert_eq!(
            BitcoinOutputClass::P2pk.qsb_migration(),
            QsbMigrationClass::KeyAlreadyExposed
        );
        for class in [
            BitcoinOutputClass::P2pkh,
            BitcoinOutputClass::P2sh,
            BitcoinOutputClass::P2wpkh,
            BitcoinOutputClass::P2wsh,
        ] {
            assert_eq!(class.qsb_migration(), QsbMigrationClass::Migratable);
        }
        for class in [
            BitcoinOutputClass::P2trScriptPath,
            BitcoinOutputClass::OpReturn,
        ] {
            assert_eq!(class.qsb_migration(), QsbMigrationClass::OutOfScope);
        }
    }

    #[test]
    fn execution_paths_fail_closed() {
        let manager = QsbManager;
        for result in [
            manager.grind_candidates(),
            manager.assemble_transaction(),
            manager.submit_to_miner(),
        ] {
            assert!(matches!(
                result,
                Err(ConclaveError::ProtocolUnsupported {
                    protocol: UnsupportedProtocol::Qsb,
                    ..
                })
            ));
        }
    }
}
