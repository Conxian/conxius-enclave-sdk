//! Conformance consumer for the shared `groth16-state-transition-v1` vector.
//!
//! `conxian-nexus` produces the vector, `conxian-gateway` consumes it, and this
//! file makes `conxius-enclave-sdk` the third implementation that must agree on
//! the same bytes (`conxius-enclave-sdk#1083`). Agreement on an encoding is not
//! evidence of soundness; the vector's own `profile.circuit` says it is a
//! fixture circuit.

use conxius_enclave_sdk::protocol::groth16_bn254::{
    parse_envelope, proof_digest, statement_hash, Bn254Groth16Verifier, Groth16Bn254Error,
    NexusStateTransition, TrustedVerificationKeys, VerificationKeyId,
    NEXUS_STATE_TRANSITION_CIRCUIT_ID,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const VECTOR_JSON: &str = include_str!("fixtures/groth16/nexus_state_transition_v1.json");

/// SHA-256 of the vendored file. Refresh both together, and only when the
/// producer reissues the vector.
const VECTOR_SHA256: &str = "29ab3c50207c6beaef266d2acd3e8b2b930f19e62be9c102c7df25699f747926";

fn vector() -> Value {
    serde_json::from_str(VECTOR_JSON).expect("vector parses")
}

fn decode_hex(value: &str) -> Vec<u8> {
    let trimmed = value.strip_prefix("0x").unwrap_or(value);
    hex::decode(trimmed).expect("hex decodes")
}

fn fixed32(value: &str) -> [u8; 32] {
    decode_hex(value).try_into().expect("32-byte value")
}

fn positive_envelope(vector: &Value) -> Value {
    vector["positive"]["envelope"].clone()
}

fn transition(vector: &Value) -> NexusStateTransition {
    NexusStateTransition {
        prev_state_root: fixed32(
            vector["context"]["previous_state_root"]
                .as_str()
                .expect("previous state root"),
        ),
        next_state_root: fixed32(
            vector["context"]["next_state_root"]
                .as_str()
                .expect("next state root"),
        ),
    }
}

fn current_height(vector: &Value) -> u64 {
    vector["context"]["current_block_height"]
        .as_u64()
        .expect("current block height")
}

fn trusted_keys(vector: &Value) -> TrustedVerificationKeys {
    let key_bytes = decode_hex(
        vector["positive"]["verification_key"]
            .as_str()
            .expect("verification key"),
    );
    let mut keys = TrustedVerificationKeys::default();
    let derived = keys
        .register(NEXUS_STATE_TRANSITION_CIRCUIT_ID, &key_bytes)
        .expect("vector key registers");
    assert_eq!(
        derived,
        VerificationKeyId(fixed32(
            vector["positive"]["verification_key_id"]
                .as_str()
                .expect("verification key id")
        )),
        "the vector's key id must be the domain-separated digest of its key bytes"
    );
    keys
}

/// Apply one published mutation. Mirrors the producer's harness so the three
/// repositories read the vector the same way.
#[cfg(feature = "groth16-bn254")]
fn apply_mutation(envelope: &mut Value, mutation: &Value) {
    let target = mutation["target"].as_str().expect("mutation target");
    let operation = &mutation["operation"];
    let kind = operation["kind"].as_str().expect("mutation kind");

    let slot = match target {
        "block_context.network" | "block_context.block_height" => {
            &mut envelope["block_context"][target.rsplit('.').next().unwrap()]
        }
        other => &mut envelope[other],
    };

    match kind {
        "flip_byte" => {
            let index = operation["index"].as_u64().expect("flip index") as usize;
            let bytes = decode_hex(slot.as_str().expect("hex string"));
            let mut mutated = bytes.clone();
            mutated[index] ^= 0xff;
            *slot = Value::String(hex::encode(mutated));
        }
        "append_byte" => {
            let value = operation["value"].as_str().expect("appended byte");
            let mut mutated = decode_hex(slot.as_str().expect("hex string"));
            mutated.extend_from_slice(&decode_hex(value));
            *slot = Value::String(hex::encode(mutated));
        }
        "swap" => {
            let first = operation["first"].as_u64().expect("first index") as usize;
            let second = operation["second"].as_u64().expect("second index") as usize;
            let inputs = slot.as_array_mut().expect("public inputs");
            inputs.swap(first, second);
        }
        "set" => {
            *slot = operation["value"].clone();
        }
        other => panic!("unsupported mutation kind `{other}`"),
    }
}

#[test]
fn vendored_vector_matches_the_pinned_digest() {
    let actual = hex::encode(Sha256::digest(VECTOR_JSON.as_bytes()));
    assert_eq!(
        actual, VECTOR_SHA256,
        "the vendored vector changed; re-vendor deliberately and update the pin"
    );
}

#[test]
fn published_statement_hash_key_id_and_proof_digest_are_reproduced() {
    let vector = vector();
    let envelope = parse_envelope(&positive_envelope(&vector)).expect("positive envelope parses");
    let expected = &vector["positive"]["expected"];

    assert_eq!(
        hex::encode(statement_hash(&envelope).expect("statement hashes")),
        expected["statement_hash"].as_str().expect("statement hash"),
        "statement hash must reproduce the producer's value"
    );
    assert_eq!(
        envelope.verification_key_id,
        VerificationKeyId(fixed32(
            expected["verification_key_id"]
                .as_str()
                .expect("verification key id")
        )),
    );
    assert_eq!(
        hex::encode(proof_digest(&envelope.proof)),
        expected["proof_digest"].as_str().expect("proof digest"),
        "proof digest must use the shared CONXIAN-GROTH16-PROOF-DIGEST-V1 domain"
    );
    assert_eq!(
        envelope.statement_hash,
        fixed32(expected["statement_hash"].as_str().expect("statement hash")),
        "the envelope must carry the published statement hash"
    );
}

#[cfg(feature = "groth16-bn254")]
#[test]
fn the_published_bn254_proof_is_accepted() {
    let vector = vector();
    let keys = trusted_keys(&vector);
    let envelope = parse_envelope(&positive_envelope(&vector)).expect("positive envelope parses");

    let receipt = Bn254Groth16Verifier::new()
        .verify(
            &keys,
            &transition(&vector),
            &envelope,
            current_height(&vector),
        )
        .expect("the published proof verifies");

    assert_eq!(
        hex::encode(receipt.proof_digest),
        vector["positive"]["expected"]["proof_digest"]
            .as_str()
            .expect("proof digest")
    );
}

#[cfg(feature = "groth16-bn254")]
#[test]
fn every_published_mutation_is_rejected_with_its_declared_class() {
    let vector = vector();
    let keys = trusted_keys(&vector);
    let negatives = vector["negative"].as_array().expect("negative vectors");
    assert_eq!(
        negatives.len(),
        8,
        "the vector set must keep mutation coverage"
    );

    let verifier = Bn254Groth16Verifier::new();
    for mutation in negatives {
        let name = mutation["name"].as_str().expect("mutation name");
        let declared = mutation["expect"].as_str().expect("declared class");

        let mut document = positive_envelope(&vector);
        apply_mutation(&mut document, mutation);

        let mut envelope = match parse_envelope(&document) {
            Ok(envelope) => envelope,
            Err(error) => {
                assert_eq!(
                    error.rejection_class().as_str(),
                    declared,
                    "mutation {name} was rejected while parsing as {error}"
                );
                continue;
            }
        };

        // A negative vector isolates one defect, so the statement integrity check
        // is satisfied again unless the vector is testing that check.
        if mutation["restate"].as_bool().unwrap_or(false) {
            envelope.statement_hash = statement_hash(&envelope).expect("restated hash");
        }

        let error = verifier
            .verify(
                &keys,
                &transition(&vector),
                &envelope,
                current_height(&vector),
            )
            .expect_err(&format!("mutation {name} must be rejected"));
        assert_eq!(
            error.rejection_class().as_str(),
            declared,
            "mutation {name} produced {error}"
        );
    }
}

#[test]
fn a_bls12_381_statement_is_refused_with_a_typed_error() {
    let vector = vector();
    let mut document = positive_envelope(&vector);
    document["curve"] = Value::String("bls12-381".to_owned());

    let error = parse_envelope(&document).expect_err("a foreign curve must be refused");
    assert!(
        matches!(error, Groth16Bn254Error::UnsupportedCurve(ref curve) if curve == "bls12-381"),
        "expected a typed UnsupportedCurve, got {error}"
    );
}

#[cfg(not(feature = "groth16-bn254"))]
#[test]
fn verification_fails_closed_without_the_bn254_feature() {
    let vector = vector();
    let keys = trusted_keys(&vector);
    let envelope = parse_envelope(&positive_envelope(&vector)).expect("positive envelope parses");

    let error = Bn254Groth16Verifier::new()
        .verify(
            &keys,
            &transition(&vector),
            &envelope,
            current_height(&vector),
        )
        .expect_err("without the feature the verifier must not approve");
    assert!(matches!(error, Groth16Bn254Error::VerificationUnavailable));
}
