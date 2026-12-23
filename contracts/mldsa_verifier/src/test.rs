extern crate std;
use super::*;
use ml_dsa::{
    signature::{Keypair as _, Signer as _},
    MlDsa65, SigningKey,
};
use sha2::{Digest, Sha256};
use soroban_sdk::{IntoVal, Symbol, Val};
use std::vec::Vec as StdVec;

const HASH: [u8; 32] = [3; 32];

fn keypair(seed: u8) -> (SigningKey<MlDsa65>, StdVec<u8>) {
    let key = SigningKey::<MlDsa65>::from_seed(&[seed; 32].into());
    let public_key = key.verifying_key().encode().to_vec();
    (key, public_key)
}

fn registered(public_key: &[u8]) -> [u8; 32] {
    Sha256::digest(public_key).into()
}

/// Passes `sig_data` as plain bytes, as the smart account does.
fn verify(key_data: &[u8], hash: &[u8], public_key: &[u8], signature: &[u8]) -> Option<bool> {
    let env = Env::default();
    let verifier = env.register(MlDsaVerifier, ());
    let mut sig_data = Bytes::from_slice(&env, public_key);
    sig_data.extend_from_slice(signature);
    let args: Vec<Val> = (
        Bytes::from_slice(&env, hash),
        Bytes::from_slice(&env, key_data),
        sig_data,
    )
        .into_val(&env);
    env.try_invoke_contract::<bool, soroban_sdk::Error>(
        &verifier,
        &Symbol::new(&env, "verify"),
        args,
    )
    .ok()
    .map(|result| result.unwrap())
}

#[test]
fn accepts_a_valid_signature() {
    let (key, public_key) = keypair(1);
    let signature = key.sign(&HASH).encode();
    assert_eq!(
        verify(&registered(&public_key), &HASH, &public_key, &signature),
        Some(true)
    );
}

#[test]
fn refuses_a_key_that_does_not_match_the_registered_hash() {
    let (_, public_key) = keypair(1);
    let (other_key, other_public_key) = keypair(2);
    let signature = other_key.sign(&HASH).encode();
    // A perfectly valid signature by the attacker's own key.
    assert_eq!(
        verify(
            &registered(&public_key),
            &HASH,
            &other_public_key,
            &signature
        ),
        Some(false)
    );
    // The registered key, but the attacker's signature.
    assert_eq!(
        verify(&registered(&public_key), &HASH, &public_key, &signature),
        None
    );
}

#[test]
fn refuses_tampering_and_wrong_lengths() {
    let (key, public_key) = keypair(1);
    let signature = key.sign(&HASH).encode().to_vec();
    let key_data = registered(&public_key);
    let mut flipped = signature.clone();
    flipped[0] ^= 1;

    assert_eq!(verify(&key_data, &HASH, &public_key, &flipped), None);
    assert_eq!(verify(&key_data, &[4; 32], &public_key, &signature), None);
    assert_eq!(verify(&key_data, &HASH, &public_key, &signature[1..]), None);
    assert_eq!(verify(&key_data[1..], &HASH, &public_key, &signature), None);
}
