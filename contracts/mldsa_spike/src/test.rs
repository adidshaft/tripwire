//! Every signature here was made in JavaScript by `client/src/vectors.ts`.
extern crate std;
use super::{MlDsaSpike, MlDsaSpikeClient};
use soroban_sdk::{Bytes, BytesN, Env};

macro_rules! data {
    ($name:literal) => {
        include_bytes!(concat!("../testdata/", $name))
    };
}

const PUBLIC_KEY: &[u8; 1952] = data!("mldsa_public_key.bin");
const HEDGED: &[u8; 3309] = data!("mldsa_sig_hedged.bin");
const DETERMINISTIC: &[u8; 3309] = data!("mldsa_sig_deterministic.bin");
const WITH_CONTEXT: &[u8; 3309] = data!("mldsa_sig_with_context.bin");
const PREHASH: &[u8; 3309] = data!("mldsa_sig_prehash.bin");
const MESSAGE: &[u8] = data!("message.bin");
const P256_PUBLIC_KEY: &[u8; 65] = data!("p256_public_key.bin");
const P256_SIG: &[u8; 64] = data!("p256_sig.bin");

fn verifies(public_key: &[u8; 1952], message: &[u8], signature: &[u8; 3309]) -> bool {
    let env = Env::default();
    let client = MlDsaSpikeClient::new(&env, &env.register(MlDsaSpike, ()));
    client
        .try_verify(
            &BytesN::from_array(&env, public_key),
            &Bytes::from_slice(&env, message),
            &BytesN::from_array(&env, signature),
        )
        .is_ok()
}

fn flip<const N: usize>(bytes: &[u8; N], index: usize) -> [u8; N] {
    let mut copy = *bytes;
    copy[index] ^= 1;
    copy
}

#[test]
fn accepts_hedged_and_deterministic_signatures() {
    assert!(verifies(PUBLIC_KEY, MESSAGE, HEDGED));
    assert!(verifies(PUBLIC_KEY, MESSAGE, DETERMINISTIC));
}

#[test]
fn rejects_tampered_message() {
    assert!(!verifies(PUBLIC_KEY, b"tripwire spike test vectoR", HEDGED));
}

#[test]
fn rejects_tampered_signature() {
    // One bit in the commitment hash, in the response vector and in the hint.
    for index in [0, 100, 3308] {
        assert!(!verifies(PUBLIC_KEY, MESSAGE, &flip(HEDGED, index)));
    }
}

#[test]
fn rejects_wrong_public_key() {
    assert!(!verifies(&flip(PUBLIC_KEY, 0), MESSAGE, HEDGED));
}

#[test]
fn rejects_other_fips_204_variants() {
    assert!(!verifies(PUBLIC_KEY, MESSAGE, WITH_CONTEXT));
    assert!(!verifies(PUBLIC_KEY, MESSAGE, PREHASH));
}

#[test]
fn accepts_both_schemes_in_one_call() {
    let env = Env::default();
    let client = MlDsaSpikeClient::new(&env, &env.register(MlDsaSpike, ()));
    client.verify_both(
        &Bytes::from_slice(&env, MESSAGE),
        &BytesN::from_array(&env, PUBLIC_KEY),
        &BytesN::from_array(&env, HEDGED),
        &BytesN::from_array(&env, P256_PUBLIC_KEY),
        &BytesN::from_array(&env, P256_SIG),
    );
}
