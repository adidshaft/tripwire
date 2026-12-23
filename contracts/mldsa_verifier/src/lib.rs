#![no_std]
//! ML-DSA-65 verifier for the OpenZeppelin smart account.
//!
//! The account caps registered keys at 256 bytes and an ML-DSA-65 key is 1,952,
//! so the registered key is the SHA-256 of the public key. Each signature then
//! carries the full key, which is checked against that hash first.
use soroban_sdk::{contract, contractimpl, Bytes, BytesN, Env, Vec};
use stellar_accounts::verifiers::Verifier;

#[cfg(test)]
mod test;

pub const PUBLIC_KEY_LEN: usize = 1952;
pub const SIGNATURE_LEN: usize = 3309;
pub const SIG_DATA_LEN: usize = PUBLIC_KEY_LEN + SIGNATURE_LEN;

const DAY_IN_LEDGERS: u32 = 17_280;
const TTL_THRESHOLD: u32 = 120 * DAY_IN_LEDGERS;
const TTL_EXTEND_TO: u32 = 150 * DAY_IN_LEDGERS;

#[contract]
pub struct MlDsaVerifier;

#[contractimpl]
impl Verifier for MlDsaVerifier {
    /// SHA-256 of the 1,952-byte public key.
    type KeyData = BytesN<32>;
    /// `public key || signature`.
    type SigData = BytesN<SIG_DATA_LEN>;

    /// Returns false if the key is not the registered one, and traps if the
    /// signature is bad. FIPS 204 pure variant with an empty context.
    fn verify(e: &Env, hash: Bytes, key_data: BytesN<32>, sig_data: BytesN<SIG_DATA_LEN>) -> bool {
        e.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);

        let sig_data = Bytes::from(sig_data);
        let public_key = sig_data.slice(..PUBLIC_KEY_LEN as u32);
        if e.crypto().sha256(&public_key).to_bytes() != key_data {
            return false;
        }
        let public_key: BytesN<PUBLIC_KEY_LEN> = public_key.try_into().unwrap();
        let signature: BytesN<SIGNATURE_LEN> =
            sig_data.slice(PUBLIC_KEY_LEN as u32..).try_into().unwrap();
        e.crypto()
            .ml_dsa_65_verify(&public_key, &hash, &signature, &Bytes::new(e));
        true
    }

    fn canonicalize_key(_e: &Env, key_data: BytesN<32>) -> Bytes {
        key_data.into()
    }

    fn batch_canonicalize_key(e: &Env, key_data: Vec<BytesN<32>>) -> Vec<Bytes> {
        Vec::from_iter(e, key_data.iter().map(Bytes::from))
    }
}
