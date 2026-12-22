#![no_std]
//! Day 1 spike: does a JavaScript ML-DSA-65 signature verify on Stellar, and
//! what does it cost? Not part of Tripwire itself.
use soroban_sdk::{contract, contractimpl, Bytes, BytesN, Env};

#[cfg(test)]
mod test;

#[contract]
pub struct MlDsaSpike;

#[contractimpl]
impl MlDsaSpike {
    /// Verifies an ML-DSA-65 signature (FIPS 204, pure variant, empty context).
    /// Traps with `Error(Crypto, InvalidInput)` if it does not verify.
    pub fn verify(env: Env, public_key: BytesN<1952>, message: Bytes, signature: BytesN<3309>) {
        env.crypto()
            .ml_dsa_65_verify(&public_key, &message, &signature, &Bytes::new(&env));
    }

    /// Verifies an ECDSA secp256r1 signature over `sha256(message)`.
    /// `public_key` is uncompressed SEC1; `signature` is `r || s` with low `s`.
    pub fn verify_p256(env: Env, public_key: BytesN<65>, message: Bytes, signature: BytesN<64>) {
        let digest = env.crypto().sha256(&message);
        env.crypto()
            .secp256r1_verify(&public_key, &digest, &signature);
    }

    /// Both verifications in one call, to measure what is left of the
    /// per-transaction instruction limit.
    pub fn verify_both(
        env: Env,
        message: Bytes,
        mldsa_public_key: BytesN<1952>,
        mldsa_signature: BytesN<3309>,
        p256_public_key: BytesN<65>,
        p256_signature: BytesN<64>,
    ) {
        Self::verify(
            env.clone(),
            mldsa_public_key,
            message.clone(),
            mldsa_signature,
        );
        Self::verify_p256(env, p256_public_key, message, p256_signature);
    }
}
