#![no_std]
//! A bounty that only a broken secp256r1 can release.
//!
//! The real canary is locked to a public key nobody has the private key of, so
//! a valid claim means someone can forge secp256r1 signatures. The claim sets a
//! flag that never clears and that any contract can read. A "drill" canary is
//! the same code with a publicly known key; its `label` says so.
use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, symbol_short,
    token::TokenClient, xdr::ToXdr, Address, BytesN, Env, String, Symbol,
};

#[cfg(test)]
mod test;

const DAY_IN_LEDGERS: u32 = 17_280;
/// Every call tops the contract up to 150 days once it is under 120.
/// The network maximum is 180 days.
const TTL_THRESHOLD: u32 = 120 * DAY_IN_LEDGERS;
const TTL_EXTEND_TO: u32 = 150 * DAY_IN_LEDGERS;

const DOMAIN: Symbol = symbol_short!("trip_v1");

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum CanaryError {
    AlreadyTripped = 4100,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Token,
    PublicKey,
    Label,
    Tripped,
}

/// What a claim signs: the SHA-256 of this struct's XDR.
#[contracttype]
#[derive(Clone)]
pub struct ClaimMessage {
    pub canary: Address,
    pub claimant: Address,
    pub domain: Symbol,
    pub network: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanaryTripped {
    #[topic]
    pub claimant: Address,
    pub bounty: i128,
}

#[contract]
pub struct Canary;

#[contractimpl]
impl Canary {
    /// `public_key` is uncompressed SEC1. The bounty is whatever balance of
    /// `token` this contract holds; nobody can withdraw it other than by a claim.
    pub fn __constructor(env: Env, token: Address, public_key: BytesN<65>, label: String) {
        let storage = env.storage().instance();
        storage.set(&DataKey::Token, &token);
        storage.set(&DataKey::PublicKey, &public_key);
        storage.set(&DataKey::Label, &label);
        extend_ttl(&env);
    }

    /// Pays the whole bounty to `claimant` and trips the canary for good.
    ///
    /// `signature` is `r || s` with low `s`, over `claim_hash(claimant)`. It
    /// names the claimant, so anyone may submit it but nobody can redirect it.
    pub fn claim(env: Env, claimant: Address, signature: BytesN<64>) -> Result<(), CanaryError> {
        if Self::is_tripped(env.clone()) {
            return Err(CanaryError::AlreadyTripped);
        }
        let digest = env
            .crypto()
            .sha256(&claim_message(&env, &claimant).to_xdr(&env));
        env.crypto()
            .secp256r1_verify(&Self::public_key(env.clone()), &digest, &signature);

        env.storage().instance().set(&DataKey::Tripped, &true);
        let bounty = Self::bounty(env.clone());
        // An empty canary must still be able to trip.
        if bounty > 0 {
            TokenClient::new(&env, &Self::token(env.clone())).transfer(
                &env.current_contract_address(),
                &claimant,
                &bounty,
            );
        }
        CanaryTripped { claimant, bounty }.publish(&env);
        Ok(())
    }

    pub fn is_tripped(env: Env) -> bool {
        extend_ttl(&env);
        env.storage().instance().has(&DataKey::Tripped)
    }

    /// The 32-byte digest a claim for `claimant` has to sign.
    pub fn claim_hash(env: Env, claimant: Address) -> BytesN<32> {
        env.crypto()
            .sha256(&claim_message(&env, &claimant).to_xdr(&env))
            .to_bytes()
    }

    pub fn bounty(env: Env) -> i128 {
        TokenClient::new(&env, &Self::token(env.clone())).balance(&env.current_contract_address())
    }

    pub fn token(env: Env) -> Address {
        env.storage().instance().get(&DataKey::Token).unwrap()
    }

    pub fn public_key(env: Env) -> BytesN<65> {
        env.storage().instance().get(&DataKey::PublicKey).unwrap()
    }

    pub fn label(env: Env) -> String {
        env.storage().instance().get(&DataKey::Label).unwrap()
    }
}

fn claim_message(env: &Env, claimant: &Address) -> ClaimMessage {
    ClaimMessage {
        canary: env.current_contract_address(),
        claimant: claimant.clone(),
        domain: DOMAIN,
        network: env.ledger().network_id(),
    }
}

fn extend_ttl(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
}
