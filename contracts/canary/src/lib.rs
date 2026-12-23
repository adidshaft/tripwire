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
    NotTripped = 4101,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Token,
    PublicKey,
    Label,
    /// Whoever proved the break. Set means tripped.
    Claimant,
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
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BountyPaid {
    #[topic]
    pub claimant: Address,
    pub amount: i128,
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
        // Traps if `token` is not a token.
        Self::bounty(env);
    }

    /// Trips the canary for good and pays the whole bounty to `claimant`.
    ///
    /// `signature` is `r || s` with low `s`, over `claim_hash(claimant)`. It
    /// names the claimant, so anyone may submit it but nobody can redirect it.
    ///
    /// The trip counts even if the payment fails, or whoever controls the token
    /// or the claimant's account could hold it back. `pay_out` tries again.
    pub fn claim(env: Env, claimant: Address, signature: BytesN<64>) -> Result<(), CanaryError> {
        if Self::is_tripped(env.clone()) {
            return Err(CanaryError::AlreadyTripped);
        }
        let digest = env
            .crypto()
            .sha256(&claim_message(&env, &claimant).to_xdr(&env));
        env.crypto()
            .secp256r1_verify(&Self::public_key(env.clone()), &digest, &signature);

        env.storage().instance().set(&DataKey::Claimant, &claimant);
        CanaryTripped {
            claimant: claimant.clone(),
        }
        .publish(&env);

        let token = TokenClient::new(&env, &Self::token(env.clone()));
        let canary = env.current_contract_address();
        if let Ok(Ok(amount)) = token.try_balance(&canary) {
            if amount > 0 && matches!(token.try_transfer(&canary, &claimant, &amount), Ok(Ok(()))) {
                BountyPaid { claimant, amount }.publish(&env);
            }
        }
        Ok(())
    }

    /// Sends what the canary holds to the address that tripped it. Anyone can
    /// call this, to retry a payment that failed or forward a late top-up.
    pub fn pay_out(env: Env) -> Result<i128, CanaryError> {
        let claimant = Self::claimant(env.clone()).ok_or(CanaryError::NotTripped)?;
        let amount = Self::bounty(env.clone());
        if amount > 0 {
            TokenClient::new(&env, &Self::token(env.clone())).transfer(
                &env.current_contract_address(),
                &claimant,
                &amount,
            );
            BountyPaid { claimant, amount }.publish(&env);
        }
        Ok(amount)
    }

    pub fn is_tripped(env: Env) -> bool {
        extend_ttl(&env);
        env.storage().instance().has(&DataKey::Claimant)
    }

    /// Who tripped it, if anyone has.
    pub fn claimant(env: Env) -> Option<Address> {
        env.storage().instance().get(&DataKey::Claimant)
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
