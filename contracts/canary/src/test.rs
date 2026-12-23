extern crate std;
use super::*;
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use soroban_sdk::{
    testutils::{
        storage::Instance as _, Address as _, Events as _, IssuerFlags, Ledger as _,
        MuxedAddress as _,
    },
    token::StellarAssetClient,
    Bytes, Event as _, MuxedAddress,
};

const BOUNTY: i128 = 1_000;

struct Setup {
    env: Env,
    token: Address,
    key: SigningKey,
    canary: CanaryClient<'static>,
}

fn deploy(env: &Env, token: &Address, key: &SigningKey, bounty: i128) -> CanaryClient<'static> {
    let public_key = key.verifying_key().to_encoded_point(false);
    let public_key = BytesN::<65>::from_array(env, public_key.as_bytes().try_into().unwrap());
    let label = String::from_str(env, "drill");
    let canary = env.register(Canary, (token.clone(), public_key, label));
    if bounty > 0 {
        StellarAssetClient::new(env, token)
            .mock_all_auths()
            .mint(&canary, &bounty);
    }
    CanaryClient::new(env, &canary)
}

fn setup(bounty: i128) -> Setup {
    let env = Env::default();
    let token = env
        .register_stellar_asset_contract_v2(Address::generate(&env))
        .address();
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let canary = deploy(&env, &token, &key, bounty);
    Setup {
        env,
        token,
        key,
        canary,
    }
}

/// Signs what the contract hashes: sha256 of the claim message XDR.
fn sign(s: &Setup, key: &SigningKey, canary: &Address, claimant: &Address) -> BytesN<64> {
    let message = ClaimMessage {
        canary: canary.clone(),
        claimant: claimant.clone(),
        domain: DOMAIN,
        network: s.env.ledger().network_id(),
    };
    let xdr = message.to_xdr(&s.env).iter().collect::<std::vec::Vec<u8>>();
    let signature: Signature = key.sign(&xdr);
    let signature = signature.normalize_s().unwrap_or(signature);
    BytesN::from_array(&s.env, &signature.to_bytes().into())
}

impl Setup {
    fn balance(&self, who: &Address) -> i128 {
        TokenClient::new(&self.env, &self.token).balance(who)
    }

    fn assert_untouched(&self) {
        assert!(!self.canary.is_tripped());
        assert_eq!(self.canary.bounty(), BOUNTY);
    }
}

#[test]
fn claim_trips_and_pay_out_pays_the_claimant() {
    let s = setup(BOUNTY);
    let claimant = Address::generate(&s.env);
    s.assert_untouched();

    let signature = sign(&s, &s.key, &s.canary.address, &claimant);
    s.canary.claim(&claimant, &signature);
    let tripped = CanaryTripped {
        claimant: claimant.clone(),
    };
    assert_eq!(
        s.env.events().all().events(),
        [tripped.to_xdr(&s.env, &s.canary.address)]
    );
    assert_eq!(s.canary.claimant(), Some(claimant.clone()));

    assert_eq!(s.canary.pay_out(), BOUNTY);
    let paid = BountyPaid {
        claimant: claimant.clone(),
        amount: BOUNTY,
    };
    let paid = paid.to_xdr(&s.env, &s.canary.address);
    assert!(s.env.events().all().events().contains(&paid));
    assert!(s.canary.is_tripped());
    assert_eq!(s.balance(&claimant), BOUNTY);
    assert_eq!(s.canary.bounty(), 0);
}

#[test]
fn second_claim_fails_even_after_a_refill() {
    let s = setup(BOUNTY);
    let claimant = Address::generate(&s.env);
    let signature = sign(&s, &s.key, &s.canary.address, &claimant);
    s.canary.claim(&claimant, &signature);
    s.canary.pay_out();
    StellarAssetClient::new(&s.env, &s.token)
        .mock_all_auths()
        .mint(&s.canary.address, &5);

    assert_eq!(
        s.canary.try_claim(&claimant, &signature),
        Err(Ok(CanaryError::AlreadyTripped))
    );
    assert_eq!(s.balance(&claimant), BOUNTY);
    // A late top-up can only go to the address that tripped it.
    assert_eq!(s.canary.pay_out(), 5);
    assert_eq!(s.balance(&claimant), BOUNTY + 5);
}

#[test]
fn trips_even_if_the_issuer_freezes_the_bounty() {
    let env = Env::default();
    let asset = env.register_stellar_asset_contract_v2(Address::generate(&env));
    asset.issuer().set_flag(IssuerFlags::RevocableFlag);
    let token = asset.address();
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let canary = deploy(&env, &token, &key, BOUNTY);
    let s = Setup {
        env,
        token,
        key,
        canary,
    };
    let freeze = |frozen: bool| {
        StellarAssetClient::new(&s.env, &s.token)
            .mock_all_auths()
            .set_authorized(&s.canary.address, &!frozen)
    };
    let claimant = Address::generate(&s.env);
    freeze(true);
    let signature = sign(&s, &s.key, &s.canary.address, &claimant);
    s.canary.claim(&claimant, &signature);
    assert!(s.canary.is_tripped());
    assert_eq!(s.balance(&claimant), 0);
    assert!(s.canary.try_pay_out().is_err());

    freeze(false);
    assert_eq!(s.canary.pay_out(), BOUNTY);
    assert_eq!(s.balance(&claimant), BOUNTY);
}

#[test]
fn trips_even_if_the_claimant_cannot_be_paid() {
    let s = setup(BOUNTY);
    // A classic account without a trustline for the token.
    let claimant = MuxedAddress::generate(&s.env).address();
    let signature = sign(&s, &s.key, &s.canary.address, &claimant);
    s.canary.claim(&claimant, &signature);
    assert!(s.canary.is_tripped());
    assert!(s.canary.try_pay_out().is_err());
    assert_eq!(s.canary.bounty(), BOUNTY);
}

/// A token that turns hostile after the canary is set up.
#[contract]
struct HostileToken;

#[contractimpl]
impl HostileToken {
    pub fn balance(env: Env, _id: Address) -> i128 {
        if env.storage().instance().has(&0) {
            loop {
                env.crypto().sha256(&Bytes::new(&env));
            }
        }
        BOUNTY
    }

    pub fn turn(env: Env) {
        env.storage().instance().set(&0, &true);
    }
}

#[test]
fn trips_even_if_the_token_burns_the_whole_budget() {
    let env = Env::default();
    let token = env.register(HostileToken, ());
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let canary = deploy(&env, &token, &key, 0);
    HostileTokenClient::new(&env, &token).turn();
    let s = Setup {
        env,
        token,
        key,
        canary,
    };
    let claimant = Address::generate(&s.env);
    let signature = sign(&s, &s.key, &s.canary.address, &claimant);
    s.canary.claim(&claimant, &signature);
    assert!(s.canary.is_tripped());
}

#[test]
fn pay_out_needs_a_trip() {
    let s = setup(BOUNTY);
    assert_eq!(s.canary.try_pay_out(), Err(Ok(CanaryError::NotTripped)));
    s.assert_untouched();
}

#[test]
#[should_panic]
fn constructor_refuses_something_that_is_not_a_token() {
    let env = Env::default();
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    deploy(&env, &Address::generate(&env), &key, 0);
}

#[test]
fn forged_claim_fails() {
    let s = setup(BOUNTY);
    let claimant = Address::generate(&s.env);
    let other_key = SigningKey::from_slice(&[8; 32]).unwrap();
    let forged = sign(&s, &other_key, &s.canary.address, &claimant);
    assert!(s.canary.try_claim(&claimant, &forged).is_err());

    for bytes in [[0; 64], [0xff; 64]] {
        let signature = BytesN::from_array(&s.env, &bytes);
        assert!(s.canary.try_claim(&claimant, &signature).is_err());
    }
    s.assert_untouched();
}

#[test]
fn front_run_with_another_claimant_fails() {
    let s = setup(BOUNTY);
    let (claimant, thief) = (Address::generate(&s.env), Address::generate(&s.env));
    let signature = sign(&s, &s.key, &s.canary.address, &claimant);
    assert!(s.canary.try_claim(&thief, &signature).is_err());
    s.assert_untouched();
}

#[test]
fn claim_for_another_canary_fails() {
    let s = setup(BOUNTY);
    let claimant = Address::generate(&s.env);
    // Same key, as when a drill is redeployed.
    let other = deploy(&s.env, &s.token, &s.key, 0);
    let signature = sign(&s, &s.key, &other.address, &claimant);
    assert!(s.canary.try_claim(&claimant, &signature).is_err());
    s.assert_untouched();
}

#[test]
fn claim_for_another_network_fails() {
    let s = setup(BOUNTY);
    let claimant = Address::generate(&s.env);
    let signature = sign(&s, &s.key, &s.canary.address, &claimant);
    s.env.ledger().set_network_id([9; 32]);
    assert!(s.canary.try_claim(&claimant, &signature).is_err());
    s.assert_untouched();
}

#[test]
fn empty_canary_still_trips() {
    let s = setup(0);
    let claimant = Address::generate(&s.env);
    let signature = sign(&s, &s.key, &s.canary.address, &claimant);
    s.canary.claim(&claimant, &signature);
    assert!(s.canary.is_tripped());
}

#[test]
fn claim_hash_is_what_gets_signed() {
    let s = setup(BOUNTY);
    let claimant = Address::generate(&s.env);
    let message = ClaimMessage {
        canary: s.canary.address.clone(),
        claimant: claimant.clone(),
        domain: DOMAIN,
        network: s.env.ledger().network_id(),
    };
    let xdr: Bytes = message.to_xdr(&s.env);
    assert_eq!(
        s.canary.claim_hash(&claimant),
        s.env.crypto().sha256(&xdr).to_bytes()
    );
}

#[test]
fn reads_extend_the_ttl() {
    let s = setup(BOUNTY);
    let ttl = |s: &Setup| {
        s.env
            .as_contract(&s.canary.address, || s.env.storage().instance().get_ttl())
    };
    assert_eq!(ttl(&s), TTL_EXTEND_TO);
    let ledger = s.env.ledger().sequence();
    s.env
        .ledger()
        .set_sequence_number(ledger + 31 * DAY_IN_LEDGERS);
    s.canary.is_tripped();
    assert_eq!(ttl(&s), TTL_EXTEND_TO);
}

#[test]
fn trip_survives_archival() {
    let s = setup(BOUNTY);
    let claimant = Address::generate(&s.env);
    let signature = sign(&s, &s.key, &s.canary.address, &claimant);
    s.canary.claim(&claimant, &signature);

    let ledger = s.env.ledger().sequence();
    s.env
        .ledger()
        .set_sequence_number(ledger + TTL_EXTEND_TO + 1);
    // The test host restores archived entries like an RPC-prepared transaction.
    assert!(s.canary.is_tripped());
    assert!(s.canary.try_claim(&claimant, &signature).is_err());
}
