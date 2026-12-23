//! Attacks that depend on nonces, call trees or token state, so whole signed
//! authorization entries go through the host here and tokens really move. Some
//! of these came out of an adversarial review of the contracts.
mod common;

use common::*;
use soroban_sdk::{
    contract, contractimpl, testutils::Address as _, token::TokenClient, Address, Env, IntoVal,
    Symbol, Val, Vec,
};
use tripwire_policy::PolicyError;

/// A contract written by the attacker.
#[contract]
pub struct Attacker;

#[contractimpl]
impl Attacker {
    pub fn pay_and_revert(e: Env, token: Address, from: Address, to: Address, amount: i128) {
        TokenClient::new(&e, &token).transfer(&from, &to, &amount);
        panic!("revert");
    }

    /// Makes `reverts` payments that are rolled back, then tries `attempts`
    /// more. Returns how many of those went through.
    pub fn pay(
        e: Env,
        helper: Address,
        token: Address,
        payment: (Address, Address, i128),
        reverts: u32,
        attempts: u32,
    ) -> u32 {
        let (from, to, amount) = payment;
        for _ in 0..reverts {
            let result =
                AttackerClient::new(&e, &helper).try_pay_and_revert(&token, &from, &to, &amount);
            assert!(result.is_err());
        }
        let token = TokenClient::new(&e, &token);
        (0..attempts)
            .filter(|_| token.try_transfer(&from, &to, &amount).is_ok())
            .count() as u32
    }

    pub fn try_call(e: Env, contract: Address, function: Symbol, args: Vec<Val>) -> bool {
        e.try_invoke_contract::<Val, soroban_sdk::Error>(&contract, &function, args)
            .is_ok()
    }
}

fn pay(w: &World, to: &Address, amount: i128, rule: u32) -> Call {
    let args = (w.account.clone(), to.clone(), amount).into_val(&w.env);
    (w.token.clone(), "transfer", args, rule)
}

fn lock_call(w: &World) -> Call {
    let args = (w.account.clone(),).into_val(&w.env);
    (w.policy.address.clone(), "lock", args, ROOT_RULE)
}

fn spent(w: &World) -> i128 {
    let state = w.policy.get_state(&w.account, &DAILY_RULE);
    state.spends.iter().map(|spend| spend.amount).sum()
}

/// Nonces belong to the account and not to a key, so the passkey can use up the
/// nonce of an ML-DSA call it sees coming. `lock_signed` is the way out.
#[test]
fn passkey_can_block_lock_but_not_lock_signed() {
    let w = World::armed();
    let token = TokenClient::new(&w.env, &w.token);
    let to = Address::generate(&w.env);
    for nonce in 1..4 {
        // A payment of nothing works even with the limit used up.
        w.set_entries(&[(&w.passkey, &pay(&w, &to, 0, DAILY_RULE), &[], nonce)]);
        token.transfer(&w.account, &to, &0);
        w.set_entries(&[(&w.mldsa, &lock_call(&w), &[], nonce)]);
        assert!(w.policy.try_lock(&w.account).is_err());
    }
    assert!(!w.policy.is_quantum_only(&w.account, &DAILY_RULE));

    w.env.set_auths(&[]); // no account authorization at all
    let signature = w.lock_signature(None);
    w.policy.lock_signed(&w.account, &DAILY_RULE, &signature);
    assert!(w.policy.is_quantum_only(&w.account, &DAILY_RULE));

    // The passkey cannot use up nonces any more, so the ML-DSA key gets through.
    w.set_entries(&[(&w.passkey, &pay(&w, &to, 0, DAILY_RULE), &[], 9)]);
    assert!(token.try_transfer(&w.account, &to, &0).is_err());
    w.set_entries(&[(&w.mldsa, &pay(&w, &to, 5_000, ROOT_RULE), &[], 9)]);
    token.transfer(&w.account, &to, &5_000);

    // Sending the lock again is harmless.
    w.env.set_auths(&[]);
    w.policy.lock_signed(&w.account, &DAILY_RULE, &signature);
}

#[test]
fn lock_signed_takes_only_the_right_signature() {
    let w = World::armed();
    refused_with(
        w.policy
            .try_lock_signed(
                &w.account,
                &DAILY_RULE,
                &w.lock_signature(Some(&MlDsaKey::new(8))),
            )
            .map(|_| ())
            .map_err(|error| std::format!("{error:?}")),
        PolicyError::WrongLockKey as u32,
    );
    let mut tampered = w.lock_signature(None);
    tampered.set(3_000, tampered.get(3_000).unwrap() ^ 1);
    let for_another_account = w.lock_signature_for(&Address::generate(&w.env), None);
    for signature in [
        tampered,
        for_another_account,
        soroban_sdk::Bytes::new(&w.env),
    ] {
        assert!(w
            .policy
            .try_lock_signed(&w.account, &DAILY_RULE, &signature)
            .is_err());
    }
    assert!(!w.policy.is_quantum_only(&w.account, &DAILY_RULE));
}

/// Rolling a payment back must not free up limit or make a signature reusable.
#[test]
fn reverted_payments_do_not_stretch_the_limit() {
    for (amount, entries, reverts, attempts) in [(60, 1, 1, 3), (60, 3, 2, 4), (40, 4, 1, 6)] {
        let w = World::armed();
        let e = &w.env;
        e.cost_estimate().budget().reset_unlimited();
        let to = Address::generate(e);
        let attacker = AttackerClient::new(e, &e.register(Attacker, ()));
        let helper = e.register(Attacker, ());
        let payment = (w.account.clone(), to.clone(), amount);
        let call = pay(&w, &to, amount, DAILY_RULE);
        let signed: std::vec::Vec<(_, _, &[Call], i64)> = (1..=entries)
            .map(|nonce| (&w.passkey, &call, &[][..], nonce))
            .collect();

        w.set_entries(&signed);
        let paid = attacker.pay(&helper, &w.token, &payment, &reverts, &attempts);
        assert_eq!(paid as i128, (LIMIT / amount).min(entries as i128));
        let received = TokenClient::new(e, &w.token).balance(&to);
        assert_eq!((received, spent(&w)), (paid as i128 * amount, received));

        // In a new window, a used signature is still used.
        w.advance(2 * DAY, 0);
        w.set_entries(&signed[..1]);
        assert_eq!(attacker.pay(&helper, &w.token, &payment, &0, &1), 0);
    }
}

#[test]
fn approve_cannot_hide_below_a_payment() {
    let w = World::armed();
    let to = Address::generate(&w.env);
    let until = w.env.ledger().sequence() + 50;
    let args = (w.account.clone(), to.clone(), 1_000_i128, until).into_val(&w.env);
    let approve = (w.token.clone(), "approve", args, DAILY_RULE);
    w.set_entries(&[(&w.passkey, &pay(&w, &to, 1, DAILY_RULE), &[approve], 1)]);
    let token = TokenClient::new(&w.env, &w.token);
    assert!(token.try_transfer(&w.account, &to, &1).is_err());
}

#[test]
fn attacker_contract_cannot_call_the_policy_for_the_account() {
    let w = World::armed();
    let e = &w.env;
    let attacker = AttackerClient::new(e, &e.register(Attacker, ()));
    let rule: Val = w.as_account("get_context_rule", (DAILY_RULE,).into_val(e));
    let mut params = w.params();
    params.daily_limit = i128::MAX;
    let before = w.policy.get_state(&w.account, &DAILY_RULE);

    let calls: [(&str, Vec<Val>); 3] = [
        ("lock", (w.account.clone(),).into_val(e)),
        ("uninstall", (rule, w.account.clone()).into_val(e)),
        ("install", (params, rule, w.account.clone()).into_val(e)),
    ];
    for (function, args) in calls {
        for rule in [ROOT_RULE, DAILY_RULE] {
            let call = (w.policy.address.clone(), function, args.clone(), rule);
            w.set_entries(&[(&w.passkey, &call, &[], 1)]);
            assert!(!attacker.try_call(&w.policy.address, &Symbol::new(e, function), &args));
        }
    }
    e.set_auths(&[]);
    assert_eq!(before, w.policy.get_state(&w.account, &DAILY_RULE));
    assert!(!w.policy.is_quantum_only(&w.account, &DAILY_RULE));
}

/// KNOWN LIMIT, in the README: the token itself honors an allowance given
/// before arming, and neither the account nor the policy is asked.
#[test]
fn known_limit_allowance_from_before_arming_survives() {
    let w = World::unarmed();
    let e = &w.env;
    let token = TokenClient::new(e, &w.token);
    let thief = Address::generate(e);
    let until = e.ledger().sequence() + 1_000_000;
    let args = (w.account.clone(), thief.clone(), 1_000_i128, until).into_val(e);
    let approve = (w.token.clone(), "approve", args, ORIGINAL_RULE);
    w.set_entries(&[(&w.passkey, &approve, &[], 1)]);
    token.approve(&w.account, &thief, &1_000, &until);

    w.add_root_rule();
    w.add_daily_rule();
    w.remove_original_rule();
    w.lock();
    e.mock_all_auths(); // the thief's own
    token.transfer_from(&thief, &w.account, &thief, &1_000);
    assert_eq!(token.balance(&thief), 1_000);
}

/// KNOWN LIMIT, in the README: taking only the policy off the passkey's rule,
/// which needs the ML-DSA key, leaves the passkey with no limit on the token.
#[test]
fn known_limit_removing_only_the_policy_frees_the_passkey() {
    let w = World::armed();
    let e = &w.env;
    w.lock();
    let policy = (w.policy.address.clone(),).into_val(e);
    let id: u32 = w.as_account("get_policy_id", policy);
    w.as_account::<()>("remove_policy", (DAILY_RULE, id).into_val(e));
    w.authorizes(&w.passkey, &[w.transfer(900_000, DAILY_RULE)])
        .unwrap();
}
