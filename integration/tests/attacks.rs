//! Every way a stolen or forged passkey might get more than its daily limit.
//! All signatures are real and go through the deployed account's `__check_auth`.
mod common;

use common::*;
use soroban_sdk::{testutils::Address as _, vec, Address, IntoVal, Map, Val, Vec};
use stellar_accounts::{
    policies::spending_limit::SpendingLimitAccountParams, smart_account::ContextRuleType,
};
use tripwire_policy::PolicyError;

/// The account's own error for "this rule does not cover this call".
const UNVALIDATED_CONTEXT: u32 = 3002;
const KEY_REJECTED: u32 = 3003;

#[test]
fn passkey_spends_up_to_the_limit_and_no_further() {
    let w = World::armed();
    w.authorizes(&w.passkey, &[w.transfer(60, DAILY_RULE)])
        .unwrap();
    refused_with(
        w.authorizes(&w.passkey, &[w.transfer(41, DAILY_RULE)]),
        PolicyError::OverDailyLimit as u32,
    );
    w.authorizes(&w.passkey, &[w.transfer(40, DAILY_RULE)])
        .unwrap();
    refused_with(
        w.authorizes(&w.passkey, &[w.transfer(1, DAILY_RULE)]),
        PolicyError::OverDailyLimit as u32,
    );
}

#[test]
fn passkey_cannot_split_a_payment_inside_one_authorization() {
    let w = World::armed();
    let calls = [w.transfer(60, DAILY_RULE), w.transfer(60, DAILY_RULE)];
    refused_with(
        w.authorizes(&w.passkey, &calls),
        PolicyError::OverDailyLimit as u32,
    );
    // Nothing was recorded for the refused attempt.
    w.authorizes(&w.passkey, &[w.transfer(LIMIT, DAILY_RULE)])
        .unwrap();
}

#[test]
fn passkey_limit_is_a_rolling_day() {
    let w = World::armed();
    w.authorizes(&w.passkey, &[w.transfer(LIMIT, DAILY_RULE)])
        .unwrap();
    // Not reset by a calendar day, nor by any number of ledgers.
    w.advance(DAY - 1, 100_000);
    refused_with(
        w.authorizes(&w.passkey, &[w.transfer(1, DAILY_RULE)]),
        PolicyError::OverDailyLimit as u32,
    );
    w.advance(3_601, 0);
    w.authorizes(&w.passkey, &[w.transfer(LIMIT, DAILY_RULE)])
        .unwrap();
}

#[test]
fn passkey_cannot_use_odd_amounts() {
    let w = World::armed();
    refused_with(
        w.authorizes(&w.passkey, &[w.transfer(-1, DAILY_RULE)]),
        PolicyError::OnlyTransferAllowed as u32,
    );
    w.authorizes(&w.passkey, &[w.transfer(1, DAILY_RULE)])
        .unwrap();
    refused_with(
        w.authorizes(&w.passkey, &[w.transfer(i128::MAX, DAILY_RULE)]),
        PolicyError::OverDailyLimit as u32,
    );
}

#[test]
fn passkey_can_only_transfer() {
    let w = World::armed();
    let e = &w.env;
    let other = Address::generate(e);
    let approve: Vec<Val> = (w.account.clone(), other.clone(), 1_i128, 1_000_u32).into_val(e);
    let burn: Vec<Val> = (w.account.clone(), 1_i128).into_val(e);
    // Not a transfer out of this account.
    let foreign: Vec<Val> = (other.clone(), w.account.clone(), 1_i128).into_val(e);
    for (function, args) in [
        ("approve", approve),
        ("burn", burn),
        ("transfer", foreign),
        ("transfer", Vec::new(e)),
    ] {
        refused_with(
            w.authorizes(&w.passkey, &[(w.token.clone(), function, args, DAILY_RULE)]),
            PolicyError::OnlyTransferAllowed as u32,
        );
    }
    // A different token.
    let (_, function, args, rule) = w.transfer(1, DAILY_RULE);
    refused_with(
        w.authorizes(&w.passkey, &[(other, function, args, rule)]),
        UNVALIDATED_CONTEXT,
    );
}

#[test]
fn canary_trip_stops_the_passkey_for_good() {
    let w = World::armed();
    w.authorizes(&w.passkey, &[w.transfer(1, DAILY_RULE)])
        .unwrap();
    assert!(!w.policy.is_quantum_only(&w.account, &DAILY_RULE));
    w.trip();
    assert!(w.policy.is_quantum_only(&w.account, &DAILY_RULE));
    for _ in 0..3 {
        refused_with(
            w.authorizes(&w.passkey, &[w.transfer(1, DAILY_RULE)]),
            PolicyError::CanaryTripped as u32,
        );
        w.advance(2 * DAY, 40_000);
    }
    w.authorizes(&w.mldsa, &[w.transfer(500_000, ROOT_RULE)])
        .unwrap();
}

#[test]
fn manual_lock_stops_the_passkey_for_good() {
    let w = World::armed();
    refused_with(
        w.authorizes(&w.passkey, &[w.call(&w.policy.address, "lock", DAILY_RULE)]),
        UNVALIDATED_CONTEXT,
    );
    w.authorizes(&w.mldsa, &[w.call(&w.policy.address, "lock", ROOT_RULE)])
        .unwrap();
    w.lock();
    assert!(w.policy.is_quantum_only(&w.account, &DAILY_RULE));
    refused_with(
        w.authorizes(&w.passkey, &[w.transfer(1, DAILY_RULE)]),
        PolicyError::Locked as u32,
    );
    w.authorizes(&w.mldsa, &[w.transfer(500_000, ROOT_RULE)])
        .unwrap();
}

#[test]
fn reinstalling_the_policy_does_not_unlock() {
    let w = World::armed();
    w.lock();
    w.as_account::<()>("remove_context_rule", (DAILY_RULE,).into_val(&w.env));
    let mut policies = Map::new(&w.env);
    policies.set(w.policy.address.clone(), w.params().into_val(&w.env));
    let scope = ContextRuleType::CallContract(w.token.clone());
    let rule = w.add_rule(scope, "again", &w.passkey, policies);
    refused_with(
        w.authorizes(&w.passkey, &[w.transfer(1, rule)]),
        PolicyError::Locked as u32,
    );
}

#[test]
fn passkey_cannot_disarm() {
    let w = World::armed();
    let account = [
        "add_context_rule",
        "update_context_rule_name",
        "update_context_rule_valid_until",
        "remove_context_rule",
        "add_signer",
        "batch_add_signer",
        "remove_signer",
        "add_policy",
        "remove_policy",
        "upgrade",
        "execute",
    ]
    .map(|function| (&w.account, function));
    let policy = ["install", "uninstall", "lock"].map(|function| (&w.policy.address, function));

    for (contract, function) in account.into_iter().chain(policy) {
        for rule in [ROOT_RULE, DAILY_RULE] {
            refused_with(
                w.authorizes(&w.passkey, &[w.call(contract, function, rule)]),
                UNVALIDATED_CONTEXT,
            );
            // Hidden behind a payment that is allowed.
            let calls = [w.transfer(1, DAILY_RULE), w.call(contract, function, rule)];
            refused_with(w.authorizes(&w.passkey, &calls), UNVALIDATED_CONTEXT);
        }
        assert!(w
            .authorizes(&w.passkey, &[w.call(contract, function, ORIGINAL_RULE)])
            .is_err());
        w.authorizes(&w.mldsa, &[w.call(contract, function, ROOT_RULE)])
            .unwrap();
    }
}

#[test]
fn passkey_is_root_until_the_last_arming_step() {
    let w = World::unarmed();
    let disarm = |w: &World| {
        let call = w.call(&w.account, "remove_context_rule", ORIGINAL_RULE);
        w.authorizes(&w.passkey, &[call])
    };
    w.add_root_rule();
    w.add_daily_rule();
    disarm(&w).unwrap();
    w.remove_original_rule();
    disarm(&w).unwrap_err();
    assert_eq!(
        w.as_account::<u32>("get_context_rules_count", Vec::new(&w.env)),
        2
    );
}

#[test]
fn wrong_mldsa_key_is_refused() {
    let w = World::armed();
    // A valid signature by a key whose hash is not the registered one.
    let attacker = MlDsaKey::new(8);
    refused_with(
        w.authorizes_with(&w.mldsa, &attacker, &[w.transfer(1, ROOT_RULE)]),
        KEY_REJECTED,
    );
}

#[test]
fn policy_refuses_unsafe_rules() {
    let w = World::unarmed();
    w.add_root_rule();
    let e = &w.env;
    let try_add = |scope: ContextRuleType, params: tripwire_policy::TripwireParams| {
        let mut policies = Map::<Address, Val>::new(e);
        policies.set(w.policy.address.clone(), params.into_val(e));
        e.mock_all_auths();
        let args: Vec<Val> = (
            scope,
            soroban_sdk::String::from_str(e, "bad"),
            None::<u32>,
            vec![e, w.passkey.clone()],
            policies,
        )
            .into_val(e);
        let function = soroban_sdk::Symbol::new(e, "add_context_rule");
        let ok = e
            .try_invoke_contract::<Val, soroban_sdk::Error>(&w.account, &function, args)
            .is_ok();
        e.set_auths(&[]);
        ok
    };
    let token = || ContextRuleType::CallContract(w.token.clone());

    assert!(!try_add(ContextRuleType::Default, w.params()));
    assert!(!try_add(
        ContextRuleType::CallContract(w.account.clone()),
        w.params()
    ));
    assert!(!try_add(
        ContextRuleType::CallContract(w.policy.address.clone()),
        w.params()
    ));
    for daily_limit in [0, -1] {
        assert!(!try_add(
            token(),
            tripwire_policy::TripwireParams {
                daily_limit,
                ..w.params()
            }
        ));
    }
    // Not a canary.
    let canary = w.token.clone();
    assert!(!try_add(
        token(),
        tripwire_policy::TripwireParams {
            canary,
            ..w.params()
        }
    ));
    assert!(try_add(token(), w.params()));
}

#[test]
fn works_beside_the_openzeppelin_spending_limit() {
    let w = World::armed();
    let e = &w.env;
    let oz = e.register(OZ_SPENDING_LIMIT_WASM, ());
    let params = SpendingLimitAccountParams {
        spending_limit: 50,
        period_ledgers: 17_280,
    };
    let args = (DAILY_RULE, oz, params).into_val(e);
    w.as_account::<u32>("add_policy", args);

    // Both apply: the lower limit wins, and a trip still stops everything.
    w.authorizes(&w.passkey, &[w.transfer(50, DAILY_RULE)])
        .unwrap();
    refused_with(w.authorizes(&w.passkey, &[w.transfer(1, DAILY_RULE)]), 3221);
    w.trip();
    refused_with(
        w.authorizes(&w.passkey, &[w.transfer(1, DAILY_RULE)]),
        PolicyError::CanaryTripped as u32,
    );
}

/// Long after every TTL has run out, archived state is still there.
#[test]
fn archival_does_not_bring_the_passkey_back() {
    let far = 170 * 17_280;
    for lock in [true, false] {
        let w = World::armed();
        w.authorizes(&w.passkey, &[w.transfer(LIMIT, DAILY_RULE)])
            .unwrap();
        // Time stands still, so only archival could reset the limit.
        w.advance(0, far);
        refused_with(
            w.authorizes(&w.passkey, &[w.transfer(1, DAILY_RULE)]),
            PolicyError::OverDailyLimit as u32,
        );
        let expected = if lock {
            w.lock();
            PolicyError::Locked
        } else {
            w.trip();
            PolicyError::CanaryTripped
        };
        w.advance(170 * DAY, far);
        refused_with(
            w.authorizes(&w.passkey, &[w.transfer(1, DAILY_RULE)]),
            expected as u32,
        );
        w.authorizes(&w.mldsa, &[w.transfer(1, ROOT_RULE)]).unwrap();
    }
}
