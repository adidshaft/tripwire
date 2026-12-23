#![no_std]
//! The policy on a passkey's rule in an OpenZeppelin smart account.
//!
//! Normal mode: the passkey may `transfer` one token, up to a limit per rolling
//! 24 hours. Quantum-only mode: it may do nothing. An account is in quantum-only
//! mode once its canary has tripped or its ML-DSA key has locked it. There is no
//! way back: the canary's flag never clears and there is no `unlock`.
//!
//! The key can lock in two ways. `lock` goes through the account like any other
//! call. `lock_signed` takes a signature directly, because account calls can be
//! blocked: nonces belong to the account and not to a key, so an attacker with
//! the passkey can use up the nonce of an ML-DSA call before it lands.
//!
//! `install`, `uninstall` and `lock` need the account's own authorization. The
//! passkey cannot give it, because `install` insists on a rule that is scoped to
//! the token contract. That only holds if no other rule lets the passkey act for
//! the account, which is what the arming script checks.
use soroban_sdk::{
    auth::{Context, ContractContext},
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    panic_with_error, symbol_short,
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, Symbol, TryFromVal, Vec,
};
use stellar_accounts::{
    policies::Policy,
    smart_account::{ContextRule, ContextRuleType, Signer},
};

const HOUR_IN_SECONDS: u64 = 3_600;
const WINDOW_IN_HOURS: u64 = 24;

const DAY_IN_LEDGERS: u32 = 17_280;
const TTL_THRESHOLD: u32 = 120 * DAY_IN_LEDGERS;
const TTL_EXTEND_TO: u32 = 150 * DAY_IN_LEDGERS;

const LOCK_DOMAIN: Symbol = symbol_short!("lock_v1");

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum PolicyError {
    NotInstalled = 4200,
    AlreadyInstalled = 4201,
    /// The rule is not scoped to one contract, the token.
    RuleNotScopedToToken = 4202,
    InvalidLimit = 4203,
    NoSigner = 4204,
    /// Quantum-only mode: the canary tripped.
    CanaryTripped = 4205,
    /// Quantum-only mode: the ML-DSA key locked the account.
    Locked = 4206,
    /// Anything but a plain `transfer` out of the account.
    OnlyTransferAllowed = 4207,
    OverDailyLimit = 4208,
    /// `lock_signed` with another key than the one registered.
    WrongLockKey = 4209,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TripwireParams {
    /// Any contract with `is_tripped() -> bool`.
    pub canary: Address,
    pub daily_limit: i128,
    /// The key for `lock_signed`, as it is registered in the account: key data
    /// and the verifier contract that checks it.
    pub lock_key: Bytes,
    pub lock_verifier: Address,
}

/// What `lock_signed` signs: the SHA-256 of this struct's XDR. It has no nonce
/// because locking twice changes nothing.
#[contracttype]
#[derive(Clone)]
pub struct LockMessage {
    pub domain: Symbol,
    pub network: BytesN<32>,
    pub policy: Address,
    pub smart_account: Address,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Spend {
    /// Hours since the Unix epoch.
    pub hour: u64,
    pub amount: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleState {
    pub canary: Address,
    pub daily_limit: i128,
    pub lock_key: Bytes,
    pub lock_verifier: Address,
    /// One entry per hour with spending, oldest first, 25 at most.
    pub spends: Vec<Spend>,
    pub token: Address,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Rule(Address, u32),
    /// Kept per account, so reinstalling the policy does not clear it.
    Locked(Address),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TripwireInstalled {
    #[topic]
    pub smart_account: Address,
    pub canary: Address,
    pub context_rule_id: u32,
    pub daily_limit: i128,
    pub token: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TripwireUninstalled {
    #[topic]
    pub smart_account: Address,
    pub context_rule_id: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TripwireLocked {
    #[topic]
    pub smart_account: Address,
}

#[contractclient(name = "CanaryClient")]
pub trait CanaryInterface {
    fn is_tripped(env: Env) -> bool;
}

/// The part of OpenZeppelin's `Verifier` used here.
#[contractclient(name = "LockVerifierClient")]
pub trait LockVerifierInterface {
    fn verify(env: Env, hash: Bytes, key_data: Bytes, sig_data: Bytes) -> bool;
    fn canonicalize_key(env: Env, key_data: Bytes) -> Bytes;
}

#[contract]
pub struct TripwirePolicy;

#[contractimpl]
impl TripwirePolicy {
    /// Puts the account in quantum-only mode for good.
    pub fn lock(e: &Env, smart_account: Address) {
        smart_account.require_auth();
        set_locked(e, smart_account);
    }

    /// The same as `lock`, but authorized by a signature over
    /// `lock_hash(smart_account)` instead of by the account. Anyone can submit
    /// it, and there is no nonce an attacker could use up first.
    ///
    /// Such a signature works forever, so a stored one is a kill switch.
    pub fn lock_signed(e: &Env, smart_account: Address, context_rule_id: u32, sig_data: Bytes) {
        let state = load(e, &DataKey::Rule(smart_account.clone(), context_rule_id));
        let hash = Self::lock_hash(e, smart_account.clone());
        // The verifier traps on a bad signature and returns false on a wrong key.
        if !LockVerifierClient::new(e, &state.lock_verifier).verify(
            &hash.into(),
            &state.lock_key,
            &sig_data,
        ) {
            panic_with_error!(e, PolicyError::WrongLockKey);
        }
        set_locked(e, smart_account);
    }

    /// The 32-byte digest `lock_signed` needs a signature over.
    pub fn lock_hash(e: &Env, smart_account: Address) -> BytesN<32> {
        let message = LockMessage {
            domain: LOCK_DOMAIN,
            network: e.ledger().network_id(),
            policy: e.current_contract_address(),
            smart_account,
        };
        e.crypto().sha256(&message.to_xdr(e)).to_bytes()
    }

    pub fn is_quantum_only(e: &Env, smart_account: Address, context_rule_id: u32) -> bool {
        is_locked(e, &smart_account) || {
            let state = load(e, &DataKey::Rule(smart_account, context_rule_id));
            CanaryClient::new(e, &state.canary).is_tripped()
        }
    }

    pub fn get_state(e: &Env, smart_account: Address, context_rule_id: u32) -> RuleState {
        load(e, &DataKey::Rule(smart_account, context_rule_id))
    }
}

#[contractimpl]
impl Policy for TripwirePolicy {
    type AccountParams = TripwireParams;

    fn enforce(
        e: &Env,
        context: Context,
        authenticated_signers: Vec<Signer>,
        context_rule: ContextRule,
        smart_account: Address,
    ) {
        smart_account.require_auth();
        if authenticated_signers.is_empty() {
            panic_with_error!(e, PolicyError::NoSigner);
        }
        let key = DataKey::Rule(smart_account.clone(), context_rule.id);
        let mut state = load(e, &key);

        if is_locked(e, &smart_account) {
            panic_with_error!(e, PolicyError::Locked);
        }
        // If the canary cannot be read this traps, which also stops the passkey.
        if CanaryClient::new(e, &state.canary).is_tripped() {
            panic_with_error!(e, PolicyError::CanaryTripped);
        }

        let amount = transfer_amount(e, &context, &state.token, &smart_account)
            .unwrap_or_else(|| panic_with_error!(e, PolicyError::OnlyTransferAllowed));
        state.spends = record_spend(e, &state, amount)
            .unwrap_or_else(|| panic_with_error!(e, PolicyError::OverDailyLimit));
        e.storage().persistent().set(&key, &state);
        extend_ttl(e, &key);
    }

    fn install(
        e: &Env,
        install_params: TripwireParams,
        context_rule: ContextRule,
        smart_account: Address,
    ) {
        smart_account.require_auth();
        let ContextRuleType::CallContract(token) = context_rule.context_type else {
            panic_with_error!(e, PolicyError::RuleNotScopedToToken)
        };
        let TripwireParams {
            canary,
            daily_limit,
            lock_key,
            lock_verifier,
        } = install_params;
        // A rule scoped to the account or to this policy would let the passkey
        // authorize its own removal.
        if token == smart_account || token == e.current_contract_address() {
            panic_with_error!(e, PolicyError::RuleNotScopedToToken);
        }
        if daily_limit <= 0 {
            panic_with_error!(e, PolicyError::InvalidLimit);
        }
        let key = DataKey::Rule(smart_account.clone(), context_rule.id);
        if e.storage().persistent().has(&key) {
            panic_with_error!(e, PolicyError::AlreadyInstalled);
        }
        // Traps now, rather than on the first payment, if this is no canary.
        CanaryClient::new(e, &canary).is_tripped();
        // Likewise for the lock key: traps if the verifier cannot take it.
        LockVerifierClient::new(e, &lock_verifier).canonicalize_key(&lock_key);

        let state = RuleState {
            canary: canary.clone(),
            daily_limit,
            lock_key,
            lock_verifier,
            spends: Vec::new(e),
            token: token.clone(),
        };
        e.storage().persistent().set(&key, &state);
        extend_ttl(e, &key);
        TripwireInstalled {
            smart_account,
            canary,
            context_rule_id: context_rule.id,
            daily_limit,
            token,
        }
        .publish(e);
    }

    fn uninstall(e: &Env, context_rule: ContextRule, smart_account: Address) {
        smart_account.require_auth();
        let key = DataKey::Rule(smart_account.clone(), context_rule.id);
        load(e, &key);
        e.storage().persistent().remove(&key);
        TripwireUninstalled {
            smart_account,
            context_rule_id: context_rule.id,
        }
        .publish(e);
    }
}

fn load(e: &Env, key: &DataKey) -> RuleState {
    e.storage()
        .persistent()
        .get(key)
        .unwrap_or_else(|| panic_with_error!(e, PolicyError::NotInstalled))
}

fn set_locked(e: &Env, smart_account: Address) {
    let key = DataKey::Locked(smart_account.clone());
    let already_locked = e.storage().persistent().has(&key);
    e.storage().persistent().set(&key, &true);
    extend_ttl(e, &key);
    if !already_locked {
        TripwireLocked { smart_account }.publish(e);
    }
}

fn is_locked(e: &Env, smart_account: &Address) -> bool {
    e.storage()
        .persistent()
        .has(&DataKey::Locked(smart_account.clone()))
}

/// The amount, if `context` is `token.transfer(smart_account, _, amount)`.
fn transfer_amount(
    e: &Env,
    context: &Context,
    token: &Address,
    smart_account: &Address,
) -> Option<i128> {
    let Context::Contract(ContractContext {
        contract,
        fn_name,
        args,
    }) = context
    else {
        return None;
    };
    if contract != token || *fn_name != symbol_short!("transfer") || args.len() != 3 {
        return None;
    }
    let from = Address::try_from_val(e, &args.get(0)?).ok()?;
    let amount = i128::try_from_val(e, &args.get(2)?).ok()?;
    (from == *smart_account && amount >= 0).then_some(amount)
}

/// Adds `amount` to the current hour and drops hours that left the window.
/// `None` if the total would pass the limit. A spend counts for at least 24
/// hours and at most 25, since whole hours are dropped.
fn record_spend(e: &Env, state: &RuleState, amount: i128) -> Option<Vec<Spend>> {
    let hour = e.ledger().timestamp() / HOUR_IN_SECONDS;
    let mut spends = Vec::new(e);
    let mut this_hour = amount;
    let mut total = amount;
    for spend in state.spends.iter() {
        if spend.hour + WINDOW_IN_HOURS < hour {
            continue;
        }
        total = total.checked_add(spend.amount)?;
        if spend.hour == hour {
            this_hour += spend.amount;
        } else {
            spends.push_back(spend);
        }
    }
    if total > state.daily_limit {
        return None;
    }
    spends.push_back(Spend {
        hour,
        amount: this_hour,
    });
    Some(spends)
}

fn extend_ttl(e: &Env, key: &DataKey) {
    e.storage()
        .persistent()
        .extend_ttl(key, TTL_THRESHOLD, TTL_EXTEND_TO);
    e.storage()
        .instance()
        .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
}
