#![allow(dead_code)] // each test file uses its own part of this
//! An armed smart account, using the account and passkey verifier wasm that are
//! deployed on testnet, plus software keys that sign for it.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ml_dsa::{
    signature::{Keypair as _, Signer as _},
    MlDsa65,
};
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};
use soroban_sdk::{
    auth::{Context, ContractContext},
    testutils::{Address as _, Ledger as _},
    token::StellarAssetClient,
    vec,
    xdr::{self, ToXdr, WriteXdr},
    Address, Bytes, BytesN, Env, IntoVal, Map, String, Symbol, TryFromVal, Val, Vec,
};
use stellar_accounts::{
    smart_account::{AuthDigestPreimage, AuthPayload, ContextRule, ContextRuleType, Signer},
    verifiers::webauthn::WebAuthnSigData,
};

use canary::{Canary, CanaryClient, ClaimMessage};
use mldsa_verifier::MlDsaVerifier;
use tripwire_policy::{TripwireParams, TripwirePolicy, TripwirePolicyClient};

pub const ACCOUNT_WASM: &[u8] = include_bytes!("../../wasm/account.wasm");
pub const WEBAUTHN_WASM: &[u8] = include_bytes!("../../wasm/webauthn.wasm");
pub const OZ_SPENDING_LIMIT_WASM: &[u8] = include_bytes!("../../wasm/oz_spending_limit.wasm");

pub const LIMIT: i128 = 100;
pub const DAY: u64 = 86_400;
/// The rule a Smart Account Kit wallet is born with: the passkey, for anything.
pub const ORIGINAL_RULE: u32 = 0;
pub const ROOT_RULE: u32 = 1;
pub const DAILY_RULE: u32 = 2;

pub struct MlDsaKey {
    key: ml_dsa::SigningKey<MlDsa65>,
    public_key: std::vec::Vec<u8>,
}

impl MlDsaKey {
    pub fn new(seed: u8) -> Self {
        let key = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[seed; 32].into());
        let public_key = key.verifying_key().encode().to_vec();
        Self { key, public_key }
    }
}

pub struct World {
    pub env: Env,
    pub account: Address,
    pub token: Address,
    pub canary: CanaryClient<'static>,
    pub policy: TripwirePolicyClient<'static>,
    pub passkey: Signer,
    pub mldsa: Signer,
    mldsa_key: MlDsaKey,
    passkey_key: SigningKey,
    canary_key: SigningKey,
}

/// One call to authorize: contract, function, arguments, rule ID.
pub type Call = (Address, &'static str, Vec<Val>, u32);

impl World {
    /// A wallet as Smart Account Kit creates it, not armed yet.
    pub fn unarmed() -> Self {
        let env = Env::default();
        env.ledger().set_timestamp(1_800_000_000);
        env.ledger().set_sequence_number(1_000_000);
        let token = env
            .register_stellar_asset_contract_v2(Address::generate(&env))
            .address();

        let canary_key = SigningKey::from_slice(&[5; 32]).unwrap();
        let canary_public_key = BytesN::<65>::from_array(&env, &sec1(&canary_key));
        let label = String::from_str(&env, "drill");
        let canary = env.register(Canary, (token.clone(), canary_public_key, label));

        let passkey_key = SigningKey::from_slice(&[9; 32]).unwrap();
        // Key data is the public key followed by the credential ID.
        let mut key_data = Bytes::from_array(&env, &sec1(&passkey_key));
        key_data.extend_from_array(&[1; 16]);
        let passkey = Signer::External(env.register(WEBAUTHN_WASM, ()), key_data);

        let mldsa_key = MlDsaKey::new(7);
        let key_hash: [u8; 32] = Sha256::digest(&mldsa_key.public_key).into();
        let mldsa = Signer::External(
            env.register(MlDsaVerifier, ()),
            Bytes::from_array(&env, &key_hash),
        );

        let policies = Map::<Address, Val>::new(&env);
        let account = env.register(ACCOUNT_WASM, (vec![&env, passkey.clone()], policies));
        StellarAssetClient::new(&env, &token)
            .mock_all_auths()
            .mint(&account, &1_000_000);

        Self {
            canary: CanaryClient::new(&env, &canary),
            policy: TripwirePolicyClient::new(&env, &env.register(TripwirePolicy, ())),
            env,
            account,
            token,
            passkey,
            mldsa,
            mldsa_key,
            passkey_key,
            canary_key,
        }
    }

    pub fn armed() -> Self {
        let world = Self::unarmed();
        world.add_root_rule();
        world.add_daily_rule();
        world.remove_original_rule();
        world
    }

    pub fn add_root_rule(&self) {
        let none = Map::new(&self.env);
        let id = self.add_rule(ContextRuleType::Default, "root", &self.mldsa, none);
        assert_eq!(id, ROOT_RULE);
    }

    pub fn add_daily_rule(&self) {
        let mut policies = Map::new(&self.env);
        policies.set(
            self.policy.address.clone(),
            self.params().into_val(&self.env),
        );
        let scope = ContextRuleType::CallContract(self.token.clone());
        assert_eq!(
            self.add_rule(scope, "daily", &self.passkey, policies),
            DAILY_RULE
        );
    }

    pub fn remove_original_rule(&self) {
        self.as_account::<()>("remove_context_rule", (ORIGINAL_RULE,).into_val(&self.env));
    }

    pub fn params(&self) -> TripwireParams {
        TripwireParams {
            canary: self.canary.address.clone(),
            daily_limit: LIMIT,
            lock_key: self.mldsa_parts().1,
            lock_verifier: self.mldsa_parts().0,
        }
    }

    fn mldsa_parts(&self) -> (Address, Bytes) {
        let Signer::External(verifier, key_data) = &self.mldsa else {
            unreachable!()
        };
        (verifier.clone(), key_data.clone())
    }

    pub fn add_rule(
        &self,
        scope: ContextRuleType,
        name: &str,
        signer: &Signer,
        policies: Map<Address, Val>,
    ) -> u32 {
        let e = &self.env;
        let args = (
            scope,
            String::from_str(e, name),
            None::<u32>,
            vec![e, signer.clone()],
            policies,
        );
        self.as_account::<ContextRule>("add_context_rule", args.into_val(e))
            .id
    }

    /// Runs an account function as if it had been authorized. Whether a given
    /// key can authorize it is what `authorizes` tests.
    pub fn as_account<T: TryFromVal<Env, Val>>(&self, function: &str, args: Vec<Val>) -> T {
        self.env.mock_all_auths();
        let result =
            self.env
                .invoke_contract(&self.account, &Symbol::new(&self.env, function), args);
        self.env.set_auths(&[]);
        result
    }

    pub fn lock(&self) {
        self.policy.mock_all_auths().lock(&self.account);
        self.env.set_auths(&[]);
    }

    pub fn trip(&self) {
        let e = &self.env;
        let claimant = Address::generate(e);
        let message = ClaimMessage {
            canary: self.canary.address.clone(),
            claimant: claimant.clone(),
            domain: Symbol::new(e, "trip_v1"),
            network: e.ledger().network_id(),
        };
        let xdr: std::vec::Vec<u8> = message.to_xdr(e).iter().collect();
        let signature = BytesN::from_array(e, &p256_sign(&self.canary_key, &xdr));
        self.canary.claim(&claimant, &signature);
    }

    pub fn advance(&self, seconds: u64, ledgers: u32) {
        let ledger = self.env.ledger();
        ledger.set_timestamp(ledger.timestamp() + seconds);
        ledger.set_sequence_number(ledger.sequence() + ledgers);
    }

    pub fn call(&self, contract: &Address, function: &'static str, rule: u32) -> Call {
        (contract.clone(), function, Vec::new(&self.env), rule)
    }

    pub fn transfer(&self, amount: i128, rule: u32) -> Call {
        let to = Address::generate(&self.env);
        let args = (self.account.clone(), to, amount).into_val(&self.env);
        (self.token.clone(), "transfer", args, rule)
    }

    /// Runs the account's real `__check_auth` with a real signature by `signer`.
    /// On failure returns the error code of the contract that refused, if any.
    pub fn authorizes(&self, signer: &Signer, calls: &[Call]) -> Result<(), std::string::String> {
        let key = &self.mldsa_key;
        self.authorizes_with(signer, key, calls)
    }

    pub fn authorizes_with(
        &self,
        signer: &Signer,
        mldsa_key: &MlDsaKey,
        calls: &[Call],
    ) -> Result<(), std::string::String> {
        let e = &self.env;
        let signature_payload = BytesN::from_array(e, &[3; 32]);
        let context_rule_ids = Vec::from_iter(e, calls.iter().map(|call| call.3));
        let payload = self.sign(signer, mldsa_key, &signature_payload, context_rule_ids);
        let contexts = calls.iter().map(|(contract, function, args, _)| {
            Context::Contract(ContractContext {
                contract: contract.clone(),
                fn_name: Symbol::new(e, function),
                args: args.clone(),
            })
        });
        let result = e.try_invoke_contract_check_auth::<soroban_sdk::Error>(
            &self.account,
            &signature_payload,
            payload.into_val(e),
            &Vec::from_iter(e, contexts),
        );
        result.map_err(|error| std::format!("{error:?} {}", self.diagnostics()))
    }

    /// What the account expects as its signature, signed by `signer`.
    fn sign(
        &self,
        signer: &Signer,
        mldsa_key: &MlDsaKey,
        signature_payload: &BytesN<32>,
        context_rule_ids: Vec<u32>,
    ) -> AuthPayload {
        let e = &self.env;
        let digest = AuthDigestPreimage {
            account: self.account.clone(),
            signature_payload: signature_payload.clone(),
            context_rule_ids: context_rule_ids.clone(),
        }
        .digest(e)
        .to_array();
        let sig_data = if *signer == self.passkey {
            self.webauthn_signature(&digest)
        } else {
            mldsa_sig_data(e, mldsa_key, &digest)
        };
        AuthPayload {
            signers: Map::from_array(e, [(signer.clone(), sig_data)]),
            context_rule_ids,
        }
    }

    /// A signature for `lock_signed` by `key`, or by the account's own key.
    pub fn lock_signature(&self, key: Option<&MlDsaKey>) -> Bytes {
        self.lock_signature_for(&self.account, key)
    }

    pub fn lock_signature_for(&self, account: &Address, key: Option<&MlDsaKey>) -> Bytes {
        let hash = self.policy.lock_hash(account).to_array();
        mldsa_sig_data(&self.env, key.unwrap_or(&self.mldsa_key), &hash)
    }

    /// Puts one signed authorization entry per call on the next invocation, the
    /// way a real transaction would. `children` go below the call in the tree.
    pub fn set_entries(&self, entries: &[(&Signer, &Call, &[Call], i64)]) {
        let entries: std::vec::Vec<_> = entries
            .iter()
            .map(|(signer, call, children, nonce)| self.entry(signer, call, children, *nonce))
            .collect();
        self.env.set_auths(&entries);
    }

    fn entry(
        &self,
        signer: &Signer,
        call: &Call,
        children: &[Call],
        nonce: i64,
    ) -> xdr::SorobanAuthorizationEntry {
        let e = &self.env;
        let mut root_invocation = invocation(e, call);
        let children: std::vec::Vec<_> = children.iter().map(|call| invocation(e, call)).collect();
        let rules = Vec::from_iter(e, std::iter::repeat_n(call.3, 1 + children.len()));
        root_invocation.sub_invocations = children.try_into().unwrap();

        let signature_expiration_ledger = e.ledger().sequence() + 100;
        let preimage =
            xdr::HashIdPreimage::SorobanAuthorization(xdr::HashIdPreimageSorobanAuthorization {
                network_id: xdr::Hash(e.ledger().network_id().to_array()),
                nonce,
                signature_expiration_ledger,
                invocation: root_invocation.clone(),
            });
        let preimage = preimage.to_xdr(xdr::Limits::none()).unwrap();
        let payload = BytesN::from_array(e, &Sha256::digest(preimage).into());
        let signature: Val = self
            .sign(signer, &self.mldsa_key, &payload, rules)
            .into_val(e);
        xdr::SorobanAuthorizationEntry {
            credentials: xdr::SorobanCredentials::Address(xdr::SorobanAddressCredentials {
                address: self.account.clone().into(),
                nonce,
                signature_expiration_ledger,
                signature: xdr::ScVal::try_from_val(e, &signature).unwrap(),
            }),
            root_invocation,
        }
    }

    /// The contract errors the host logged during the last call.
    fn diagnostics(&self) -> std::string::String {
        let events = self.env.host().get_diagnostic_events().unwrap();
        std::format!("{:?}", events.0)
    }

    fn webauthn_signature(&self, digest: &[u8; 32]) -> Bytes {
        let e = &self.env;
        let client_data = std::format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://tripwire.example"}}"#,
            URL_SAFE_NO_PAD.encode(digest)
        );
        let mut authenticator_data = [0; 37];
        authenticator_data[32] = 0x05; // user present, user verified
        let mut message = authenticator_data.to_vec();
        message.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
        WebAuthnSigData {
            signature: BytesN::from_array(e, &p256_sign(&self.passkey_key, &message)),
            authenticator_data: Bytes::from_array(e, &authenticator_data),
            client_data: Bytes::from_slice(e, client_data.as_bytes()),
        }
        .to_xdr(e)
    }
}

fn mldsa_sig_data(e: &Env, key: &MlDsaKey, message: &[u8]) -> Bytes {
    let mut bytes = Bytes::from_slice(e, &key.public_key);
    bytes.extend_from_slice(&key.key.sign(message).encode());
    bytes
}

fn invocation(e: &Env, (contract, function, args, _): &Call) -> xdr::SorobanAuthorizedInvocation {
    let args: std::vec::Vec<_> = args
        .iter()
        .map(|arg| xdr::ScVal::try_from_val(e, &arg).unwrap())
        .collect();
    xdr::SorobanAuthorizedInvocation {
        function: xdr::SorobanAuthorizedFunction::ContractFn(xdr::InvokeContractArgs {
            contract_address: contract.clone().into(),
            function_name: xdr::ScSymbol((*function).try_into().unwrap()),
            args: args.try_into().unwrap(),
        }),
        sub_invocations: xdr::VecM::default(),
    }
}

fn sec1(key: &SigningKey) -> [u8; 65] {
    let point = key.verifying_key().to_encoded_point(false);
    point.as_bytes().try_into().unwrap()
}

fn p256_sign(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    use p256::ecdsa::signature::Signer;
    let signature: Signature = key.sign(message);
    let signature = signature.normalize_s().unwrap_or(signature);
    signature.to_bytes().into()
}

/// Asserts that a call was refused by the contract error `code`.
#[track_caller]
pub fn refused_with(result: Result<(), std::string::String>, code: u32) {
    let error = result.expect_err("should have been refused");
    assert!(
        error.contains(&std::format!("Contract({code})"))
            || error.contains(&std::format!("#{code})")),
        "expected contract error {code}, got: {error}"
    );
}
