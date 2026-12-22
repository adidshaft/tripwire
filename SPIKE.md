# Day 1 spike: ML-DSA-65 on Stellar testnet

Run on 23 December 2026 against testnet, Protocol 30.

**Results**

- JavaScript ML-DSA-65 signatures verify on-chain with `@noble/post-quantum`'s default options. No Rust signer is needed.
- One ML-DSA-65 verification uses 3.0M of the 400M instructions a transaction may use. With a secp256r1 verification added it is 6.0M, so about 98% is left.
- Tripwire can be a verifier plus a policy on the OpenZeppelin smart account. It does not need its own account contract.

Reproduce with `cd client && npm ci && npm run spike`.

## Deployment

| | |
|---|---|
| Contract | [`CAN3QGWMSM63RSOXEU43Y4WMFQMIQNAWUT3CIHCCZF2SGBY2LBSQZIJN`](https://stellar.expert/explorer/testnet/contract/CAN3QGWMSM63RSOXEU43Y4WMFQMIQNAWUT3CIHCCZF2SGBY2LBSQZIJN) |
| Wasm hash | `3b677bc8efb1baaede2d82ae0a248bb961cae9a7c68e7501a709b2577eac9fee` |
| Upload tx | [`c67a79a3…`](https://stellar.expert/explorer/testnet/tx/c67a79a3aa7974402af39f52fe5f3514566ef5a536c61e49b169d927a9e804dd) (0.75 XLM) |
| Deploy tx | [`f35f916c…`](https://stellar.expert/explorer/testnet/tx/f35f916cf7190b53a7b3d2483036ae0355a507c8a3e87daf4200820490950da5) (0.005 XLM) |

## On-chain results

| Case | Outcome | Used | Declared | Tx bytes | Max resource fee | Fee charged | Tx |
|---|---|---|---|---|---|---|---|
| ML-DSA-65, hedged (default) | verified | 3,018,479 | 3,138,569 | 5,664 | 19,213 | 13,993 | [`c9c021d8…`](https://stellar.expert/explorer/testnet/tx/c9c021d8023031c2466cefc5c36ba230ec03e893224433f1b8aae7e8a6a957e9) |
| ML-DSA-65, deterministic | verified | 3,018,479 | 3,138,569 | 5,664 | 19,213 | 13,993 | [`1838e79b…`](https://stellar.expert/explorer/testnet/tx/1838e79b89b154de7d40606c1795288ab59671ee495d68456d3e077c5a6c85a1) |
| tampered message | rejected | 3,002,495 | 3,138,569 | 5,664 | 19,213 | 13,983 | [`b262ce91…`](https://stellar.expert/explorer/testnet/tx/b262ce915dd36b46a6bc9634314c34ecd6fe11d70f6fc05737e47736970cca37) |
| tampered signature | rejected | 3,002,495 | 3,138,569 | 5,664 | 19,213 | 13,983 | [`d1dbac6a…`](https://stellar.expert/explorer/testnet/tx/d1dbac6a998452bdceb916158679e5073782211cbe371ab3a2036b3253a27f36) |
| signed with a context string | rejected | 3,002,495 | 3,138,569 | 5,664 | 19,213 | 13,983 | [`a770f20b…`](https://stellar.expert/explorer/testnet/tx/a770f20b50a0bbc4dec92c923ea312951e213226016fcfd71b9d3159e11c4144) |
| secp256r1 alone | verified | 3,314,976 | 3,446,926 | 536 | 7,614 | 2,909 | [`15793f0f…`](https://stellar.expert/explorer/testnet/tx/15793f0fb323282563cae6f8559f81c14db9abfaa7444ae3f11467529e25e6e2) |
| ML-DSA-65 + secp256r1 | verified | 6,043,059 | 6,284,132 | 5,816 | 20,522 | 15,268 | [`7390ae3c…`](https://stellar.expert/explorer/testnet/tx/7390ae3c019e4cfbad99c5790532c54d871eadf7b5a4cda13cc1274c2fa6bd0f) |

- *Used* is the network's own `cpu_insn` metric for the transaction. *Declared* is what simulation asked for, and is what counts against the limit.
- *Max resource fee* is the simulated maximum. *Fee charged* is the final total, including the 100-stroop inclusion fee. 10,000,000 stroops = 1 XLM.
- The message is 32 bytes, the size a custom account signs.
- Rejected calls were submitted with a valid call's resources. Each failed with a `crypto invalid_input` error from the host, not for lack of resources.

Headroom under the 400M limit, by declared instructions:

| | Declared | Share | Left |
|---|---|---|---|
| ML-DSA-65 | 3,138,569 | 0.78% | 396.9M |
| ML-DSA-65 + secp256r1 | 6,284,132 | 1.57% | 393.7M |

Size is the scarcer resource, but still not a problem: 5,816 of 132,096 bytes (4.4%) for both.

## Library and signing options that work

- `@noble/post-quantum` 0.8.1: `ml_dsa65.sign(message, secretKey)`, with no options.
- That is the pure FIPS 204 variant with an empty context, which is what the contract checks. Hedged (the default) and deterministic (`extraEntropy: false`) signatures both verify.
- A signature made with a context string is rejected unless the contract passes the same context. One made with `ml_dsa65.prehash(...)` (HashML-DSA) is rejected, and the host has no function for that variant. The context case was checked on testnet; pre-hash only in `cargo test`.
- Contract side: `env.crypto().ml_dsa_65_verify(&BytesN<1952>, &Bytes, &BytesN<3309>, &Bytes)`, being public key, message, signature, context. It traps on failure and returns nothing.
- secp256r1 with `@noble/curves` 2.5.2: `p256.sign(message, key, { prehash: true, lowS: true, format: "compact" })`.

Versions: Stellar CLI 30.0.1, soroban-sdk 30.0.0, `@stellar/stellar-sdk` 17.4.0, Rust 1.94.0. The first three are the Protocol 30 mainnet versions Stellar lists. 30.1.0 of the CLI and SDK and 17.5.0 of the JavaScript SDK exist but were not used.

## Decision: plug into the OpenZeppelin account

Build two contracts for the `stellar-accounts` 0.8.0 smart account: an ML-DSA verifier (trait `Verifier`) and a tripwire policy (trait `Policy`). Use the account wasm that Smart Account Kit already uses (`c514d35e…`), unmodified.

The account authorizes each call against a *context rule*: a scope, some signers and some policies. Tripwire is two rules:

| Rule | Scope | Signer | Policies |
|---|---|---|---|
| root | `Default` (any call) | ML-DSA key | none |
| daily | `CallContract(token)` | passkey | tripwire, spending limit |

How each requirement is met:

- **Read the canary.** `Policy::enforce` is an ordinary contract call made during `__check_auth`, so it can call the canary's flag getter and panic if it is set.
- **Daily limit.** `enforce` receives the call and its arguments and can keep state. OpenZeppelin's `spending_limit` policy already does a rolling window and can sit beside ours on the same rule.
- **Irreversible by the passkey.** Every admin function (`add_signer`, `remove_policy`, `upgrade`, `execute` and so on) needs the account's own authorization. The passkey's rule only covers the token contract, so it can never give it. The same goes for the policy's `install`, `uninstall` and manual lock.
- **ML-DSA still works after a trip.** Its rule has no policies, so nothing in the canary or policy can block it.

### How this was checked

A throwaway probe, not in this repo, ran a stub verifier, policy and canary in the local Soroban test host. It used the real account and WebAuthn verifier wasm fetched from testnet, with real ML-DSA and passkey-format signatures passed to `__check_auth`. All 7 tests passed:

- The daily limit holds and resets the next day.
- After a canary trip or a manual lock, the passkey is refused and the ML-DSA key still works.
- The passkey is refused on 10 account admin functions, 3 policy functions and the token's `approve`; the ML-DSA key is accepted on all 13 admin and policy functions.
- A check with both signers, through account, verifiers, policy and canary, costs about 9.7M instructions.

It has **not** been run on testnet, and OpenZeppelin's own `spending_limit` was read but not tested beside our policy.

### What the design has to work around

1. **The public key is too big to register.** The account caps signer key data at 256 bytes (`MAX_EXTERNAL_KEY_SIZE`); an ML-DSA-65 key is 1,952. The real account wasm rejects it with `KeyDataTooLarge`. Register `sha256(public key)` instead and send the full key with each signature; the verifier checks the hash first. This works in the probe.
2. **Smart Account Kit makes the passkey root.** `createWallet` always puts the passkey alone on a `Default` rule, and `connectWallet` refuses wallets that were not created that way. So "arm" a normal kit wallet: add the root and daily rules, then remove the original rule, signed by the ML-DSA key. Until that last step the passkey can undo everything. This sequence works in the probe, and means existing wallets can adopt Tripwire.
3. **The kit cannot sign with ML-DSA.** Its signing code handles passkeys, wallets and Ed25519 only. Our client must build the ML-DSA `AuthPayload` itself. The signed message is the account's `AuthDigestPreimage` digest, not the raw payload.
4. **The policy must allow only `transfer`.** An `approve` signed before a trip would keep working after it.

A standalone account would avoid points 1 to 3, but we would have to write and defend our own `__check_auth`, passkey parsing and admin logic, and existing wallets could not use it. Keep it as the fallback.

## Surprises and changes to the plan

- ML-DSA-65 is slightly *cheaper* to verify than secp256r1 (3.0M against 3.3M instructions). Its cost is bytes: about 5 KB more per transaction, and about five times the fee, still only 0.0014 XLM.
- The account contract drops out of the plan. The work moves to the verifier, the policy, the arming flow and ML-DSA signing in the client.
- The daily limit is the only protection before the canary trips. An attacker who can forge passkey signatures and ignores the bounty can still spend up to the limit each day.
- Smart Account Kit's notes record testnet upload fees above 2,500 XLM per contract in October 2026. Today they are normal: 0.75 XLM paid here, and about 3.8 XLM simulated for an 11 KB contract. Deploy early in case that returns.
- `npm audit` reports a high-severity advisory in `axios`, which comes with the official Stellar JavaScript SDK. The offered fix is a downgrade to SDK 15, so it was left alone.

## Not done or not verified

- No browser run. Signing was tested in Node only.
- No real passkey. The probe built WebAuthn data in code.
- What happens if the canary's or policy's storage is archived was not tested. It should fail closed for the passkey.
