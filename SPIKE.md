# day 1 spike

ran this on 23 dec 2026, testnet, protocol 30.

short version:

- ml-dsa-65 signatures made in js verify on-chain, noble's default options just work
- one verify is about 3M instructions out of the 400M limit. with secp256r1 added it's 6M, so ~98% is still free
- we don't need our own account contract, a verifier + a policy on the openzeppelin account is enough

run it yourself: `cd client && npm ci && npm run spike`

## deployed

- contract: [`CAN3QGWMSM63RSOXEU43Y4WMFQMIQNAWUT3CIHCCZF2SGBY2LBSQZIJN`](https://stellar.expert/explorer/testnet/contract/CAN3QGWMSM63RSOXEU43Y4WMFQMIQNAWUT3CIHCCZF2SGBY2LBSQZIJN)
- wasm hash: `3b677bc8efb1baaede2d82ae0a248bb961cae9a7c68e7501a709b2577eac9fee`
- [upload tx](https://stellar.expert/explorer/testnet/tx/c67a79a3aa7974402af39f52fe5f3514566ef5a536c61e49b169d927a9e804dd) (0.75 xlm), [deploy tx](https://stellar.expert/explorer/testnet/tx/f35f916cf7190b53a7b3d2483036ae0355a507c8a3e87daf4200820490950da5) (0.005 xlm)

## numbers

| case | result | used | declared | tx bytes | max resource fee | fee charged | tx |
|---|---|---|---|---|---|---|---|
| ML-DSA-65, hedged (default) | verified | 3,018,479 | 3,138,569 | 5,664 | 19,213 | 13,993 | [`c9c021d8…`](https://stellar.expert/explorer/testnet/tx/c9c021d8023031c2466cefc5c36ba230ec03e893224433f1b8aae7e8a6a957e9) |
| ML-DSA-65, deterministic | verified | 3,018,479 | 3,138,569 | 5,664 | 19,213 | 13,993 | [`1838e79b…`](https://stellar.expert/explorer/testnet/tx/1838e79b89b154de7d40606c1795288ab59671ee495d68456d3e077c5a6c85a1) |
| tampered message | rejected | 3,002,495 | 3,138,569 | 5,664 | 19,213 | 13,983 | [`b262ce91…`](https://stellar.expert/explorer/testnet/tx/b262ce915dd36b46a6bc9634314c34ecd6fe11d70f6fc05737e47736970cca37) |
| tampered signature | rejected | 3,002,495 | 3,138,569 | 5,664 | 19,213 | 13,983 | [`d1dbac6a…`](https://stellar.expert/explorer/testnet/tx/d1dbac6a998452bdceb916158679e5073782211cbe371ab3a2036b3253a27f36) |
| signed with a context string | rejected | 3,002,495 | 3,138,569 | 5,664 | 19,213 | 13,983 | [`a770f20b…`](https://stellar.expert/explorer/testnet/tx/a770f20b50a0bbc4dec92c923ea312951e213226016fcfd71b9d3159e11c4144) |
| secp256r1 alone | verified | 3,314,976 | 3,446,926 | 536 | 7,614 | 2,909 | [`15793f0f…`](https://stellar.expert/explorer/testnet/tx/15793f0fb323282563cae6f8559f81c14db9abfaa7444ae3f11467529e25e6e2) |
| ML-DSA-65 + secp256r1 | verified | 6,043,059 | 6,284,132 | 5,816 | 20,522 | 15,268 | [`7390ae3c…`](https://stellar.expert/explorer/testnet/tx/7390ae3c019e4cfbad99c5790532c54d871eadf7b5a4cda13cc1274c2fa6bd0f) |

used = what the network says it burned. declared = what simulation asked for, this one counts against the limit. fees are in stroops (10M = 1 xlm), fee charged includes the 100 stroop inclusion fee. message is 32 bytes.

the rejected ones are real txs that failed on-chain. they got a valid call's resources, so they failed on the crypto check and not because they ran out of budget.

both together declare 1.57% of the instruction limit and take 4.4% of the tx size limit (5,816 of 132,096 bytes).

## what works for signing

- `@noble/post-quantum` 0.8.1, `ml_dsa65.sign(message, secretKey)`, no options. that's pure fips 204 with empty context
- hedged and deterministic both verify
- signing with a context string fails unless the contract passes the same one
- prehash (HashML-DSA) fails, the host has no function for it. only checked this one in `cargo test`, not on testnet
- in the contract it's `env.crypto().ml_dsa_65_verify(&public_key, &message, &signature, &context)`. it traps if the signature is bad, returns nothing
- for secp256r1: `@noble/curves` 2.5.2, `p256.sign(message, key, { prehash: true, lowS: true, format: "compact" })`

versions: stellar cli 30.0.1, soroban-sdk 30.0.0, js sdk 17.4.0, rust 1.94.0

## why openzeppelin and not our own account

the oz account (`stellar-accounts` 0.8.0, wasm `c514d35e…`, same one smart account kit uses) checks every call against a rule: a scope, some signers, some policies. tripwire is just two rules:

| rule | scope | signer | policies |
|---|---|---|---|
| root | `Default` (anything) | ml-dsa key | none |
| daily | `CallContract(token)` | passkey | tripwire, spending limit |

- `Policy::enforce` is a normal contract call, so it can read the canary flag and panic if it's tripped
- it also sees the call args and has storage, so the daily limit works. oz already has a `spending_limit` policy too
- passkey can't undo anything. admin functions need the account's own auth and the passkey rule only covers the token
- ml-dsa rule has no policies, so a trip can't block it

tested this with throwaway code (not in this repo) in the local test host, against the real account + webauthn wasm pulled from testnet. all 7 tests passed: daily limit, canary trip, manual lock, passkey locked out of admin stuff, arming an old wallet. account + both signatures + policy + canary came to about 9.7M instructions.

not run on testnet yet. and i only read oz's `spending_limit`, didn't test it next to ours.

things to work around:

1. account only takes signer keys up to 256 bytes, ml-dsa-65 key is 1,952. so register `sha256(key)` and send the full key with each signature
2. smart account kit makes the passkey root, and won't connect to wallets made any other way. so we arm a normal wallet: add both rules, then remove the original one with the ml-dsa key. till that last step the passkey can undo everything. good part is existing wallets can use tripwire
3. the kit can't sign with ml-dsa, our client has to build the `AuthPayload` and sign the `AuthDigestPreimage` digest
4. policy should allow only `transfer`. an `approve` signed before the trip would still work after it

own account is still the fallback, but then we write all the auth and passkey code ourselves and old wallets can't use it.

## surprises

- ml-dsa-65 is cheaper to verify than secp256r1 (3.0M vs 3.3M). it's just bigger, ~5 kb more per tx and about 5x the fee, still only 0.0014 xlm
- before the canary trips the daily limit is the only protection. someone who can forge passkey signatures and ignores the bounty can spend up to the limit every day
- smart account kit's notes say testnet uploads cost 2,500+ xlm in october. it's normal now, ~3.8 xlm simulated for an 11 kb contract. better to deploy early anyway
- `npm audit` shows a high severity axios issue, comes from the stellar js sdk. the fix it suggests is downgrading to sdk 15, so left it

## not checked yet

- signing in a browser, only did node
- a real passkey, the test built webauthn data in code
- what happens if canary or policy storage gets archived. should block the passkey but not tested
