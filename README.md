# tripwire

stellar smart account that stops trusting its passkey once someone proves elliptic curve signatures are broken. built for Stellar Hacks: Full Orbit. testnet only.

how it works:

- there's a bounty contract (the canary) locked to a secp256r1 key that nobody has. the only way to take the bounty is to forge a signature
- your passkey can only send one token, up to a daily limit. a post-quantum key (ML-DSA-65) is the real owner of the account
- if the bounty gets claimed, every passkey watching that canary is dead, in that same tx. nothing the passkey signs can bring it back
- you can also lock the passkey yourself with the ML-DSA key, without waiting for the canary

## who its for

- mainly anyone who'll keep a lot of value in a stellar smart account for years, like custodians or issuers of tokenized funds. the account can outlive the crypto its keys use, and they need a plan that doesn't depend on someone noticing in time
- smart account kit wallets that already exist. it's the same account contract, so arming one is adding two rules and removing one, no new contract. our script only does it on a wallet it just made, and a new wallet is safer anyway (old token approvals survive, see the limits)
- other contracts. the canary is public, so anything on stellar can call `is_tripped()` and stop trusting elliptic curve keys at the same moment. only our own policy does that today

nobody uses this yet and i haven't talked to any of these people. it's who i think needs it, not a list of customers.

## whats done and whats not

done, all on testnet:

- the contracts, with attack tests, and a real canary with 1000 test xlm in it
- arming a wallet, both alarms (canary, or lock by hand), and getting the money out with the ML-DSA key
- the fire drill, in the browser with webauthn passkeys and in the terminal
- the scanner, which also reads mainnet

not done:

- nothing of ours is on mainnet, and nothing is audited
- no wallet app, and no button to arm a wallet you already have
- the browser drill was only tried in chrome on a mac: with touch id, and with chrome's virtual passkey in the tests. not on a phone, windows, safari or firefox

more in [whats mocked, and the limits](#whats-mocked-and-the-limits).

## how to run

nothing to install: **https://tripwire-drill.vercel.app** for the drill (needs a device with a passkey), [/#scan](https://tripwire-drill.vercel.app/#scan) for the scanner (needs nothing).

demo video, about 2 min, filmed with a real touch id: https://x.com/adidshaft/status/2136385836677796049

from a clone. no env variables, no keys, no accounts, the scripts get their own test money from friendbot:

| what | needs | command |
|---|---|---|
| browser demo | node 22.12+ | `cd web && npm ci && npm start` |
| terminal drill, ~2 min | node 22.12+ | `cd client && npm ci && npm run fire-drill` |
| contract tests | rustup | `cargo test` |
| build and compare with whats live | rustup, stellar cli 30.0.1, node | `scripts/check-build.sh` |
| browser test, scanner + both drills, ~3 min | node 22.12+, google chrome | `cd web && npm ci && npm run e2e` |

`npm start` is the one command for the demo, it opens http://localhost:5173. rustup gets the right rust by itself. every other command exits non-zero if something is off, and the drills print a testnet tx link for each step. they use public servers, so a run can fail because one of those is down.

here's one [full run from a fresh clone](examples/full-run/README.md), 23 dec 2026: everything passed, with the whole log and a link for all 46 txs. `scripts/full-run.sh > run.log` does the same on yours.

## in the browser

two things on there: check any address, and the fire drill.

### check an address

paste any stellar address, mainnet or testnet, and it says if forged signatures would be enough to empty it. read-only, it never signs or sends anything. every scan has its own link, like [circle's usdc issuer on mainnet](https://tripwire-drill.vercel.app/#scan/mainnet/GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN) or an [armed tripwire wallet on testnet](https://tripwire-drill.vercel.app/#scan/testnet/CBX2DAEVPCYA2FG2H7IJJZ4G5RJPK6WZQ4KD66DYXP6VXKETBUO5TN3G).

what it reads:

- **`G` accounts**: signers, weights, thresholds, balances, and what it issues. from horizon
- **`C` accounts**: only openzeppelin smart accounts (what smart account kit makes), recognised by wasm hash. all their rules, keys and policies, straight from the contract over rpc. for a tripwire wallet also the mode, limit, what's left today and the canary

what the verdicts mean:

| verdict | meaning |
|---|---|
| exposed | forged elliptic curve signatures (ed25519 or a passkey) are enough to act with no limit |
| partly protected | they're enough for something but a limit holds them back, usually a daily one. if the limit is bigger than the balance it says that right in the headline |
| protected | every way in needs a post-quantum key, or is shut for good |
| no verdict | nothing to judge, nobody can use it at all, or it can't read it. it says which, no guessing |

no score, each verdict lists the facts it's based on so you can check them. basically every normal account is exposed, that's just how stellar works today. "exposed" doesn't mean someone can do it now, no known quantum computer can.

what it can't tell:

- other smart wallets and customised ones, it says "can't read this contract"
- token approvals a wallet gave out. you can't list those on-chain
- everything a `C` address holds. it looks up xlm, usdc and tokens its rules mention. for `G` accounts, claimable balances and defi positions are not counted
- dollar values are rough and only for xlm and circle's usdc on mainnet, xlm priced from stellar's own order book. everything else is shown without a value
- anything that isn't about signatures: stolen phones, leaked keys, contract bugs
- if someone still has the post-quantum key. only a hash of it is on-chain
- it can't move your funds. from an exposed result it sends you to the drill, which is testnet practice. moving a real account is a manual transfer for now, and tripwire isn't on mainnet

same thing in the terminal: `cd client && npm ci && npm run scan -- <address> mainnet`. `npm run check-scan` runs it on 27 real addresses with known answers ([scan-examples.json](deployments/scan-examples.json)), a lot of them testnet wallets set up to trick it, like one that has the tripwire rule but whose passkey kept full access. i had claude attack the scanner too and it got a bunch wrong at first (called a dead wallet "protected", called keys forgeable that can't sign at all), those are fixed and in the list now.

on mainnet it was tried on ordinary, multisig and locked accounts, and on 35 real openzeppelin wallets. all 35 were a single passkey with no limit, so policies and mixed keys are only tested on testnet.

### the fire drill

needs a device with a passkey (touch id, windows hello, a phone...). no account, no extension, no funds. if you run it yourself use `localhost`, passkeys don't work on `127.0.0.1`. takes about 3 min and asks for your passkey 6 times. what you'll see:

1. your passkey makes a new smart wallet, with test xlm in it
2. the page makes an ML-DSA-65 key and gives it to you once, as a recovery file
3. the wallet gets armed: ML-DSA key is owner, passkey gets 100 xlm a day
4. passkey pays 60 xlm, then gets refused on-chain for 60 more
5. you set off the alarm, either trip the canary or lock the passkey by hand
6. passkey tries again and gets refused
7. you load the recovery file and the ML-DSA key moves the money to a new wallet that has no passkey

every step links to its tx, and the panel on the side is read from chain. below the drill there's the real canary with a button that redoes its key in your browser and compares it with the live contract.

every visitor gets their own drill canary. a canary only trips once so a shared one would be dead after the first person.

what's behind the page:

- **passkeys are real**, made with smart account kit, which also deploys the wallet. signing for our rules is our own code (`web/src/passkey.ts`), the kit simulates first and we need to send txs that fail
- **fees**: the page makes a throwaway key and friendbot funds it, that key pays for everything. no sponsor service. openzeppelin's relayer needs an api key, which would be public in a static page
- **the ML-DSA key** is only in the tab's memory while a step needs it, never in browser storage. reload and it's gone, you load the file again. still, for real money you'd make it on an offline machine and not on a web page
- wallet address, passkey id and the throwaway fee keys are in localStorage so a reload doesn't lose the drill

`npm run e2e` in `web` runs the scanner over those 27 addresses, then does both drills (trip and lock) in your installed chrome with a virtual passkey, on testnet. about 3 min, `-- --scan` for only the scanner. last saved run with all the txs is in [browser-drill.json](deployments/browser-drill.json).

both drills were also done once on the live site with a real passkey, a finger on touch id (25 dec, chrome on a mac). all 24 txs, 4 of them the refusals: [real-passkey-drill.json](deployments/real-passkey-drill.json).

it's a static site, `npm run build` gives you `dist/`. the hosted one is that folder on vercel, uploaded by hand, so it doesn't update on push. it has to be on https or localhost for passkeys to work.

## run the fire drill in the terminal

needs node 22.12+, no keys, no rust

```bash
cd client && npm ci && npm run fire-drill
```

takes about 2 min. it makes two fresh wallets on testnet, arms them, and runs the whole story with real txs. the ones that should fail really fail on-chain. exits non-zero if anything is off.

last saved run, all txs are in [fire-drill.json](deployments/fire-drill.json):

| step | result | tx |
|---|---|---|
| drill canary: deployed | works | [`f63cab55`](https://stellar.expert/explorer/testnet/tx/f63cab55e30b06964b98d591ff3a4aa667eb240d16b7327956ff54fae8808c4b) |
| drill canary: claimed with its published key, standing in for a forged signature | works | [`2d6df173`](https://stellar.expert/explorer/testnet/tx/2d6df173d3e102dbd5eb45dab5e81f74fa2cebc769ec9ad9f36135782254ee0f) |
| drill canary: bounty paid out | works | [`a7b0393f`](https://stellar.expert/explorer/testnet/tx/a7b0393f3b8460d2e0563389ba5ca53d35b445cc68af887ec4cb0435d6eb731d) |
| wallet 1: created with the passkey as root | works | [`19481ad5`](https://stellar.expert/explorer/testnet/tx/19481ad53adb2f62a016a188facca7e08e0f05bb91449bd9f4dd0963cd84c430) |
| wallet 1: add ML-DSA root rule | works | [`3f35468a`](https://stellar.expert/explorer/testnet/tx/3f35468a876c762a2f83ab1467874b6a456d44e2dbb310a01118998a29e3e994) |
| wallet 1: add passkey daily rule | works | [`5927ee23`](https://stellar.expert/explorer/testnet/tx/5927ee23abdf291d5b735b4623cea90610652d9a907352914755a573242e1126) |
| wallet 1: remove original passkey rule | works | [`84a3b244`](https://stellar.expert/explorer/testnet/tx/84a3b2441ef93d1c5a9e1b1f414dc1fd3b414e966c60dad2809a59ba852ff376) |
| wallet 1: passkey pays 60 XLM | works | [`a1a7e1ec`](https://stellar.expert/explorer/testnet/tx/a1a7e1ec7ca120f6974634974588cf5b3ac5be027af44a42b11a1bfc467dacde) |
| wallet 1: passkey pays another 60 XLM, over the limit | refused (4208) | [`a2d2a328`](https://stellar.expert/explorer/testnet/tx/a2d2a32833193b1d3ad9acd2ea13154c0eab79569f497a347e6b30bbbc62eebd) |
| wallet 1: passkey tries to remove the policy | refused (3002) | [`3be43dca`](https://stellar.expert/explorer/testnet/tx/3be43dca0f9dea7fa7bb05449fbfe49fc594778eea7aa90d68b315cd201e59d5) |
| wallet 1: passkey pays 10 XLM, signed before the trip | refused (4205) | [`b3fd21c0`](https://stellar.expert/explorer/testnet/tx/b3fd21c00c5c343acdbbe50341c70423baf4a64881950c4a80a4b248e8019fb3) |
| wallet 1: ML-DSA key moves everything to safety | works | [`95108847`](https://stellar.expert/explorer/testnet/tx/951088472c1821474a058871261a7961e007f775179fd49968d051cb8e6861b0) |
| wallet 2: created with the passkey as root | works | [`eb887c5d`](https://stellar.expert/explorer/testnet/tx/eb887c5d814faa23a4275c3141c2c2caa7bbe72beb3dff25c2517af117a83ae7) |
| wallet 2: add ML-DSA root rule | works | [`c8526928`](https://stellar.expert/explorer/testnet/tx/c8526928685dd052bfae942c0674c584f4e962f2a0e3fe32ee8588b190ec7e86) |
| wallet 2: add passkey daily rule | works | [`798b2e0f`](https://stellar.expert/explorer/testnet/tx/798b2e0fa05a03441b96e2d22eae3ea328280b01f94d5ffc639752768023c951) |
| wallet 2: remove original passkey rule | works | [`fff632e1`](https://stellar.expert/explorer/testnet/tx/fff632e1b29a61a62eb9233410dc0bda1ac76539b36cf57d747fc9afc4ed54cf) |
| wallet 2: passkey pays 10 XLM | works | [`a4ffef18`](https://stellar.expert/explorer/testnet/tx/a4ffef182975401152871aaab2dbeed8c32e127129fe8f49ab75a9ba6d5f84b7) |
| wallet 2: ML-DSA key locks the passkey out | works | [`afef26b9`](https://stellar.expert/explorer/testnet/tx/afef26b903debf6fdffa7462caf8560f4302e093b4d2c3226b66e7b067e03754) |
| wallet 2: passkey pays 10 XLM, signed before the lock | refused (4206) | [`960b73f7`](https://stellar.expert/explorer/testnet/tx/960b73f76a55e0296488cb06d89655f7245686766e9441867468c60b37c82a23) |
| wallet 2: ML-DSA key pays 500 XLM | works | [`9fb0b6fa`](https://stellar.expert/explorer/testnet/tx/9fb0b6fad5bffeea19a1ec161f008e4c939b8a5b5c960d7e7073deb52b64a8d4) |

error codes: 4205 canary tripped, 4206 locked, 4208 over daily limit, 3002 is the openzeppelin account saying the passkey's rule doesn't cover that call.

## whats deployed

| what | contract | deploy tx |
|---|---|---|
| canary, the real one, 1000 testnet xlm inside ([`31a1a4ee`](https://stellar.expert/explorer/testnet/tx/31a1a4ee7d2c2a10f81a2450cfa7992dafb388b1d397f532985494724423f441)) | [`CDJLCQAPNOAG7N7M33JWQOL5XXPD65MICTBGHDZHFXGHKNF2KLJYPIIJ`](https://stellar.expert/explorer/testnet/contract/CDJLCQAPNOAG7N7M33JWQOL5XXPD65MICTBGHDZHFXGHKNF2KLJYPIIJ) | [`a3f1c24c`](https://stellar.expert/explorer/testnet/tx/a3f1c24c0be5e510fcb9833785b9f0e821a25a6ba28021d9bda8c7f46702380a) |
| tripwire policy | [`CDSXJYU52BVZFFNIQ5ZZ2T6YQOIXJARKQL2P5HAFEU4Y3OHRT6WYCUG3`](https://stellar.expert/explorer/testnet/contract/CDSXJYU52BVZFFNIQ5ZZ2T6YQOIXJARKQL2P5HAFEU4Y3OHRT6WYCUG3) | [`392ac66c`](https://stellar.expert/explorer/testnet/tx/392ac66cf859e385adfa80980a1a910cf1dad6d2c7f766abdaaa4598ee3fd4b7) |
| ML-DSA verifier | [`CCXNC5A6GV7PXXAQUDTDHPTOFBOMUS2LAR2LNMLVUHINWNYB3KVOTGM2`](https://stellar.expert/explorer/testnet/contract/CCXNC5A6GV7PXXAQUDTDHPTOFBOMUS2LAR2LNMLVUHINWNYB3KVOTGM2) | [`1ce8f20b`](https://stellar.expert/explorer/testnet/tx/1ce8f20b0e90c802aec1a361be58361166309f77d24c008b17344532237fb44d) |

from the last drill: [`CDNJEAZQKK7KDLWXQEJMF7RA5Q5NWJ5GF4WDANG23EJCA26EIF26SRE7`](https://stellar.expert/explorer/testnet/contract/CDNJEAZQKK7KDLWXQEJMF7RA5Q5NWJ5GF4WDANG23EJCA26EIF26SRE7) (drill canary), [`CBA5BQ6ZE27TE2PYHAD3IQYNYY3L2NRZH7MJO56IYA2ZGRDFG5DKVIIX`](https://stellar.expert/explorer/testnet/contract/CBA5BQ6ZE27TE2PYHAD3IQYNYY3L2NRZH7MJO56IYA2ZGRDFG5DKVIIX) (wallet 1), [`CCOF7KWZCN33IX77IPGAVY22WW2TAR2J36C4O5YCATANSAEYHOPUFGXW`](https://stellar.expert/explorer/testnet/contract/CCOF7KWZCN33IX77IPGAVY22WW2TAR2J36C4O5YCATANSAEYHOPUFGXW) (wallet 2). wasm hashes are in [testnet.json](deployments/testnet.json).

check that nobody has the canary key:

```bash
cd client && npm run check-canary
```

it's `sha256(phrase + counter)` as the x coordinate, first one that lands on the curve, even y. the phrase is `Tripwire canary v1. Nobody knows the private key of this point.` and it works on the first try (counter 0). the command redoes that and compares it with the live contract.

the fire drill uses its own **drill canary**: same wasm but the key is public on purpose, and the contract's `label` says `DRILL, the key is public`. a canary only trips once, so each run deploys a new one.

## arming a wallet

`npm run arm` makes a normal passkey wallet (same account contract smart account kit uses) and arms it:

1. passkey adds the ML-DSA key as root
2. passkey adds its own small rule: one token, tripwire policy
3. ML-DSA key removes the original passkey rule
4. script reads the account back and checks only those two rules are left

till step 3 the passkey can still do everything.

## whats mocked, and the limits

- in the terminal drill the "passkey" is a secp256r1 key in software. the browser one uses real passkeys
- the browser tests use chrome's virtual authenticator, so no finger on a sensor. with a real touch id passkey it's one run per alarm, by hand, in chrome on a mac. phones, windows, safari and firefox not tried
- there's no wallet app here, the page is only the scanner and the drill
- nobody forged anything in the drill, it uses the published drill key
- **a silent attacker can spend up to the daily limit, every day, till the canary trips or you lock it.** if they can forge and ignore the bounty, the limit is all that protects you
- arm a new wallet and move funds in. if an old passkey gave someone a token `approve`, that survives arming, the trip and the lock, and there's no way to list those on-chain. an attacker who had the passkey before arming could also plant a lock that kills the passkey later (funds stay safe)
- lock and trip are permanent, no unlock. to use a passkey again you make a new wallet
- to clean up later, remove the passkey's whole rule. removing only the policy leaves the passkey with no limit (only the ML-DSA key can do that)
- someone with the passkey can block normal ML-DSA txs by burning the account's nonces. so locking has its own path with no nonce, `lock_signed`. lock first, then move funds
- bounty can't be withdrawn, only claimed
- the rest of stellar still uses ed25519 (classic accounts, issuers, validators). this only protects the smart account
- not audited. i had claude do an adversarial review and fixed what it found, that's not the same thing

## contracts

- `canary` - the bounty and the permanent tripped flag. `claim` trips it, `pay_out` sends the money, split so a payment problem can't stop the trip
- `tripwire_policy` - what the passkey is allowed to do. only `transfer`, rolling 24h limit, nothing in quantum-only mode
- `mldsa_verifier` - checks ML-DSA-65 for the openzeppelin account. registers `sha256(key)` since the account caps keys at 256 bytes
- `mldsa_spike` - day 1 test, see [SPIKE.md](SPIKE.md)

we use our own daily limit and not openzeppelin's, theirs counts ledgers and ours counts real time. you can still put theirs on the same rule, there's a test for it.

storage: every use pushes expiry out to 150 days. if something does get archived the passkey tx fails till it's restored, so it can't forget a trip or a lock. tested locally only, can't wait 150 days on testnet.

## build and test

needs rustup and stellar cli 30.0.1.

```bash
cargo test
scripts/check-build.sh
```

the second one builds the contracts, downloads the live ones and compares hashes. to only build use `stellar contract build`, plain cargo build won't work for wasm.

`integration/tests` has the attacks: over limit, `approve`, disarming, nonce burning, wrong keys and so on, against the real openzeppelin account wasm from testnet. canary ones are in `contracts/canary/src/test.rs`.

deploy your own:

```bash
stellar keys generate tripwire --network testnet --fund
(cd client && npm ci) && scripts/deploy.sh tripwire
```

## folders

- `contracts` - the contracts
- `integration` - attack tests
- `web` - the scanner page and the browser drill
- `client` - ts scripts, and the scanning, signing and arming code the page uses too
- `scripts` - deploy, compare the build with testnet, run everything from a fresh clone
- `deployments` - contract ids and saved runs
- `examples/full-run` - one whole run with its log

## license

mit, see [LICENSE](LICENSE)
