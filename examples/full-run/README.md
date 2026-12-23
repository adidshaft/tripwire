# one full run, from a fresh clone

23 dec 2026, 18:41 to 18:48 utc. commit [`864bcfa`](https://github.com/adidshaft/tripwire/commit/864bcfab04e5400b029c2f4013f2f94781933e41), cloned from github into an empty temp folder. made with [scripts/full-run.sh](../../scripts/full-run.sh), first try, nothing failed so there's no earlier attempt to show.

everything it printed is in [run.log](run.log), with utc times. one thing changed in there: my home folder path is replaced with `~`, 4 times.

| step | result | time |
|---|---|---|
| fresh clone | passed | 1s |
| `cargo test` | 45 tests passed, 0 failed | 35s |
| `scripts/check-build.sh` | all 4 contracts built here have the same hash as the live ones | 27s |
| `npm run check-canary` | key matches its phrase, not tripped, 1000 test xlm | 2s |
| `npm run fire-drill` | 20 txs, every one did what it should | 79s |
| `npm run check-scan` | right on 27 of 27 addresses | 59s |
| `npm run e2e -- https://tripwire-drill.vercel.app` | scanner right on 27, both drills passed, 26 txs | 154s |

installs and typechecks passed too. the mac already had npm and cargo downloads cached, so a first run on a new machine takes longer.

on: macos arm64, node 26.15.1, npm 11.21.3, rust 1.94.0, stellar cli 30.0.1, chrome 160. not tried on linux or windows, so i don't know if the wasm hashes come out the same there.

the passkey is a software key in the terminal drill and chrome's virtual authenticator in the browser one. nobody forged a signature, the drill canary's key is public.

## terminal drill

| step | result | tx |
|---|---|---|
| drill canary: deployed | succeeded | [`638eb427`](https://stellar.expert/explorer/testnet/tx/638eb427a3ae5a349e43cfe4a7294a7005e87f7729e938a212f2565c2872d2e9) |
| wallet 2: created with the passkey as root | succeeded | [`93f2a4c0`](https://stellar.expert/explorer/testnet/tx/93f2a4c058ab69a2eb21611e96d533a8f9630ac77fd9ce7032ddced5a4400498) |
| wallet 1: created with the passkey as root | succeeded | [`b3ca5b9c`](https://stellar.expert/explorer/testnet/tx/b3ca5b9ce35ea95e8545ca412257c2474421d5ca25ebb6653abb0a4d9d4a9cfc) |
| wallet 2: add ML-DSA root rule | succeeded | [`0271e1c4`](https://stellar.expert/explorer/testnet/tx/0271e1c4fbe14fd7c3f276929b547f476c2217472faef4ac86227ef686dfc1e6) |
| wallet 2: add passkey daily rule | succeeded | [`cd43635a`](https://stellar.expert/explorer/testnet/tx/cd43635a651344c87d00c08bb8be10e7b5d134e48038302c23bdc65476a98f90) |
| wallet 2: remove original passkey rule | succeeded | [`efad4b43`](https://stellar.expert/explorer/testnet/tx/efad4b43fc231b4a1a17b52a4d1978bf4e87a50ca6f247aa09c17082ce2ec4d9) |
| wallet 2: passkey pays 10 XLM | succeeded | [`953f8fe8`](https://stellar.expert/explorer/testnet/tx/953f8fe82a09ff5b56a10ab2b12543912721c922d2fca29ce3feb9dff69cad41) |
| wallet 2: ML-DSA key locks the passkey out | succeeded | [`d70f7121`](https://stellar.expert/explorer/testnet/tx/d70f7121671fac88af1c36e776810c977d754449cf387c4c888a7220590e2007) |
| wallet 1: add ML-DSA root rule | succeeded | [`cc459abf`](https://stellar.expert/explorer/testnet/tx/cc459abf1c2bb9e7a5d727b17d68ffd61b2072c66e3ee73865b4012ce565d8ac) |
| wallet 1: add passkey daily rule | succeeded | [`69a3b890`](https://stellar.expert/explorer/testnet/tx/69a3b890517b4933bc56edff358aecd1e49f2ac57692c161021c1c15fe351104) |
| wallet 1: remove original passkey rule | succeeded | [`24678978`](https://stellar.expert/explorer/testnet/tx/2467897852ff9576c56cccc9aebfd5b61080e69589dbca7f379356215d4e0e3f) |
| wallet 2: passkey pays 10 XLM, signed before the lock | refused, contract error 4206 | [`762c5612`](https://stellar.expert/explorer/testnet/tx/762c561213a7a21b0728d4511aa410ebb991837998fe86ce2105b61dcdfc7e49) |
| wallet 1: passkey pays 60 XLM | succeeded | [`cf4431c3`](https://stellar.expert/explorer/testnet/tx/cf4431c36e3f8fe75091632f9c81b98077640536cb83822ee3850511450ec05e) |
| wallet 2: ML-DSA key pays 500 XLM | succeeded | [`fce8951f`](https://stellar.expert/explorer/testnet/tx/fce8951fb24e4c7861bba1e055c5d46b871e890f41710078c6114a6f9a0e3574) |
| wallet 1: passkey pays another 60 XLM, over the limit | refused, contract error 4208 | [`589e4004`](https://stellar.expert/explorer/testnet/tx/589e4004a5ae6f20dcee810c78509be69afb2c412c4e140c3f17f81cc110824a) |
| wallet 1: passkey tries to remove the policy | refused, contract error 3002 | [`7a378de7`](https://stellar.expert/explorer/testnet/tx/7a378de7fbe5945ec9ccd90c6a8377b901f86e1c7f42eb8236c669fa970e7b30) |
| drill canary: claimed with its published key, standing in for a forged signature | succeeded | [`7ae4049a`](https://stellar.expert/explorer/testnet/tx/7ae4049a656ba6740c369d0a2c31da0ee5289326e4a5e0037a15e284db035db6) |
| drill canary: bounty paid out | succeeded | [`4d916c79`](https://stellar.expert/explorer/testnet/tx/4d916c797e4dd6dd052aed1b0f3b95997570e3dc8506e3d7b8b9d8bee2ad60db) |
| wallet 1: passkey pays 10 XLM, signed before the trip | refused, contract error 4205 | [`53f83368`](https://stellar.expert/explorer/testnet/tx/53f8336815d72cdb143d4cc7bc93c988db54daefc08fede539401a7e1374756e) |
| wallet 1: ML-DSA key moves everything to safety | succeeded | [`e0d2bb3c`](https://stellar.expert/explorer/testnet/tx/e0d2bb3c8e3f36205751387dbd1b9a77f6fd6cc6aeb8b3f3887da2bef1616936) |

## browser drill on the live site, canary route

| step | result | tx |
|---|---|---|
| Drill canary deployed | Went through | [`d97a282f`](https://stellar.expert/explorer/testnet/tx/d97a282f39a3a752de4dd98e86fbf9dbca3598b2dc88756f67466eb84ff5851a) |
| Wallet created with your passkey | Went through | [`e0742926`](https://stellar.expert/explorer/testnet/tx/e07429260e566c870946aea274af774332654f8693ae39c883d1a99f9c2fb85c) |
| 1,000 test XLM paid in | Went through | [`171d4e0c`](https://stellar.expert/explorer/testnet/tx/171d4e0c09285bf63cac74cd54ab84d955aedf6f7a49c24466a62fdbc2c37a89) |
| Cold key added as owner | Went through | [`e3ad4db1`](https://stellar.expert/explorer/testnet/tx/e3ad4db1022dc0790655ede4fcbfa57c9a32f02f1fecebd7906bbebbe07a3426) |
| Passkey given a 100 XLM daily limit | Went through | [`f1c9dc95`](https://stellar.expert/explorer/testnet/tx/f1c9dc95e7011857c5d1b55f73c9dec15a00836e26cfce5b4e110995e8e63f4d) |
| Passkey's full access removed, signed by the cold key | Went through | [`1e4d2503`](https://stellar.expert/explorer/testnet/tx/1e4d25039ed8b214a960520d7622136dac425c57facc39d021b825e5c91fa05c) |
| Passkey paid 60 XLM | Went through | [`4c7988ed`](https://stellar.expert/explorer/testnet/tx/4c7988ed55cfacb48d8424b66b331e75490055a64c293c632455f3e26c4f8168) |
| Passkey tried to remove its own limit | refused, the passkey's rule does not cover this (error 3002) | [`7166c740`](https://stellar.expert/explorer/testnet/tx/7166c740cbae36ffdde31ed4afd8ccb5edc5bb58d694a73de7a5371199eac0a6) |
| Passkey tried 60 XLM more | refused, over the daily limit (error 4208) | [`80fcfc32`](https://stellar.expert/explorer/testnet/tx/80fcfc32168a88bd4a04f6d0806644f35d6462d38b2d90c8b09ec349fcd35369) |
| Drill canary claimed | Went through | [`b658b122`](https://stellar.expert/explorer/testnet/tx/b658b1221c5f67e01e8945b47dbfacddc730d13a1dccff36f5ebfe3af83099ff) |
| Passkey tried 10 XLM | refused, canary tripped (error 4205) | [`1a8fd327`](https://stellar.expert/explorer/testnet/tx/1a8fd327233f817219f4743e39f6470eee90b1de4c10011d3cb593fff1643b26) |
| New wallet made, owned by the cold key alone | Went through | [`843126f8`](https://stellar.expert/explorer/testnet/tx/843126f84e11c0a5eb4ba372e4d59e1c484f5be4941e173cfbaefdd02e46ce88) |
| Cold key moved 940 XLM to the new wallet | Went through | [`ae9355d1`](https://stellar.expert/explorer/testnet/tx/ae9355d109e70946fba7d49286ed26017b0d5dc96bfe1f80bc4ede3641eb8e5a) |

## browser drill on the live site, lock route

| step | result | tx |
|---|---|---|
| Wallet created with your passkey | Went through | [`d5ccec54`](https://stellar.expert/explorer/testnet/tx/d5ccec541d72b3d79bcbb626cd79745bf83b291da31c1d87a7daa8550ed1a528) |
| Drill canary deployed | Went through | [`80621bb1`](https://stellar.expert/explorer/testnet/tx/80621bb153f3dde87fb9bda250434d21b308266837261408ae4849c3c017eb42) |
| 1,000 test XLM paid in | Went through | [`eb8b779e`](https://stellar.expert/explorer/testnet/tx/eb8b779e638cb0f4e73a36f8583303080c947032893d8e7c73a548d782af574e) |
| Cold key added as owner | Went through | [`cf97deb4`](https://stellar.expert/explorer/testnet/tx/cf97deb4ab2412c0266dd075077162c3e8ed0ab8c7f070f9008c910a63b1c8b5) |
| Passkey given a 100 XLM daily limit | Went through | [`4a8b8350`](https://stellar.expert/explorer/testnet/tx/4a8b8350528216452d90d136c185f92b44f560ad6ced83334540d9753bc22247) |
| Passkey's full access removed, signed by the cold key | Went through | [`ec118f10`](https://stellar.expert/explorer/testnet/tx/ec118f10d23bfa10698f4b5cecc7ce1da830b71dba873990ed51ab6f1437b32e) |
| Passkey paid 60 XLM | Went through | [`a235fc57`](https://stellar.expert/explorer/testnet/tx/a235fc579206aa8ecf183d6f162bae01d908f67626ca50e0189e2e3e83fb3fd7) |
| Passkey tried to remove its own limit | refused, the passkey's rule does not cover this (error 3002) | [`c2075f49`](https://stellar.expert/explorer/testnet/tx/c2075f49c880ac87adadc9953e6cbb8b1ef60d82a2b1ab84773eacb67887d725) |
| Passkey tried 60 XLM more | refused, over the daily limit (error 4208) | [`251a7d3a`](https://stellar.expert/explorer/testnet/tx/251a7d3ac95a9e1f6f7975b1f72a15b118e6cae9226711f83f561f6b3d8a72d3) |
| Cold key locked the passkey out | Went through | [`96849685`](https://stellar.expert/explorer/testnet/tx/96849685dd095028ded8b6da6d2e29e7d9209ef4685548d74eb577b0d7a1b31f) |
| Passkey tried 10 XLM | refused, locked by the cold key (error 4206) | [`59e56be5`](https://stellar.expert/explorer/testnet/tx/59e56be5245fd8ac9c03bd25d5e2fd2cf04e98e838873d5ce4f7390d83cfdd3e) |
| New wallet made, owned by the cold key alone | Went through | [`2edf4cad`](https://stellar.expert/explorer/testnet/tx/2edf4cad0f4d76fdbac38bdc820d94bc88d7526574fec00a8ad6fa16b827db71) |
| Cold key moved 940 XLM to the new wallet | Went through | [`fc8eadb8`](https://stellar.expert/explorer/testnet/tx/fc8eadb84556da6422bfc79f24a902e59e11facbb32724d1b2f569f09dbe5ff6) |
