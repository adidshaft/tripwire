# tripwire

stellar smart account that stops trusting its passkey once someone proves elliptic curve signatures are broken. building this for Stellar Hacks: Full Orbit, still wip.

right now it only has the day 1 spike: sign with ML-DSA-65 in js, verify it on testnet. numbers and decisions are in [SPIKE.md](SPIKE.md).

## try it

needs node 22.12+, no keys and no rust

```bash
cd client && npm ci && npm run spike
```

it sends 7 real testnet txs, some are tampered on purpose and have to fail. exits non-zero if anything is off.

## contract

needs rustup and stellar cli 30.0.1. use `stellar contract build`, plain cargo build won't work for wasm.

```bash
cargo test
stellar contract build
```

deploy your own copy:

```bash
stellar keys generate tripwire-spike --network testnet --fund
stellar contract deploy --wasm target/wasm32v1-none/release/mldsa_spike.wasm --source tripwire-spike --network testnet
cd client && npm run spike <contract ID>
```

## folders

- `contracts/mldsa_spike` - the spike contract
- `client` - ts code, `src/spike.ts` is the main one
- `deployments` - contract ids and saved results
