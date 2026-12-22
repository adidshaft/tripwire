# Tripwire

A Stellar smart account that stops trusting its passkey once elliptic-curve
signatures are shown to be broken. Work in progress for Stellar Hacks: Full Orbit.

So far this repo holds the day 1 spike: a JavaScript ML-DSA-65 signature
verified on Stellar testnet. Results and design decision: [SPIKE.md](SPIKE.md).

## Verify it yourself

Needs Node 22.12+ and network access. No keys or Rust needed.

```bash
cd client && npm ci && npm run spike
```

This makes fresh keys, signs in JavaScript, and submits seven testnet
transactions to the deployed contract, including tampered ones that must fail.
It exits non-zero if any case misbehaves.

## Build and test the contract

Needs rustup (the toolchain is pinned in `rust-toolchain.toml`) and
[Stellar CLI](https://developers.stellar.org/docs/tools/cli) 30.0.1. A plain
`cargo build` for wasm is refused by the SDK; use `stellar contract build`.

```bash
cargo test
stellar contract build
```

To deploy your own copy and test it:

```bash
stellar keys generate tripwire-spike --network testnet --fund
stellar contract deploy --wasm target/wasm32v1-none/release/mldsa_spike.wasm --source tripwire-spike --network testnet
cd client && npm run spike <contract ID>
```

## Layout

- `contracts/mldsa_spike`: the spike contract. Its tests use signatures made in JavaScript.
- `client`: TypeScript. `src/spike.ts` is the testnet round trip, `src/vectors.ts` regenerates the test vectors.
- `deployments`: testnet contract IDs and recorded results.
