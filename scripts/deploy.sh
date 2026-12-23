#!/usr/bin/env bash
# Builds and deploys the verifier, the policy and the real canary to testnet,
# funds the canary, and records everything in deployments/testnet.json.
#
#   stellar keys generate tripwire --network testnet --fund
#   scripts/deploy.sh tripwire [bounty in XLM]
#
# The bounty can never be withdrawn. Testnet only.
set -euo pipefail
cd "$(dirname "$0")/.."

source=${1:?usage: scripts/deploy.sh <stellar identity> [bounty in XLM]}
bounty=${2:-1000}
net=(--source "$source" --network testnet)
log=$(mktemp)
trap 'cat "$log" >&2; rm "$log"' EXIT
wasm_dir=target/wasm32v1-none/release

stellar contract build
token=$(stellar contract id asset --asset native --network testnet)
canary_key=$(cd client && npm run -s canary-key | sed -n 's/^public key: *//p')
[[ ${#canary_key} == 130 ]]

upload() { stellar contract upload --wasm "$wasm_dir/$1.wasm" "${net[@]}"; }
deploy() { local hash=$1; shift; stellar contract deploy --wasm-hash "$hash" "${net[@]}" "$@" 2>>"$log"; }

verifier_wasm=$(upload mldsa_verifier)
verifier=$(deploy "$verifier_wasm")
policy_wasm=$(upload tripwire_policy)
policy=$(deploy "$policy_wasm")
canary_wasm=$(upload canary)
canary=$(deploy "$canary_wasm" -- --token "$token" --public_key "$canary_key" --label "real canary, nobody has the key")

stellar contract invoke --id "$token" "${net[@]}" -- transfer \
  --from "$(stellar keys address "$source")" --to "$canary" --amount "${bounty}0000000" 2>>"$log"

# Three deployments and the funding, in that order.
txs=$(sed -n 's/.*Signing transaction: *//p' "$log" | tr '\n' ' ')

node - "$verifier" "$verifier_wasm" "$policy" "$policy_wasm" "$canary" "$canary_wasm" "$txs" <<'JS'
const fs = require("fs");
const file = "deployments/testnet.json";
const [verifier, verifierWasm, policy, policyWasm, canary, canaryWasm, txs] = process.argv.slice(2);
const [verifierTx, policyTx, canaryTx, fundTx] = txs.split(" ");
const deployments = JSON.parse(fs.readFileSync(file, "utf8"));
deployments.mldsa_verifier = { contractId: verifier, wasmHash: verifierWasm, deployTx: verifierTx };
deployments.tripwire_policy = { contractId: policy, wasmHash: policyWasm, deployTx: policyTx };
deployments.canary = { contractId: canary, wasmHash: canaryWasm, deployTx: canaryTx, fundTx };
fs.writeFileSync(file, JSON.stringify(deployments, null, 2) + "\n");
JS
echo "deployed, now run: cd client && npm run check-canary && npm run fire-drill"
