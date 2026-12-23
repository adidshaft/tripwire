#!/usr/bin/env bash
# Builds the contracts and compares each wasm with the one live on testnet.
#
#   scripts/check-build.sh
#
# Needs no key. It hashes the wasm fetched from the contract itself, and the
# hash in deployments/testnet.json has to agree too.
set -euo pipefail
cd "$(dirname "$0")/.."

wasm_dir=target/wasm32v1-none/release
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
recorded() { node -p "require('./deployments/testnet.json').$1.$2"; }

stellar contract build
failed=0
for name in canary tripwire_policy mldsa_verifier mldsa_spike; do
  id=$(recorded "$name" contractId)
  stellar contract fetch --id "$id" --network testnet --out-file "target/$name-live.wasm"
  built=$(sha "$wasm_dir/$name.wasm")
  live=$(sha "target/$name-live.wasm")
  noted=$(recorded "$name" wasmHash)
  verdict="ok  "
  if [[ $built != "$live" || $built != "$noted" ]]; then
    verdict="FAIL"
    failed=1
  fi
  printf '%s %s %s\n     built    %s\n     live     %s\n     recorded %s\n' \
    "$verdict" "$name" "$id" "$built" "$live" "$noted"
done
exit "$failed"
