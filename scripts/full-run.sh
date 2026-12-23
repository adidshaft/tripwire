#!/usr/bin/env bash
# Clones the repo fresh into a temporary folder and runs everything in it.
#
#   scripts/full-run.sh > run.log
#
# Every line of output is kept as it is, with a UTC time in front. When a step
# fails the rest still runs, and the script exits non-zero at the end. Testnet
# only, no keys needed. The clone is left in the temporary folder.
set -uo pipefail

repo=https://github.com/adidshaft/tripwire
site=https://tripwire-drill.vercel.app
export NO_COLOR=1 CARGO_TERM_COLOR=never
results=()
failed=0

step() { # title, folder, command and its arguments
  local title=$1 folder=$2 began=$SECONDS code=0
  shift 2
  printf '\n=== %s\n$ %s\n' "$title" "$*"
  (cd "$folder" && "$@") || code=$?
  printf '=== exit %s after %ss\n' "$code" "$((SECONDS - began))"
  if [[ $code == 0 ]]; then results+=("passed  $title"); else
    results+=("FAILED  $title, exit $code")
    failed=1
  fi
}

chrome() {
  if [[ $(uname) == Darwin ]]; then
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --version
  else
    google-chrome --version
  fi
}

run() {
  step "system" . uname -sm
  step "node" . node --version
  step "npm" . npm --version
  step "stellar cli" . stellar --version
  step "chrome" . chrome
  cd "$(mktemp -d)" || return 1
  step "fresh clone" . git clone "$repo" tripwire
  cd tripwire || return 1
  step "commit" . git log -1 --format="%H%n%cI%n%s"
  step "rust, pinned by the repo" . rustc --version
  step "contract tests" . cargo test
  step "contract build against the live contracts" . scripts/check-build.sh
  step "install client" client npm ci
  step "typecheck client" client npm run typecheck
  step "canary key check" client npm run check-canary
  step "terminal fire drill" client npm run fire-drill
  step "scanner check" client npm run check-scan
  step "install web" web npm ci
  step "typecheck web" web npm run typecheck
  step "browser test on the live site" web npm run e2e -- "$site"
  printf '\n=== summary\n'
  printf '%s\n' "${results[@]}"
  return "$failed"
}

run 2>&1 | perl -MPOSIX=strftime -pe 'BEGIN { $| = 1 } print strftime("%Y-%m-%dT%H:%M:%SZ  ", gmtime)'
