# for coding agents

tripwire is a stellar smart wallet that shuts its passkey off if someone proves passkeys can be forged. testnet only. what it is and what it can't do is in the [readme](README.md).

- `contracts/` rust contracts, `integration/` their tests against the openzeppelin wallet
- `client/` typescript: terminal drill and scanner
- `web/` the site
- `deployments/` live addresses and saved runs

## run it

no env variables, no keys, no accounts. node 22.12+.

```bash
cd web && npm ci && npm start
```

opens http://localhost:5173. the drill there needs a passkey, the scanner (`/#scan`) needs nothing.

## test it

from the repo root, each one exits non-zero if something is off:

| what | command |
|---|---|
| contracts (needs rustup) | `cargo test` |
| types | `(cd client && npm ci && npm run typecheck)` and `(cd web && npm ci && npm run typecheck)` |
| whole drill on testnet, no browser, ~2 min | `(cd client && npm run fire-drill)` |
| scanner on 27 known addresses | `(cd client && npm run check-scan)` |
| browser, needs google chrome, ~3 min | `(cd web && npm run e2e)` |
| does the build match whats live (needs stellar cli 30.0.1) | `scripts/check-build.sh` |

only `cargo test` and the typechecks work without testnet. the others can fail because a public server is down, so try again before blaming the code.

## rules

- testnet only. mainnet is read-only, for the scanner
- never commit secret keys or recovery files
- the drill canary's key is public on purpose, that's not a leak
- if you change what's mocked or not covered, change the readme too
