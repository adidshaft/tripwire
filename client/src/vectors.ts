/**
 * Regenerates contracts/mldsa_spike/testdata from fixed, public test seeds, so
 * the Rust unit tests check signatures that JavaScript produced.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { p256PublicKey, signP256 } from "./keys.js";

const text = (s: string) => new TextEncoder().encode(s);
const out = new URL("../../contracts/mldsa_spike/testdata/", import.meta.url);
mkdirSync(out, { recursive: true });
const save = (name: string, bytes: Uint8Array) => writeFileSync(new URL(name, out), bytes);

const message = text("tripwire spike test vector");
const { publicKey, secretKey } = ml_dsa65.keygen(sha256(text("tripwire public test seed: ml-dsa-65")));
const p256Secret = sha256(text("tripwire public test seed: p256"));

save("message.bin", message);
save("mldsa_public_key.bin", publicKey);
// Fixed entropy keeps the hedged vector reproducible; real signing uses fresh randomness.
save("mldsa_sig_hedged.bin", ml_dsa65.sign(message, secretKey, { extraEntropy: sha256(text("entropy")) }));
save("mldsa_sig_deterministic.bin", ml_dsa65.sign(message, secretKey, { extraEntropy: false }));
save("mldsa_sig_with_context.bin", ml_dsa65.sign(message, secretKey, { extraEntropy: false, context: text("tripwire") }));
save("mldsa_sig_prehash.bin", ml_dsa65.prehash(sha512).sign(message, secretKey, { extraEntropy: false }));
save("p256_public_key.bin", p256PublicKey(p256Secret));
save("p256_sig.bin", signP256(message, p256Secret));
console.log(`wrote vectors to ${out.pathname}`);
