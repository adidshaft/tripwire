import preact from "@preact/preset-vite";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [preact()],
  // Relative paths, so the build works under any folder of a static host.
  base: "./",
  // The drill code lives in ../client/src. Resolve its packages from here, so
  // that only this folder needs an install.
  resolve: {
    dedupe: ["@noble/curves", "@noble/hashes", "@noble/post-quantum", "@stellar/stellar-sdk"],
  },
  // Passkeys work on "localhost" but not on "127.0.0.1".
  server: { host: "localhost", port: 5173, fs: { allow: [".."] } },
  preview: { host: "localhost", port: 5173 },
  build: { target: "es2023", chunkSizeWarningLimit: 2_000 },
});
