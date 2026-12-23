export const Limits = () => (
  <section class="limits">
    <h2>What this does not protect against</h2>
    <p>
      An attacker who can forge signatures and stays quiet about it can still spend up to the daily limit, every day,
      until the canary is claimed or you lock the passkey. Arm a new wallet and move funds into it, because token
      approvals given before arming survive everything here.
    </p>
    <p>
      The trip and the lock are permanent. Only the smart account is protected, the rest of Stellar still signs with
      Ed25519. The contracts are not audited. In this drill nobody forges anything: the drill canary's key is
      published on purpose, and claiming it stands in for a forgery.
    </p>
  </section>
);
