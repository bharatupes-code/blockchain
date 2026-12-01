/*
 * One-time challenges (nonces) for challenge-response authentication.
 * A challenge is bound to a purpose and a resource, expires after a few minutes and is
 * burned on first use — which is what defeats replay of a captured signed message.
 */
const db = require("./db");
const config = require("./config");
const { randomToken } = require("./crypto");
const { AppError } = require("./errors");

function issue(purpose, resource) {
  const challenge = randomToken(16);
  const expiresAt = Date.now() + config.CHALLENGE_TTL_SECONDS * 1000;
  db.set("challenges", challenge, { challenge, purpose, resource: resource || null, expiresAt, used: false });
  prune();
  return { challenge, expiresAt: new Date(expiresAt).toISOString() };
}

/** Burns the challenge. Throws with a precise reason if it cannot be used. */
function consume(challenge, purpose, resource) {
  const c = typeof challenge === "string" ? db.get("challenges", challenge) : null;
  if (!c) throw new AppError(401, "UNKNOWN_CHALLENGE", "Challenge was never issued by this verifier");
  if (c.used) throw new AppError(401, "REPLAY_DETECTED", "Challenge already used — replayed request rejected");
  if (c.purpose !== purpose || (c.resource || null) !== (resource || null)) {
    throw new AppError(401, "CHALLENGE_MISMATCH", "Challenge was issued for a different action or resource");
  }
  db.update("challenges", challenge, { used: true, usedAt: Date.now() });
  if (Date.now() > c.expiresAt) throw new AppError(401, "CHALLENGE_EXPIRED", "Challenge expired");
  return c;
}

function prune() {
  const cutoff = Date.now() - 24 * 3600 * 1000;
  for (const c of db.list("challenges")) if (c.expiresAt < cutoff) db.remove("challenges", c.challenge);
}

module.exports = { issue, consume };
