/*
 * Minimal JSON document store for off-chain data (credential records with personal data,
 * DID documents, encrypted-key envelopes, challenge nonces).
 * Writes are atomic (write temp file + rename). Swap for PostgreSQL in production —
 * the rest of the code only uses get/set/update/list on named collections.
 */
const fs = require("fs");
const path = require("path");
const config = require("./config");

const FILE = path.join(config.DATA_DIR, "db.json");
let state = null;

function load() {
  if (state) return state;
  fs.mkdirSync(config.DATA_DIR, { recursive: true });
  state = fs.existsSync(FILE) ? JSON.parse(fs.readFileSync(FILE, "utf8")) : {};
  return state;
}

function persist() {
  const tmp = FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(state, null, 1), { mode: 0o600 });
  fs.renameSync(tmp, FILE);
}

function col(name) {
  const s = load();
  if (!s[name]) s[name] = {};
  return s[name];
}

module.exports = {
  get: (c, id) => col(c)[id] || null,
  set(c, id, value) {
    col(c)[id] = value;
    persist();
    return value;
  },
  update(c, id, patch) {
    const cur = col(c)[id] || {};
    col(c)[id] = { ...cur, ...patch };
    persist();
    return col(c)[id];
  },
  remove(c, id) {
    delete col(c)[id];
    persist();
  },
  list: (c) => Object.values(col(c)),
  reset() {
    state = {};
    persist();
  },
};
