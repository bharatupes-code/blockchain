/*
 * Content-addressed storage (IPFS-style). A file's address IS the hash of its bytes,
 * so the storage layer itself detects tampering: if the bytes change, they no longer
 * match their address. Only ciphertext is ever stored here.
 *
 * This local implementation keeps the prototype self-contained. To use real IPFS,
 * replace put()/get() with calls to an IPFS node (e.g. POST /api/v0/add and /api/v0/cat)
 * — the rest of the system only depends on the cid string.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const config = require("./config");
const { AppError } = require("./errors");

const DIR = path.join(config.DATA_DIR, "cas");

function ensureDir() {
  fs.mkdirSync(DIR, { recursive: true });
}

function cidFor(buf) {
  return "cas-sha256-" + crypto.createHash("sha256").update(buf).digest("hex");
}

function fileFor(cid) {
  if (!/^cas-sha256-[0-9a-f]{64}$/.test(cid)) throw new AppError(400, "BAD_CID", "Malformed content id");
  return path.join(DIR, cid.slice("cas-sha256-".length));
}

function put(buf) {
  ensureDir();
  const cid = cidFor(buf);
  const file = fileFor(cid);
  if (!fs.existsSync(file)) fs.writeFileSync(file, buf, { mode: 0o600 });
  return cid;
}

function get(cid) {
  const file = fileFor(cid);
  if (!fs.existsSync(file)) throw new AppError(404, "CONTENT_MISSING", "Encrypted content not found in storage");
  const buf = fs.readFileSync(file);
  if (cidFor(buf) !== cid) {
    throw new AppError(409, "STORAGE_TAMPERED", "Stored ciphertext does not match its content address — storage was tampered with");
  }
  return buf;
}

// ---- demo-only helpers for the Attack Lab (simulate an attacker editing the storage node)
function tamper(cid) {
  const file = fileFor(cid);
  const backup = file + ".bak";
  if (!fs.existsSync(backup)) fs.copyFileSync(file, backup);
  const buf = fs.readFileSync(file);
  buf[Math.floor(buf.length / 2)] ^= 0xff;
  fs.writeFileSync(file, buf);
}

function restore(cid) {
  const file = fileFor(cid);
  const backup = file + ".bak";
  if (fs.existsSync(backup)) fs.renameSync(backup, file);
}

module.exports = { put, get, tamper, restore, cidFor };
