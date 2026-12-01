/*
 * Envelope encryption for off-chain documents.
 *
 *   plaintext --AES-256-GCM(DEK, aad=assetId)--> ciphertext   (stored in content-addressed storage)
 *   DEK       --AES-256-GCM(KEK)----------------> wrappedKey   (stored in the key store / DB)
 *
 * - A fresh random 256-bit data key (DEK) per file: one leaked key exposes one file only.
 * - GCM is authenticated: any modified byte makes decryption fail.
 * - The asset id is bound as additional authenticated data, so a ciphertext cannot be
 *   swapped onto a different asset record.
 * - The key-encryption key (KEK) never leaves this service (in production: HSM / cloud KMS).
 */
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const config = require("./config");

let KEK = null;

function loadKek() {
  if (KEK) return KEK;
  if (config.MASTER_KEY_HEX) {
    if (!/^[0-9a-fA-F]{64}$/.test(config.MASTER_KEY_HEX)) throw new Error("MASTER_KEY must be 64 hex chars");
    KEK = Buffer.from(config.MASTER_KEY_HEX, "hex");
    return KEK;
  }
  const file = path.join(config.DATA_DIR, "master.key");
  if (!fs.existsSync(file)) {
    fs.mkdirSync(config.DATA_DIR, { recursive: true });
    fs.writeFileSync(file, crypto.randomBytes(32).toString("hex"), { mode: 0o600 });
  }
  KEK = Buffer.from(fs.readFileSync(file, "utf8").trim(), "hex");
  return KEK;
}

function sha256Hex(buf) {
  return "0x" + crypto.createHash("sha256").update(buf).digest("hex");
}

function gcmEncrypt(key, plaintext, aad) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  if (aad) cipher.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv, tag: cipher.getAuthTag(), ct };
}

function gcmDecrypt(key, { iv, tag, ct }, aad) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  if (aad) decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

/** Returns the ciphertext to store plus the (wrapped) key material to keep in the DB. */
function encryptDocument(plaintext, assetId) {
  const dek = crypto.randomBytes(32);
  const data = gcmEncrypt(dek, plaintext, assetId);
  const wrapped = gcmEncrypt(loadKek(), dek, "dek:" + assetId);
  dek.fill(0);
  return {
    ciphertext: data.ct,
    envelope: {
      alg: "AES-256-GCM",
      iv: data.iv.toString("base64"),
      tag: data.tag.toString("base64"),
      wrappedKey: wrapped.ct.toString("base64"),
      wrapIv: wrapped.iv.toString("base64"),
      wrapTag: wrapped.tag.toString("base64"),
    },
  };
}

function decryptDocument(ciphertext, envelope, assetId) {
  const dek = gcmDecrypt(
    loadKek(),
    { iv: Buffer.from(envelope.wrapIv, "base64"), tag: Buffer.from(envelope.wrapTag, "base64"), ct: Buffer.from(envelope.wrappedKey, "base64") },
    "dek:" + assetId
  );
  try {
    return gcmDecrypt(dek, { iv: Buffer.from(envelope.iv, "base64"), tag: Buffer.from(envelope.tag, "base64"), ct: ciphertext }, assetId);
  } finally {
    dek.fill(0);
  }
}

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString("hex");
}

function safeEqual(a, b) {
  const ha = crypto.createHash("sha256").update(String(a)).digest();
  const hb = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

module.exports = { sha256Hex, encryptDocument, decryptDocument, randomToken, safeEqual, loadKek };
