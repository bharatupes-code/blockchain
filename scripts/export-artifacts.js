#!/usr/bin/env node
// Copies ABI + bytecode from Foundry's build output (contracts/out) into contracts/artifacts,
// so the backend and deploy script work without Foundry installed.
// Usage: (cd contracts && forge build) && node scripts/export-artifacts.js
const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "..");
const OUT = path.join(ROOT, "contracts", "out");
const DEST = path.join(ROOT, "contracts", "artifacts");
const NAMES = ["TrustRegistry", "DIDRegistry", "CredentialRegistry", "AssetRegistry", "AccessPolicy"];

fs.mkdirSync(DEST, { recursive: true });
for (const n of NAMES) {
  const src = path.join(OUT, n + ".sol", n + ".json");
  const j = JSON.parse(fs.readFileSync(src, "utf8"));
  fs.writeFileSync(path.join(DEST, n + ".json"), JSON.stringify({ contractName: n, abi: j.abi, bytecode: j.bytecode.object }, null, 1));
  console.log("exported", n, `(${(j.bytecode.object.length - 2) / 2} bytes)`);
}
