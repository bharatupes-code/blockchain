const path = require("path");

const ROOT = path.resolve(__dirname, "..", "..");
const env = process.env;

// Default keys are Anvil's well-known development accounts (mnemonic "test test ... junk").
// They are PUBLIC — fine for a local demo chain, never for a real deployment.
// In production each organization runs its own node/gateway and keeps its key in an HSM or KMS.
const ORGS = {
  governor: {
    key: env.GOVERNOR_KEY || "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    name: "National Trust Consortium",
    shortName: "Consortium",
    roles: ["GOVERNOR"],
  },
  universityA: {
    key: env.UNIVERSITY_A_KEY || "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    name: "University A",
    shortName: "University A",
    roles: ["ISSUER"],
  },
  instituteB: {
    key: env.INSTITUTE_B_KEY || "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    name: "Research Institute B",
    shortName: "Institute B",
    roles: ["VERIFIER"],
  },
  auditor: {
    key: env.AUDITOR_KEY || "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
    name: "Compliance Auditor",
    shortName: "Auditor",
    roles: ["AUDITOR"],
  },
};

module.exports = {
  ROOT,
  PORT: Number(env.PORT || 4000),
  HOST: env.HOST || "127.0.0.1",
  RPC_URL: env.RPC_URL || "http://127.0.0.1:8545",
  DATA_DIR: path.resolve(env.DATA_DIR || path.join(ROOT, "data")),
  ARTIFACTS_DIR: path.join(ROOT, "contracts", "artifacts"),
  FRONTEND_DIR: path.join(ROOT, "frontend"),
  SHARED_DIR: path.join(ROOT, "shared"),
  DEMO_MODE: (env.DEMO_MODE || "true") === "true",
  MASTER_KEY_HEX: env.MASTER_KEY || null, // 64 hex chars; otherwise generated in data/master.key
  CHALLENGE_TTL_SECONDS: 300,
  MAX_UPLOAD_BYTES: 10 * 1024 * 1024,
  ORGS,
};
