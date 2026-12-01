#!/usr/bin/env node
/*
 * One-command launcher:
 *   1. uses a blockchain node already running at RPC_URL, or starts Anvil (Foundry) with
 *      persistent state in data/chain/
 *   2. deploys the contracts if this chain doesn't have them yet
 *   3. starts the TrustID gateway + dashboard
 *
 *   node scripts/start.js            normal start (keeps state between runs)
 *   node scripts/start.js --reset    wipe the chain + off-chain data and redeploy
 */
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");
const config = require("../backend/lib/config");
const ethers = require("../backend/lib/ethers");

const RESET = process.argv.includes("--reset");
const CHAIN_DIR = path.join(config.DATA_DIR, "chain");
const STATE_FILE = path.join(CHAIN_DIR, "anvil-state.json");
const DEPLOYMENT_FILE = path.join(config.DATA_DIR, "deployment.json");
let anvil = null;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function rpcAlive() {
  try {
    const res = await fetch(config.RPC_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_blockNumber", params: [] }),
    });
    return res.ok && !!(await res.json()).result;
  } catch (_) {
    return false;
  }
}

async function startAnvil() {
  const bin = process.env.ANVIL_BIN || "anvil";
  fs.mkdirSync(CHAIN_DIR, { recursive: true });
  const port = new URL(config.RPC_URL).port || "8545";
  const args = ["--port", port, "--chain-id", "31337", "--state", STATE_FILE, "--state-interval", "5", "--silent"];
  console.log(`Starting local blockchain: ${bin} ${args.join(" ")}`);
  anvil = spawn(bin, args, { stdio: ["ignore", "inherit", "inherit"], shell: process.platform === "win32" });
  anvil.on("error", (e) => {
    console.error(`\nCould not start Anvil (${e.message}).\nInstall Foundry: https://book.getfoundry.sh/getting-started/installation\n` +
      "or start any Ethereum dev node yourself (e.g. `npx hardhat node`) on " + config.RPC_URL);
    process.exit(1);
  });
  for (let i = 0; i < 60; i++) {
    if (await rpcAlive()) return;
    await sleep(250);
  }
  throw new Error("Blockchain node did not start");
}

async function deploymentIsLive() {
  if (!fs.existsSync(DEPLOYMENT_FILE)) return false;
  const d = JSON.parse(fs.readFileSync(DEPLOYMENT_FILE, "utf8"));
  const p = new ethers.JsonRpcProvider(config.RPC_URL, undefined, { staticNetwork: true });
  const code = await p.getCode(d.contracts.AccessPolicy).catch(() => "0x");
  p.destroy();
  return code && code !== "0x";
}

function shutdown() {
  if (anvil) anvil.kill("SIGINT");
  setTimeout(() => process.exit(0), 300);
}

(async () => {
  if (RESET) {
    fs.rmSync(CHAIN_DIR, { recursive: true, force: true });
    fs.rmSync(DEPLOYMENT_FILE, { force: true });
    console.log("Reset: chain state and deployment removed.");
  }
  if (await rpcAlive()) console.log("Using blockchain node at " + config.RPC_URL);
  else await startAnvil();

  if (!(await deploymentIsLive())) {
    await require("./deploy").deploy();
  } else {
    console.log("Contracts already deployed — reusing data/deployment.json");
  }

  await require("../backend/server").start();
  console.log("Open the dashboard in your browser. Press Ctrl+C to stop.\n");
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
})().catch((e) => {
  console.error(e);
  shutdown();
});
