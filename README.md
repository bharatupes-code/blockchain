# TrustID — Blockchain-Based Secure Platform for Identity, Access Control and Digital Asset Management

**ABGROUP** · Aradhya Agarwal (590022834) · Bharat Kumar Sah (590021893)
*"One Nation. One Trusted Digital Identity."*

A working prototype of the platform in our presentation: organisations in a consortium issue
**verifiable credentials** to people, people hold them in a **self-sovereign wallet**, and data owners
grant **time-limited, attribute-based access** to **encrypted digital assets** — with every grant,
use, revocation and blocked attempt written to a **tamper-evident blockchain audit trail**.

It ships with an **Attack Lab** that runs nine real attacks against the live system and shows which
security control stops each one.

---

## Quick start

Requirements: **Node.js 18+** and **Foundry** (for the local blockchain, `anvil`).
No `npm install` needed — the project has zero npm dependencies (ethers.js is vendored).

```bash
# 1. Install Foundry (once) — https://book.getfoundry.sh/getting-started/installation
curl -L https://foundry.paradigm.xyz | bash && foundryup
#    Windows: use the Foundry installer or WSL, or run any dev chain yourself (see below)

# 2. Start everything: local blockchain + contract deployment + gateway + dashboard
node scripts/start.js

# 3. Open the dashboard
http://localhost:4000
```

Other commands:

| Command | What it does |
|---|---|
| `node scripts/start.js --reset` | Wipe the chain and all data, redeploy fresh (use before a demo) |
| `node scripts/e2e-test.js` | Run the full scenario + all attacks from the terminal (server must be running) |
| `cd contracts && forge test -vv` | Run the 27 smart-contract security tests (incl. fuzzing) |
| `npm run build:contracts` | Recompile contracts and refresh `contracts/artifacts/` |

Already running another dev chain (e.g. `npx hardhat node`)? `start.js` detects anything on
`http://127.0.0.1:8545` and uses it instead of launching Anvil.

---

## Demo script (≈ 5 minutes)

This is the scenario from our presentation: **University A → Research Institute B**.

1. **Research Institute B** → *Encrypt and register dataset* (uses a sample genomics CSV).
   Policy: Researcher credential from University A, role Researcher/Faculty, clearance ≥ 2, 30 days.
2. **Jane's wallet** → set a password → *Create wallet and DID*. The key is generated in the browser;
   the DID is anchored on-chain gas-free (signed meta-transaction).
3. **University A** → *Issue credential* to Jane (her DID is pre-filled).
4. **Jane's wallet** → *Check inbox* (signature login, no password sent) → the credential appears
   as an ID document → *Request access*. Watch all 15 verification checks pass and the 30-day grant
   land on-chain. *Open dataset* decrypts and integrity-checks the file.
5. **Attack lab** → *Run all available attacks* → 9 of 9 blocked, each naming its defence.
6. **University A** → *Revoke* Jane's credential → back in the wallet, *Open dataset* is now denied.
   (Or issue a fresh one, then press *Skip ahead 31 days* to show automatic expiry.)
7. **Audit trail** → every event above, including blocked attempts, read from the contracts' logs.
   *Check integrity* re-hashes the stored file against the on-chain hash.

---

## Architecture

```
 ┌──────────────────────────────────────────────────────────────────────────────┐
 │ 1  User / Organisation   browser wallet (key never leaves it) · org consoles  │
 ├──────────────────────────────────────────────────────────────────────────────┤
 │ 6  Application layer     Node gateway (backend/server.js) — REST API,         │
 │                          dashboard, audit interface                           │
 ├──────────────┬────────────────────────────┬──────────────────────────────────┤
 │ 2  Identity   │ 3  Access control           │ 5  Secure storage               │
 │ DIDRegistry   │ TrustRegistry (RBAC)        │ AES-256-GCM envelope encryption │
 │ VC issue/     │ AccessPolicy (ABAC, expiry, │ content-addressed store         │
 │ verify (vc.js)│ revocation, audit events)   │ (IPFS-style, swappable)         │
 │ Credential-   │ policy.js (attribute rules) │ JSON DB (swap for PostgreSQL)   │
 │ Registry      │                             │                                 │
 ├──────────────┴────────────────────────────┴──────────────────────────────────┤
 │ 4  Asset registry        AssetRegistry — owner, SHA-256 hash, content id,     │
 │                          version, transfer history                            │
 ├──────────────────────────────────────────────────────────────────────────────┤
 │    Blockchain            EVM chain (Anvil locally; any Ethereum-compatible    │
 │                          permissioned network in production)                  │
 └──────────────────────────────────────────────────────────────────────────────┘
```

**What lives where**

| On-chain (public, permanent) | Off-chain (private) |
|---|---|
| Organisations and their roles | Full credential JSON with personal data (held by the person) |
| DID → controller key, DID-document hash | DID documents |
| Credential **hash**, issuer, subject address, type, expiry, revoked flag | Encrypted files (ciphertext only) |
| Asset owner, **SHA-256 of file**, content id, version, transfers | Wrapped file keys (envelope) |
| Access policies, grants, uses, denials, revocations | Attribute rules (role, clearance…) |

No name, role, department or document content is ever written to the blockchain.

### Smart contracts (`contracts/src`, Solidity 0.8.24)

| Contract | Responsibility |
|---|---|
| `TrustRegistry` | Consortium membership + RBAC (GOVERNOR, ISSUER, VERIFIER, AUDITOR). Suspending an org kills all its roles instantly. Cannot remove the last governor. |
| `DIDRegistry` | `did:abg:<chainId>:<address>`. Anchors DID-document hash, **key rotation**, deactivation. Gas-free signed variants with per-identity nonce, chain-id + contract binding, and high-s (malleable) signature rejection. |
| `CredentialRegistry` | On-chain status list. Only trusted issuers issue; only the issuer or a governor revokes. Status = Valid / Unknown / Revoked / Expired / IssuerUntrusted / SubjectDeactivated. |
| `AssetRegistry` | Asset ownership, integrity hash, content id, versions, transfer history (only to consortium members). |
| `AccessPolicy` | Per-asset policy (credential type, issuer, max duration). **Re-verifies the credential on-chain before every grant**, caps access at credential expiry, live `accessStatus` check, `AccessUsed` / `AccessDenied` audit events. |

---

## Security controls → where they are implemented

| Threat | Control | Code |
|---|---|---|
| Forged credential | Issuer ECDSA signature over credential hash + hash must exist on-chain from a trusted ISSUER | `backend/lib/vc.js` `verifyCredential`, `CredentialRegistry` |
| Edited credential | Credential id = keccak256 of canonical JSON — any change ⇒ unknown hash + broken signature | `shared/protocol.js` `credentialId` |
| Stolen credential | Holder binding: presentation must be signed by the DID's *current* controller key; subject must equal presenter | `verifyPresentation` |
| Replay | One-time, purpose- and resource-bound challenge, 5-minute TTL, burned on first use | `backend/lib/challenges.js` |
| Phishing / relay to another verifier | Presentation domain binding | `verifyPresentation` |
| Stolen / lost device key | On-chain key rotation; old key rejected everywhere | `DIDRegistry.changeControllerWithSig` |
| Signature replay on-chain / cross-chain | Nonce + chainId + contract address in signed digest; malleable-s rejected | `DIDRegistry._consume`, `_recover` |
| Unauthorised issuing | On-chain RBAC (`NotTrustedIssuer`) | `CredentialRegistry.issue` |
| Compromised verifier backend | Contract re-checks credential validity, subject, type, issuer before granting | `AccessPolicy.grantAccess` |
| Person leaves organisation | Revocation cascades: every grant backed by that credential fails immediately | `AccessPolicy.accessStatus` |
| Forgotten permissions | Automatic expiry; access can never outlive its credential | `AccessPolicy.grantAccess` |
| Compromised issuer organisation | Governor suspends org ⇒ all its credentials report `IssuerUntrusted` | `TrustRegistry.suspendOrganization` |
| Data breach of storage | AES-256-GCM, unique key per file, key wrapped by master key (KEK) | `backend/lib/crypto.js` |
| Tampering with stored files | Content addressing + GCM auth tag + SHA-256 vs on-chain hash; file not served | `storage.js`, download route |
| Ciphertext swapping between assets | Asset id bound as GCM additional authenticated data | `encryptDocument` |
| API privilege escalation | Per-org API keys, constant-time comparison, per-endpoint org allow-list | `backend/lib/http.js` `requireOrg` |
| Brute force / abuse | Per-IP token-bucket rate limiting, body-size limits | `http.js` |
| XSS / clickjacking | Strict CSP (no inline scripts), `X-Frame-Options: DENY`, DOM built with `textContent` only | `http.js`, `frontend/app.js` |
| Path traversal | Normalised path + base-dir check on static files; strict content-id regex | `serveStatic`, `storage.js` |
| Information leakage | No stack traces to clients; personal data never on-chain | `server.js` |
| Wallet theft at rest | Keystore encrypted with scrypt + AES (Web3 Secret Storage) | `frontend/app.js` |
| Audit tampering | Events are part of block history; also records **denied** attempts | `AccessPolicy` events |

### Tests

- **27 Solidity tests** (`contracts/test/TrustID.t.sol`) including a fuzz test proving 256 random
  credential ids never obtain access, malleable-signature rejection, replay, key rotation,
  revocation cascade, last-governor protection.
- **23 end-to-end checks** (`scripts/e2e-test.js`) through the real HTTP API: full scenario plus
  every attack, asserting the *specific* control that blocked it.

---

## API reference (gateway, port 4000)

Organisation endpoints need `Authorization: Bearer <org API key>` (keys are generated in
`data/org-keys.json`). Individuals authenticate by signing challenges.

| Method & path | Who | Purpose |
|---|---|---|
| `GET /api/network` | public | Chain, contracts, organisations + live roles, totals |
| `GET /api/did/:address` | public | Resolve DID (record, controller, nonce, document, hash check) |
| `POST /api/did/anchor` | holder signature | Gas-free DID anchoring (relayed) |
| `POST /api/did/rotate` | holder signature | Gas-free key rotation |
| `POST /api/challenges` | public | One-time challenge (`inbox`, `present`, `download`) |
| `POST /api/inbox` | holder signature | Collect credentials issued to your DID |
| `POST /api/issuer/credentials` | University A | Issue + sign + anchor a credential |
| `GET /api/issuer/credentials` | University A, auditor | List issued credentials with live status |
| `POST /api/issuer/credentials/:id/revoke` | University A | Revoke |
| `GET /api/credentials/:id/status` | public | On-chain status (no personal data) |
| `GET /api/assets` | public | Asset metadata + policies (no content) |
| `POST /api/assets` | Institute B | Encrypt, store, register asset + policy |
| `GET /api/assets/:id/grants` | Institute B, auditor | Grants with live status |
| `POST /api/assets/:id/revoke-access` | Institute B | Revoke a grant |
| `POST /api/verifier/presentations` | holder | Verify presentation → policy → on-chain grant |
| `POST /api/assets/:id/download` | holder signature | Live access check, decrypt, integrity check, log use |
| `GET /api/audit` | public | Decoded on-chain event log |
| `GET /api/audit/assets/:id/integrity` | auditor, Institute B | Re-hash stored file against chain |
| `/api/demo/*`, `/api/attack/*` | demo only | Session keys, time travel, attack simulations (`DEMO_MODE=false` disables) |

---

## Project layout

```
contracts/
  src/            5 Solidity contracts
  test/           Foundry test suite
  artifacts/      compiled ABIs + bytecode (committed, so Foundry is optional for running)
backend/
  server.js       API gateway + static dashboard
  lib/            chain client, VC logic, crypto, storage, policy engine, challenges, http
  vendor/         ethers.js 6.13 bundle
shared/
  protocol.js     canonical JSON, DIDs, digests — used by BOTH server and browser wallet
frontend/         dashboard (vanilla JS, no build step)
scripts/          start, deploy, export-artifacts, e2e-test
data/             runtime state (created on start; git-ignored)
```

## Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `PORT` / `HOST` | `4000` / `127.0.0.1` | Gateway address |
| `RPC_URL` | `http://127.0.0.1:8545` | Blockchain node |
| `DEMO_MODE` | `true` | Enables demo session + attack endpoints |
| `MASTER_KEY` | generated in `data/master.key` | 64-hex-char key-encryption key |
| `GOVERNOR_KEY`, `UNIVERSITY_A_KEY`, `INSTITUTE_B_KEY`, `AUDITOR_KEY` | Anvil dev keys | Organisation signing keys |

---

## Prototype limits and path to production

Being upfront about what a prototype simplifies:

- **One gateway plays every organisation.** In production each organisation runs its own gateway
  with its own key in an HSM/KMS; the demo dashboard receives all org API keys via `/api/demo/session`.
- **Blockchain:** runs on an EVM chain (Ethereum stack from our tech-stack slide). For a national
  consortium, deploy the same contracts on a permissioned EVM network (e.g. Hyperledger Besu with
  QBFT) — or port the logic to Hyperledger Fabric chaincode; the gateway only talks JSON-RPC.
- **Storage:** local content-addressed store mirrors IPFS semantics; replace `storage.put/get`
  with an IPFS node. The JSON DB replaces PostgreSQL for zero-setup demos.
- **Selective disclosure** (revealing only "clearance ≥ 2" instead of the whole credential) would use
  BBS+ signatures or SD-JWT — a natural next step.
- **Credential delivery** uses a server inbox; production could use DIDComm or OpenID4VCI.
- **Frontend** is dependency-free vanilla JS for portability; it maps directly onto React/Next.js
  components if the team prefers.

## References

W3C DID Core · W3C Verifiable Credentials Data Model 2.0 · OWASP Smart Contract Top 10 ·
NIST SP 800-63-4 Digital Identity Guidelines · Ethereum smart-contract docs · Hyperledger Fabric docs
