/* TrustID console — vanilla JS, no build step.
 * The holder wallet runs entirely in the browser: its private key is generated here,
 * stored only as a password-encrypted keystore, and every signature is made locally. */
(() => {
  "use strict";
  const { ethers } = window;
  const TP = window.TrustProtocol;
  const DAY = 86400;

  // ================================================================ tiny DOM helper (text-safe: never innerHTML with data)
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === false || v === null || v === undefined) continue;
      if (k === "class") el.className = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else if (k === "text") el.textContent = v;
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  const $ = (s, r = document) => r.querySelector(s);
  const short = (x, n = 6) => (x && x.length > 2 * n + 2 ? x.slice(0, n + 2) + "…" + x.slice(-n) : x || "");
  const fmtTime = (ts) => new Date(ts * 1000).toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
  const fmtDate = (ts) => new Date(ts * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });

  // ================================================================ state
  const S = {
    session: null,
    network: null,
    assets: [],
    signer: null, // unlocked ethers.Wallet for the holder's current controller key
    lastPresentation: null,
    mallory: null,
    attackResults: {},
    lastVerification: {},
  };
  const store = {
    key: (k) => `trustid:${S.session ? S.session.deploymentId : "x"}:${k}`,
    get(k) {
      try {
        return JSON.parse(localStorage.getItem(this.key(k)));
      } catch (_) {
        return null;
      }
    },
    set(k, v) {
      try {
        localStorage.setItem(this.key(k), JSON.stringify(v));
      } catch (_) {}
    },
    del(k) {
      try {
        localStorage.removeItem(this.key(k));
      } catch (_) {}
    },
  };
  const walletMeta = () => store.get("wallet"); // { identity, name, keystore }
  const walletCreds = () => store.get("creds") || [];
  const janeIdentity = () => (walletMeta() ? walletMeta().identity : null);
  const didOf = (addr) => TP.didFor(S.session.chainId, addr);

  // ================================================================ API
  class ApiError extends Error {
    constructor(status, body) {
      super((body && body.error && body.error.message) || "Request failed (" + status + ")");
      this.status = status;
      this.body = body;
    }
  }
  async function api(method, path, body, org) {
    const headers = { "Content-Type": "application/json" };
    if (org) headers.Authorization = "Bearer " + S.session.orgs[org].apiKey;
    const res = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new ApiError(res.status, json);
    return json;
  }
  /** Like api() but returns the body for 4xx too (verification results come back as 403 with checks). */
  async function apiRaw(method, path, body) {
    const res = await fetch(path, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
    return { status: res.status, body: await res.json().catch(() => ({})) };
  }

  // ================================================================ toasts + busy buttons
  function toast(msg, kind, tx) {
    const t = h("div", { class: "toast " + (kind || ""), role: "status" }, msg, tx ? h("span", { class: "mono" }, "tx " + short(tx, 10)) : null);
    $("#toasts").append(t);
    setTimeout(() => t.remove(), 6000);
  }
  async function busy(btn, label, fn) {
    const original = btn.textContent;
    btn.disabled = true;
    btn.replaceChildren(h("span", { class: "spinner" }), label);
    try {
      return await fn();
    } catch (e) {
      toast(e.message, "bad");
      console.error(e);
    } finally {
      btn.disabled = false;
      btn.textContent = original;
    }
  }

  // ================================================================ guilloché pattern (security-print linework)
  function guilloche(seed = 1) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("class", "guilloche");
    svg.setAttribute("viewBox", "0 0 400 240");
    svg.setAttribute("preserveAspectRatio", "xMidYMid slice");
    svg.setAttribute("aria-hidden", "true");
    const curves = [
      { R: 120, r: 31 + (seed % 5), d: 72, cx: 330, cy: 70, color: "#4f86e8", w: 0.5 },
      { R: 96, r: 23 + (seed % 3), d: 60, cx: 330, cy: 70, color: "#e9b949", w: 0.35 },
      { R: 170, r: 47, d: 120, cx: 40, cy: 250, color: "#3d6fcf", w: 0.45 },
    ];
    for (const c of curves) {
      let d = "";
      const k = (c.R - c.r) / c.r;
      for (let i = 0; i <= 1400; i++) {
        const t = (i / 1400) * Math.PI * 2 * c.r;
        const x = c.cx + (c.R - c.r) * Math.cos(t) + c.d * Math.cos(k * t);
        const y = c.cy + (c.R - c.r) * Math.sin(t) - c.d * Math.sin(k * t);
        d += (i ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1);
      }
      const p = document.createElementNS(ns, "path");
      p.setAttribute("d", d);
      p.setAttribute("fill", "none");
      p.setAttribute("stroke", c.color);
      p.setAttribute("stroke-width", c.w);
      svg.append(p);
    }
    return svg;
  }

  function credentialDoc(vc, status) {
    const s = vc.credentialSubject || {};
    const type = (vc.type || []).find((t) => t !== "VerifiableCredential") || "Credential";
    const valid = !status || status === "Valid";
    const seed = parseInt((vc.nonce || "0x1").slice(2, 8), 16) || 1;
    return h(
      "article",
      { class: "doc" + (valid ? "" : " revoked"), "aria-label": type + " for " + s.name },
      guilloche(seed),
      h("div", { class: "doc-top" }, h("div", {}, h("div", { class: "doc-issuer" }, (vc.issuer && vc.issuer.name) || "Issuer"), h("div", { class: "doc-type" }, type.replace(/Credential$/, " credential"))), status ? h("span", { class: "badge " + (valid ? "ok" : "bad") }, status) : null),
      h("div", { class: "doc-name" }, s.name || "—"),
      h(
        "dl",
        { class: "doc-fields" },
        h("div", {}, h("dt", {}, "Role"), h("dd", {}, s.role || "—")),
        h("div", {}, h("dt", {}, "Department"), h("dd", {}, s.department || "—")),
        h("div", {}, h("dt", {}, "Clearance"), h("dd", {}, s.clearanceLevel !== undefined ? "Level " + s.clearanceLevel : "—")),
        h("div", {}, h("dt", {}, "Valid until"), h("dd", {}, vc.validUntil ? fmtDate(Date.parse(vc.validUntil) / 1000) : "—")),
        s.memberId ? h("div", {}, h("dt", {}, "Member ID"), h("dd", {}, s.memberId)) : null
      ),
      h("div", { class: "doc-foot" }, h("div", { class: "doc-did", title: s.id }, s.id), h("div", { class: "seal" + (valid ? "" : " void") }, valid ? "ANCHORED ON-CHAIN" : "NOT VALID"))
    );
  }

  function checklist(checks) {
    return h(
      "ul",
      { class: "checklist" },
      checks.map((c, i) => {
        const li = h("li", { class: c.pass ? "pass" : "fail" }, h("span", { class: "mark", "aria-label": c.pass ? "passed" : "failed" }, c.pass ? "✓" : "✕"), h("span", {}, h("span", { class: "label" }, c.label), c.detail ? h("span", { class: "detail" }, c.detail) : null));
        li.style.animationDelay = i * 70 + "ms";
        return li;
      })
    );
  }

  // ================================================================ wallet crypto (all client-side)
  async function anchorDid(signer, identity, name) {
    const doc = TP.buildDidDocument(S.session.chainId, identity, { displayName: name, serviceEndpoint: location.origin + "/api/inbox" });
    const did = await api("GET", "/api/did/" + identity);
    const digest = TP.anchorDigest({
      chainId: S.session.chainId,
      registry: S.session.contracts.DIDRegistry,
      identity,
      docHash: TP.keccakJson(doc),
      endpoint: doc.service[0].serviceEndpoint,
      nonce: did.nonce,
    });
    const signature = await signer.signMessage(ethers.getBytes(digest));
    return api("POST", "/api/did/anchor", { address: identity, document: doc, signature });
  }

  async function signLogin(signer, identity, purpose, resource) {
    const ch = await api("POST", "/api/challenges", { purpose, resource });
    const msg = TP.loginMessage({ purpose, did: didOf(identity), challenge: ch.challenge, resource });
    return { challenge: ch.challenge, signature: await signer.signMessage(msg) };
  }

  async function buildPresentation(signer, holderIdentity, vc, assetId) {
    const ch = await api("POST", "/api/challenges", { purpose: "present", resource: assetId });
    const holder = didOf(holderIdentity);
    const vp = {
      "@context": ["https://www.w3.org/ns/credentials/v2"],
      type: ["VerifiablePresentation"],
      holder,
      verifiableCredential: [vc],
      proof: {
        type: "EcdsaSecp256k1RecoverySignature2020",
        created: new Date().toISOString(),
        challenge: ch.challenge,
        domain: ch.domain,
        proofPurpose: "authentication",
        verificationMethod: holder + "#controller",
      },
    };
    vp.proof.proofValue = await signer.signMessage(ethers.getBytes(TP.presentationDigest(vp)));
    return vp;
  }

  async function present(signer, holderIdentity, vc, assetId) {
    const vp = await buildPresentation(signer, holderIdentity, vc, assetId);
    const r = await apiRaw("POST", "/api/verifier/presentations", { assetId, presentation: vp });
    return { vp, result: r.body, status: r.status };
  }

  async function download(signer, identity, assetId) {
    const { challenge, signature } = await signLogin(signer, identity, "download", assetId);
    return apiRaw("POST", `/api/assets/${assetId}/download`, { address: identity, challenge, signature });
  }

  // ================================================================ chain status bar
  async function refreshNetwork() {
    try {
      S.network = await api("GET", "/api/network");
      $("#chain-dot").className = "dot live";
      $("#chain-text").replaceChildren(
        h("span", { class: "chain-items" },
          h("span", {}, "Chain ", h("b", {}, String(S.network.chainId))),
          h("span", {}, "Block ", h("b", {}, String(S.network.blockNumber))),
          h("span", {}, "Chain time ", h("b", {}, fmtTime(S.network.chainTime))))
      );
    } catch (e) {
      $("#chain-dot").className = "dot down";
      $("#chain-text").textContent = "Blockchain node not reachable — start it with: node scripts/start.js";
    }
  }

  // ================================================================ views
  const views = {};

  // ---------------------------------------------------------------- overview
  views.overview = async () => {
    await refreshNetwork();
    const n = S.network;
    const assets = (await api("GET", "/api/assets")).assets;
    S.assets = assets;
    const audit = (await api("GET", "/api/audit")).events;
    const me = janeIdentity();
    const evs = (name) => audit.filter((e) => e.event === name && (!me || Object.values(e.args).some((v) => String(v).toLowerCase() === me.toLowerCase())));
    const done = [
      !!me && evs("CredentialIssued").length > 0,
      walletCreds().length > 0,
      !!me && (evs("AccessGranted").length > 0 || audit.some((e) => e.event === "AccessDenied")),
      !!me && evs("AccessGranted").length > 0,
      !!me && evs("AccessUsed").length > 0,
    ];
    const next = done.indexOf(false);
    const steps = [
      ["University A issues a credential", "A signed Researcher credential for Jane. Only its hash goes on-chain.", "#issuer", "Open issuer console"],
      ["Jane stores it in her wallet", "Her wallet keeps its key in the browser and logs in by signature, not password.", "#wallet", "Open wallet"],
      ["Institute B verifies it", "Issuer trust, signature, revocation status, holder binding and attribute rules.", "#wallet", "Present credential"],
      ["Policy grants 30-day access", "The smart contract re-checks the credential before granting.", "#institute", "See grants"],
      ["Audit trail records everything", "Grants, downloads, revocations and blocked attempts.", "#audit", "View audit trail"],
    ];
    return h(
      "div",
      {},
      h("div", { class: "view-head" }, h("div", {}, h("h1", {}, "One nation. One trusted digital identity."), h("p", { class: "lede" }, "A working prototype of a consortium network where universities, institutes and departments issue and verify identity credentials, control access to protected data, and share a tamper-evident audit trail."))),
      h(
        "section",
        { class: "panel", "aria-label": "Demo walkthrough" },
        h("div", { class: "spread" }, h("h2", {}, "Walkthrough: University A to Research Institute B"), assets.length ? null : h("span", { class: "hint" }, "Start by uploading a dataset in Research Institute B")),
        h(
          "ol",
          { class: "steps" },
          steps.map(([t, p, href, cta], i) => h("li", { class: "step" + (done[i] ? " done" : i === next ? " next" : "") }, h("h3", {}, t), h("p", {}, p), h("a", { href }, cta)))
        )
      ),
      h(
        "div",
        { class: "grid-2 section" },
        h(
          "section",
          { class: "panel" },
          h("h2", {}, "Consortium members"),
          h("p", { class: "muted small" }, "Roles are read live from the TrustRegistry contract."),
          h("div", { class: "stack" }, n.orgs.map((o) => h("div", { class: "org" }, h("div", {}, h("div", { class: "org-name" }, o.name), h("div", { class: "mono muted" }, short(o.address, 8))), h("div", { class: "row" }, o.roles.map((r) => h("span", { class: "badge role" }, r.toLowerCase())), o.active ? null : h("span", { class: "badge bad" }, "suspended")))))
        ),
        h(
          "section",
          { class: "panel" },
          h("h2", {}, "Smart contracts"),
          h("dl", { class: "kv section-tight" }, Object.entries(n.contracts).map(([k, v]) => [h("dt", {}, k), h("dd", { class: "mono" }, v)])),
          h("dl", { class: "kv", "aria-label": "Totals" }, h("dt", {}, "Credentials issued"), h("dd", {}, String(n.stats.credentialsIssued)), h("dt", {}, "Credentials revoked"), h("dd", {}, String(n.stats.credentialsRevoked)), h("dt", {}, "Protected assets"), h("dd", {}, String(n.stats.assets)))
        )
      )
    );
  };

  // ---------------------------------------------------------------- University A (issuer)
  views.issuer = async () => {
    const list = (await api("GET", "/api/issuer/credentials", null, "universityA")).credentials;
    const me = janeIdentity();
    const form = h(
      "form",
      { class: "form", "aria-label": "Issue credential" },
      h("label", { class: "field full" }, h("span", {}, "Holder DID"), h("input", { name: "subject", required: true, value: me ? didOf(me) : "", placeholder: "did:abg:31337:0x…" }), me ? null : h("span", { class: "hint" }, "Create Jane's wallet first, then her DID appears here.")),
      h("label", { class: "field" }, h("span", {}, "Full name"), h("input", { name: "name", required: true, value: (walletMeta() && walletMeta().name) || "Jane Doe" })),
      h("label", { class: "field" }, h("span", {}, "Member ID"), h("input", { name: "memberId", value: "UA-2026-0412" })),
      h("label", { class: "field" }, h("span", {}, "Credential type"), h("select", { name: "type" }, h("option", { value: "ResearcherCredential" }, "Researcher credential"), h("option", { value: "StudentCredential" }, "Student credential"))),
      h("label", { class: "field" }, h("span", {}, "Role"), h("select", { name: "role" }, ["Researcher", "Faculty", "Student", "Staff"].map((r) => h("option", {}, r)))),
      h("label", { class: "field" }, h("span", {}, "Department"), h("input", { name: "department", value: "Biotechnology" })),
      h("label", { class: "field" }, h("span", {}, "Clearance level"), h("select", { name: "clearanceLevel" }, [0, 1, 2, 3, 4, 5].map((l) => h("option", { value: l, selected: l === 3 }, "Level " + l)))),
      h("label", { class: "field" }, h("span", {}, "Valid for (days)"), h("input", { name: "validDays", type: "number", min: 1, max: 3650, value: 365 })),
      h("div", { class: "full row" }, h("button", { class: "btn", type: "submit" }, "Issue credential"))
    );
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const f = new FormData(form);
      busy(form.querySelector("button"), "Signing and anchoring…", async () => {
        const r = await api(
          "POST",
          "/api/issuer/credentials",
          {
            subject: f.get("subject").trim(),
            type: f.get("type"),
            validDays: Number(f.get("validDays")),
            claims: { name: f.get("name"), role: f.get("role"), department: f.get("department"), clearanceLevel: Number(f.get("clearanceLevel")), memberId: f.get("memberId") || undefined },
          },
          "universityA"
        );
        toast("Credential issued and anchored on-chain. It is waiting in the holder's inbox.", "ok", r.receipt.txHash);
        render();
      });
    });

    return h(
      "div",
      {},
      h("div", { class: "view-head" }, h("div", {}, h("h1", {}, "University A"), h("p", { class: "lede" }, "Issue verifiable credentials to students and researchers. The signed credential goes to the holder; only its hash, type and expiry are written to the blockchain — no personal data."))),
      h(
        "div",
        { class: "grid-main" },
        h("section", { class: "panel" }, h("h2", {}, "Issue a credential"), h("div", { class: "section-tight" }, form)),
        h(
          "section",
          { class: "panel" },
          h("h2", {}, "Issued credentials"),
          list.length === 0
            ? h("div", { class: "empty section-tight" }, h("strong", {}, "Nothing issued yet"), "Issue Jane's Researcher credential to start the walkthrough.")
            : h(
                "div",
                { class: "table-wrap" },
                h(
                  "table",
                  { class: "table" },
                  h("thead", {}, h("tr", {}, h("th", {}, "Holder"), h("th", {}, "Role"), h("th", {}, "Status"), h("th", {}, ""))),
                  h(
                    "tbody",
                    {},
                    list.map((c) =>
                      h(
                        "tr",
                        {},
                        h("td", {}, h("div", {}, c.name), h("div", { class: "mono muted" }, short(c.credId, 6))),
                        h("td", {}, c.role, h("div", { class: "muted small" }, "Level " + c.clearanceLevel)),
                        h("td", {}, h("span", { class: "badge " + (c.status === "Valid" ? "ok" : "bad") }, c.status)),
                        h(
                          "td",
                          {},
                          c.status === "Valid"
                            ? h("button", {
                                class: "btn danger small",
                                type: "button",
                                text: "Revoke",
                                onclick: (e) =>
                                  busy(e.currentTarget, "Revoking…", async () => {
                                    const r = await api("POST", `/api/issuer/credentials/${c.credId}/revoke`, { reason: "Holder left the university" }, "universityA");
                                    toast("Credential revoked. Every access it granted ends now.", "ok", r.receipt.txHash);
                                    render();
                                  }),
                              })
                            : null
                        )
                      )
                    )
                  )
                )
              )
        )
      )
    );
  };

  // ---------------------------------------------------------------- Jane's wallet
  views.wallet = async () => {
    const meta = walletMeta();
    const head = h("div", { class: "view-head" }, h("div", {}, h("h1", {}, "Jane's wallet"), h("p", { class: "lede" }, "A self-sovereign identity wallet. The private key is generated in this browser and kept only as a password-encrypted keystore. Jane never types a password into a server — she proves who she is by signing one-time challenges.")));

    if (!meta) {
      const form = h(
        "form",
        { class: "form" },
        h("label", { class: "field" }, h("span", {}, "Display name"), h("input", { name: "name", required: true, value: "Jane Doe" })),
        h("label", { class: "field" }, h("span", {}, "Wallet password"), h("input", { name: "pw", type: "password", required: true, minlength: 8, autocomplete: "new-password" }), h("span", { class: "hint" }, "At least 8 characters. Encrypts the key in this browser.")),
        h("div", { class: "full" }, h("button", { class: "btn", type: "submit" }, "Create wallet and DID"))
      );
      form.addEventListener("submit", (ev) => {
        ev.preventDefault();
        const f = new FormData(form);
        busy(form.querySelector("button"), "Generating key…", async () => {
          const w = ethers.Wallet.createRandom();
          const keystore = await ethers.encryptKeystoreJson({ address: w.address, privateKey: w.privateKey }, f.get("pw"), { scrypt: { N: 1 << 14 } });
          const r = await anchorDid(w, w.address, f.get("name"));
          store.set("wallet", { identity: w.address, name: f.get("name"), keystore });
          S.signer = new ethers.Wallet(w.privateKey);
          toast("DID anchored on-chain. The consortium relayer paid the gas.", "ok", r.receipt.txHash);
          render();
        });
      });
      return h("div", {}, head, h("section", { class: "panel" }, h("h2", {}, "Create Jane's wallet"), h("p", { class: "muted small" }, "Creates a new key pair and anchors the DID document hash on the DIDRegistry contract."), h("div", { class: "section-tight" }, form)));
    }

    if (!S.signer) {
      const form = h("form", { class: "row" }, h("label", { class: "field" }, h("span", {}, "Wallet password"), h("input", { name: "pw", type: "password", required: true, autocomplete: "current-password" })), h("button", { class: "btn", type: "submit" }, "Unlock"));
      form.addEventListener("submit", (ev) => {
        ev.preventDefault();
        busy(form.querySelector("button"), "Decrypting…", async () => {
          try {
            S.signer = await ethers.Wallet.fromEncryptedJson(walletMeta().keystore, new FormData(form).get("pw"));
          } catch (_) {
            throw new Error("Wrong password — keystore could not be decrypted.");
          }
          render();
        });
      });
      return h(
        "div",
        {},
        head,
        h("section", { class: "panel" }, h("h2", {}, "Unlock wallet"), h("p", { class: "muted small" }, didOf(meta.identity)), h("div", { class: "section-tight" }, form)),
        h("p", { class: "section hint" }, h("button", { class: "btn ghost small", type: "button", text: "Delete this wallet", onclick: () => { if (confirm("Delete Jane's wallet from this browser? This cannot be undone.")) { store.del("wallet"); store.del("creds"); render(); } } }))
      );
    }

    const identity = meta.identity;
    const did = await api("GET", "/api/did/" + identity);
    S.assets = (await api("GET", "/api/assets")).assets;
    const creds = walletCreds();

    // credential status is public on-chain data (no personal information)
    const statusById = {};
    await Promise.all(
      creds.map(async (c) => {
        statusById[c.credId] = (await api("GET", "/api/credentials/" + c.credId + "/status").catch(() => ({}))).status || null;
      })
    );

    const inboxBtn = h("button", {
      class: "btn",
      type: "button",
      text: "Check inbox",
      onclick: (e) =>
        busy(e.currentTarget, "Signing in…", async () => {
          const { challenge, signature } = await signLogin(S.signer, identity, "inbox");
          const r = await api("POST", "/api/inbox", { address: identity, challenge, signature });
          const have = new Set(creds.map((c) => c.credId));
          const fresh = r.credentials.filter((c) => !have.has(c.credId));
          store.set("creds", [...creds, ...fresh]);
          toast(fresh.length ? `${fresh.length} new credential${fresh.length > 1 ? "s" : ""} added to the wallet.` : "Inbox is empty — no new credentials.", fresh.length ? "ok" : "");
          render();
        }),
    });

    const assetPanel = (vcEntry) =>
      S.assets.length === 0
        ? h("div", { class: "empty" }, h("strong", {}, "No protected datasets yet"), "Research Institute B needs to upload one first.")
        : S.assets.map((a) => {
            const result = S.lastVerification[a.assetId];
            return h(
              "div",
              { class: "panel" },
              h("div", { class: "spread" }, h("div", {}, h("h3", {}, a.name), h("p", { class: "muted small" }, "Owned by " + (a.ownerName || short(a.owner)) + ". Requires " + a.policy.credentialType + (a.policy.ruleText.length ? " and " + a.policy.ruleText.join(", ") : "") + ".")),
                h(
                  "div",
                  { class: "row" },
                  h("button", {
                    class: "btn",
                    type: "button",
                    text: "Request access",
                    disabled: !vcEntry,
                    onclick: (e) =>
                      busy(e.currentTarget, "Verifying…", async () => {
                        const { vp, result } = await present(S.signer, identity, vcEntry.vc, a.assetId);
                        S.lastPresentation = { vp, assetId: a.assetId };
                        S.lastVerification[a.assetId] = result;
                        if (result.verified) toast("Access granted on-chain until " + fmtDate(result.grant.expiresAt) + ".", "ok", result.grant.receipt.txHash);
                        else toast("Request rejected — see the failed checks.", "bad");
                        render();
                      }),
                  }),
                  h("button", { class: "btn ghost", type: "button", text: "Open dataset", onclick: (e) => busy(e.currentTarget, "Signing…", () => openDataset(a, identity)) })
                )
              ),
              result ? [h("div", { class: "verdict " + (result.verified ? "ok" : "bad") }, result.verified ? "Verified — access granted" : "Rejected", h("small", {}, result.verified ? "Expires " + fmtTime(result.grant.expiresAt) : (result.checks || []).filter((c) => !c.pass).length + " check(s) failed")), checklist(result.checks || [])] : null
            );
          });

    const active = creds[creds.length - 1];
    return h(
      "div",
      {},
      head,
      h(
        "div",
        { class: "grid-main" },
        h(
          "div",
          { class: "stack" },
          h("div", { class: "spread" }, h("h2", {}, "Credentials"), inboxBtn),
          creds.length === 0 ? h("div", { class: "empty" }, h("strong", {}, "No credentials yet"), "Ask University A to issue one, then check the inbox.") : creds.slice().reverse().map((c) => credentialDoc(c.vc, statusById[c.credId]))
        ),
        h(
          "section",
          { class: "panel" },
          h("h2", {}, "Identity"),
          h(
            "dl",
            { class: "kv section-tight" },
            h("dt", {}, "DID"),
            h("dd", { class: "mono" }, did.did),
            h("dt", {}, "Signing key"),
            h("dd", { class: "mono" }, did.controller),
            h("dt", {}, "On-chain"),
            h("dd", {}, did.anchored ? h("span", { class: "badge ok" }, "anchored") : h("span", { class: "badge bad" }, "not anchored"), " ", did.documentMatchesChain ? h("span", { class: "badge ok" }, "document hash matches") : null),
            h("dt", {}, "Key changes"),
            h("dd", {}, String(did.nonce) + " signed operation" + (did.nonce === 1 ? "" : "s"))
          ),
          h("p", { class: "hint section-tight" }, "Lost your phone? Rotating to a new key locks the old one out everywhere."),
          h("div", { class: "row section-tight" },
            h("button", {
              class: "btn ghost small",
              type: "button",
              text: "Rotate to a new device key",
              onclick: (e) =>
                busy(e.currentTarget, "Rotating…", async () => {
                  const pw = prompt("Enter the wallet password to re-encrypt the new key:");
                  if (!pw) return;
                  await ethers.Wallet.fromEncryptedJson(meta.keystore, pw).catch(() => { throw new Error("Wrong password."); });
                  const next = ethers.Wallet.createRandom();
                  const d = await api("GET", "/api/did/" + identity);
                  const digest = TP.controllerDigest({ chainId: S.session.chainId, registry: S.session.contracts.DIDRegistry, identity, newController: next.address, nonce: d.nonce });
                  const signature = await S.signer.signMessage(ethers.getBytes(digest));
                  const r = await api("POST", "/api/did/rotate", { address: identity, newController: next.address, signature });
                  const keystore = await ethers.encryptKeystoreJson({ address: next.address, privateKey: next.privateKey }, pw, { scrypt: { N: 1 << 14 } });
                  store.set("wallet", { ...meta, keystore });
                  S.signer = new ethers.Wallet(next.privateKey);
                  toast("Key rotated. The previous key can no longer sign for this DID.", "ok", r.receipt.txHash);
                  render();
                }),
            }),
            h("button", { class: "btn ghost small", type: "button", text: "Lock wallet", onclick: () => { S.signer = null; render(); } })
          )
        )
      ),
      h("section", { class: "section" }, h("h2", {}, "Protected datasets"), h("div", { class: "stack" }, assetPanel(active)))
    );
  };

  async function openDataset(asset, identity) {
    const r = await download(S.signer, identity, asset.assetId);
    if (r.status !== 200) {
      toast(r.body.error ? r.body.error.message : "Download failed", "bad");
      render();
      return;
    }
    const bytes = Uint8Array.from(atob(r.body.contentBase64), (c) => c.charCodeAt(0));
    const blob = new Blob([bytes], { type: r.body.mimeType });
    const url = URL.createObjectURL(blob);
    const text = /^text\/|json|csv/.test(r.body.mimeType) ? new TextDecoder().decode(bytes.slice(0, 4000)) : null;
    showModal(
      h(
        "div",
        { class: "modal-inner" },
        h("div", { class: "spread" }, h("h2", {}, asset.name), h("button", { class: "btn ghost small", type: "button", text: "Close", onclick: () => $("#modal").close() })),
        h("div", { class: "verdict ok" }, "Integrity verified", h("small", {}, "This access was recorded on-chain (tx " + short(r.body.auditReceipt.txHash, 8) + ").")),
        checklist(r.body.integrity.map((c) => ({ ...c, pass: c.pass }))),
        text ? h("div", { class: "preview" }, h("pre", {}, text)) : h("p", { class: "muted" }, "Binary file — " + bytes.length + " bytes."),
        h("div", {}, h("a", { class: "btn", href: url, download: r.body.filename }, "Save " + r.body.filename))
      )
    );
  }

  function showModal(node) {
    $("#modal-body").replaceChildren(node);
    $("#modal").showModal();
  }

  // ---------------------------------------------------------------- Research Institute B
  const SAMPLE_CSV =
    "sample_id,gene,expression_level,tissue,collected\nS-0001,BRCA1,2.31,breast,2026-03-14\nS-0002,TP53,0.87,lung,2026-03-14\nS-0003,EGFR,1.45,lung,2026-03-18\nS-0004,KRAS,3.02,colon,2026-03-21\nS-0005,MYC,1.12,blood,2026-04-02\n";

  views.institute = async () => {
    const assets = (await api("GET", "/api/assets")).assets;
    S.assets = assets;
    const uniA = S.session.orgs.universityA.address;
    const form = h(
      "form",
      { class: "form" },
      h("label", { class: "field full" }, h("span", {}, "Dataset name"), h("input", { name: "name", required: true, value: "Genomics Research Dataset 2026" })),
      h("label", { class: "field full" }, h("span", {}, "File"), h("input", { name: "file", type: "file" }), h("span", { class: "hint" }, "Leave empty to use a sample gene-expression CSV. Up to 10 MB.")),
      h("label", { class: "field" }, h("span", {}, "Required credential"), h("select", { name: "credentialType" }, h("option", { value: "ResearcherCredential" }, "Researcher credential"), h("option", { value: "StudentCredential" }, "Student credential"))),
      h("label", { class: "field" }, h("span", {}, "Trusted issuer"), h("select", { name: "issuer" }, h("option", { value: uniA }, "University A only"), h("option", { value: "" }, "Any consortium issuer"))),
      h("div", { class: "field full" }, h("span", {}, "Allowed roles"), h("div", { class: "checks-inline" }, ["Researcher", "Faculty", "Student", "Staff"].map((r) => h("label", {}, h("input", { type: "checkbox", name: "roles", value: r, checked: r === "Researcher" || r === "Faculty" }), r)))),
      h("label", { class: "field" }, h("span", {}, "Minimum clearance"), h("select", { name: "minClearance" }, [0, 1, 2, 3, 4, 5].map((l) => h("option", { value: l, selected: l === 2 }, "Level " + l)))),
      h("label", { class: "field" }, h("span", {}, "Access period (days)"), h("input", { name: "maxDays", type: "number", min: 1, max: 365, value: 30 })),
      h("div", { class: "full" }, h("button", { class: "btn", type: "submit" }, "Encrypt and register dataset"))
    );
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const f = new FormData(form);
      busy(form.querySelector("button"), "Encrypting and registering…", async () => {
        const file = f.get("file");
        let contentBase64, filename, mimeType;
        if (file && file.size) {
          const buf = new Uint8Array(await file.arrayBuffer());
          let bin = "";
          for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
          contentBase64 = btoa(bin);
          filename = file.name;
          mimeType = file.type || "application/octet-stream";
        } else {
          contentBase64 = btoa(SAMPLE_CSV);
          filename = "genomics_2026.csv";
          mimeType = "text/csv";
        }
        const roles = f.getAll("roles");
        const rules = [];
        if (roles.length) rules.push({ attr: "role", op: "in", value: roles });
        if (Number(f.get("minClearance")) > 0) rules.push({ attr: "clearanceLevel", op: "gte", value: Number(f.get("minClearance")) });
        const r = await api(
          "POST",
          "/api/assets",
          { name: f.get("name"), filename, mimeType, contentBase64, description: "", policy: { credentialType: f.get("credentialType"), requiredIssuer: f.get("issuer") || null, maxDays: Number(f.get("maxDays")), rules } },
          "instituteB"
        );
        toast("Dataset encrypted (AES-256-GCM), stored off-chain, hash and policy registered on-chain.", "ok", r.receipts[0].txHash);
        render();
      });
    });

    const assetBlocks = [];
    for (const a of assets) {
      const grants = (await api("GET", `/api/assets/${a.assetId}/grants`, null, "instituteB")).grants;
      assetBlocks.push(
        h(
          "section",
          { class: "panel" },
          h("div", { class: "spread" }, h("h3", {}, a.name), h("span", { class: "badge" }, "version " + a.version)),
          h(
            "dl",
            { class: "kv section-tight" },
            h("dt", {}, "Policy"),
            h("dd", {}, a.policy.credentialType + " from " + (a.policy.requiredIssuerName || "any trusted issuer") + ", up to " + a.policy.maxDays + " days"),
            h("dt", {}, "Attribute rules"),
            h("dd", {}, a.policy.ruleText.length ? a.policy.ruleText.join("; ") : "none"),
            h("dt", {}, "SHA-256 on-chain"),
            h("dd", { class: "mono" }, a.contentHash),
            h("dt", {}, "Encrypted copy"),
            h("dd", { class: "mono" }, a.cid)
          ),
          h("h3", { class: "section-tight" }, "Access grants"),
          grants.length === 0
            ? h("p", { class: "muted small" }, "No one has been granted access yet.")
            : h(
                "table",
                { class: "table" },
                h("tbody", {},
                  grants.map((g) =>
                    h(
                      "tr",
                      {},
                      h("td", {}, g.label || short(g.grantee), h("div", { class: "mono muted" }, short(g.grantee, 6))),
                      h("td", {}, "until " + fmtDate(g.expiresAt)),
                      h("td", {}, h("span", { class: "badge " + (g.status === "Granted" ? "ok" : "bad") }, g.status)),
                      h(
                        "td",
                        {},
                        g.status === "Granted"
                          ? h("button", {
                              class: "btn danger small",
                              type: "button",
                              text: "Revoke access",
                              onclick: (e) =>
                                busy(e.currentTarget, "Revoking…", async () => {
                                  const r = await api("POST", `/api/assets/${a.assetId}/revoke-access`, { grantee: g.grantee, reason: "Project ended" }, "instituteB");
                                  toast("Access revoked on-chain.", "ok", r.receipt.txHash);
                                  render();
                                }),
                            })
                          : null
                      )
                    )
                  )
                )
              )
        )
      );
    }

    return h(
      "div",
      {},
      h("div", { class: "view-head" }, h("div", {}, h("h1", {}, "Research Institute B"), h("p", { class: "lede" }, "Publish protected datasets and decide who may open them. Files are encrypted before storage; the blockchain holds their fingerprint, the access policy and every grant."))),
      h("div", { class: "grid-main" }, h("div", { class: "stack" }, assetBlocks.length ? assetBlocks : h("div", { class: "empty" }, h("strong", {}, "No datasets yet"), "Upload one with the form to create a protected asset.")), h("section", { class: "panel" }, h("h2", {}, "Upload a protected dataset"), h("div", { class: "section-tight" }, form)))
    );
  };

  // ---------------------------------------------------------------- Attack lab
  async function getMallory() {
    if (S.mallory) return S.mallory;
    const w = ethers.Wallet.createRandom();
    await anchorDid(w, w.address, "Mallory (attacker)");
    S.mallory = w;
    return w;
  }

  const ATTACKS = [
    {
      id: "forged",
      title: "Forge a credential",
      who: "Mallory writes her own Researcher credential naming University A as issuer and signs it with her key.",
      defence: "Issuer signature check and on-chain credential registry",
      needs: ["vc", "asset"],
      run: async (ctx) => {
        const m = await getMallory();
        const vc = JSON.parse(JSON.stringify(ctx.vc));
        vc.credentialSubject = { ...vc.credentialSubject, id: didOf(m.address), name: "Mallory" };
        vc.proof.proofValue = await m.signMessage(ethers.getBytes(TP.credentialId(vc)));
        const { result } = await present(m, m.address, vc, ctx.asset.assetId);
        return { blocked: !result.verified, checks: result.checks };
      },
    },
    {
      id: "tamper",
      title: "Edit a real credential",
      who: "Jane raises her own clearance level from 3 to 5 inside a genuine credential.",
      defence: "Credential hash and issuer signature no longer match",
      needs: ["vc", "asset", "signer"],
      run: async (ctx) => {
        const vc = JSON.parse(JSON.stringify(ctx.vc));
        vc.credentialSubject.clearanceLevel = 5;
        const { result } = await present(S.signer, ctx.identity, vc, ctx.asset.assetId);
        return { blocked: !result.verified, checks: result.checks };
      },
    },
    {
      id: "stolen",
      title: "Use a stolen credential",
      who: "Mallory copies Jane's credential file and presents it as Jane, signing with her own key.",
      defence: "Holder binding: the presentation must be signed by Jane's DID key",
      needs: ["vc", "asset"],
      run: async (ctx) => {
        const m = await getMallory();
        const vp = await buildPresentation(m, ctx.identity, ctx.vc, ctx.asset.assetId);
        const r = await apiRaw("POST", "/api/verifier/presentations", { assetId: ctx.asset.assetId, presentation: vp });
        return { blocked: !r.body.verified, checks: r.body.checks };
      },
    },
    {
      id: "replay",
      title: "Replay a captured request",
      who: "Mallory intercepts Jane's last successful presentation and sends it again.",
      defence: "One-time challenge nonce, burned on first use",
      needs: ["presentation"],
      run: async () => {
        const r = await apiRaw("POST", "/api/verifier/presentations", { assetId: S.lastPresentation.assetId, presentation: S.lastPresentation.vp });
        return { blocked: !r.body.verified, checks: r.body.checks };
      },
    },
    {
      id: "nogrant",
      title: "Download without permission",
      who: "Mallory signs a perfectly valid login and asks for the dataset.",
      defence: "Live on-chain access check (AccessPolicy.accessStatus)",
      needs: ["asset"],
      run: async (ctx) => {
        const m = await getMallory();
        const r = await download(m, m.address, ctx.asset.assetId);
        return { blocked: r.status !== 200, message: r.body.error ? r.body.error.message : "file served" };
      },
    },
    {
      id: "storage",
      title: "Tamper with the storage node",
      who: "An attacker with disk access flips bytes in the encrypted dataset file.",
      defence: "Content addressing, AES-GCM authentication and on-chain hash",
      needs: ["asset", "signer", "grant"],
      run: async (ctx) => {
        await api("POST", "/api/attack/tamper-storage", { assetId: ctx.asset.assetId });
        const r = await download(S.signer, ctx.identity, ctx.asset.assetId);
        await api("POST", "/api/attack/tamper-storage", { assetId: ctx.asset.assetId, restore: true });
        return { blocked: r.status !== 200, message: (r.body.error ? r.body.error.message : "file served") + " (storage restored afterwards)" };
      },
    },
    {
      id: "rogue",
      title: "Compromise the verifier's server",
      who: "Institute B's backend is hacked and tries to grant Mallory access with a made-up credential.",
      defence: "The AccessPolicy contract re-verifies the credential on-chain",
      needs: ["asset"],
      run: async (ctx) => {
        const m = await getMallory();
        const r = await api("POST", "/api/attack/rogue-grant", { assetId: ctx.asset.assetId, grantee: m.address });
        return { blocked: r.reverted, message: r.reverted ? "Contract reverted with " + r.revert.name : "grant succeeded" };
      },
    },
    {
      id: "outsider",
      title: "Write directly to the blockchain",
      who: "Mallory calls CredentialRegistry.issue herself to mint a credential.",
      defence: "On-chain RBAC: only active ISSUER members may issue",
      needs: [],
      run: async () => {
        const m = await getMallory();
        const r = await api("POST", "/api/attack/unauthorized-issue", { from: m.address });
        return { blocked: r.reverted, message: r.reverted ? "Contract reverted with " + r.revert.name : "issue succeeded" };
      },
    },
    {
      id: "privilege",
      title: "Escalate privileges on the API",
      who: "Someone with Institute B's API key tries to issue credentials through University A's endpoint.",
      defence: "Per-organisation API authorisation",
      needs: [],
      run: async () => {
        try {
          await api("POST", "/api/issuer/credentials", { subject: ethers.Wallet.createRandom().address, claims: { name: "x", role: "Researcher", department: "x" } }, "instituteB");
          return { blocked: false, message: "request accepted" };
        } catch (e) {
          return { blocked: e.status === 403, message: "HTTP " + e.status + ": " + e.message };
        }
      },
    },
  ];

  views.attacks = async () => {
    S.assets = (await api("GET", "/api/assets")).assets;
    const creds = walletCreds();
    const ctx = { vc: creds.length ? creds[creds.length - 1].vc : null, asset: S.assets[0] || null, identity: janeIdentity() };
    let hasGrant = false;
    if (ctx.asset && ctx.identity) {
      const g = (await api("GET", `/api/assets/${ctx.asset.assetId}/grants`, null, "instituteB")).grants;
      hasGrant = g.some((x) => x.grantee.toLowerCase() === ctx.identity.toLowerCase() && x.status === "Granted");
    }
    const missing = (a) =>
      a.needs
        .map((n) => ({
          vc: !ctx.vc && "Jane needs a credential in her wallet",
          asset: !ctx.asset && "Institute B needs to upload a dataset",
          signer: !S.signer && "Unlock Jane's wallet",
          presentation: !S.lastPresentation && "Jane must request access once first",
          grant: !hasGrant && "Jane needs an active access grant",
        })[n])
        .filter(Boolean);

    const runAll = h("button", {
      class: "btn",
      type: "button",
      text: "Run all available attacks",
      onclick: (e) =>
        busy(e.currentTarget, "Attacking…", async () => {
          for (const a of ATTACKS) if (!missing(a).length) S.attackResults[a.id] = await a.run(ctx).catch((err) => ({ blocked: true, message: err.message }));
          render();
        }),
    });

    const ran = Object.values(S.attackResults);
    return h(
      "div",
      {},
      h(
        "div",
        { class: "view-head" },
        h("div", {}, h("h1", {}, "Attack lab"), h("p", { class: "lede" }, "Each card is a real attack against the running system: forged or edited credentials, stolen identities, replays, tampered storage and a hacked server. Each result names the security control that stopped it.")),
        h("div", { class: "stack" }, runAll, ran.length ? h("span", { class: "small " + (ran.every((r) => r.blocked) ? "muted" : "") }, ran.filter((r) => r.blocked).length + " of " + ran.length + " attacks blocked") : null)
      ),
      h(
        "div",
        { class: "attacks" },
        ATTACKS.map((a) => {
          const res = S.attackResults[a.id];
          const miss = missing(a);
          return h(
            "article",
            { class: "panel attack" + (res ? (res.blocked ? " blocked" : " breached") : "") },
            h("div", { class: "spread" }, h("h3", {}, a.title), res ? h("span", { class: "badge " + (res.blocked ? "ok" : "bad") }, res.blocked ? "Blocked" : "Breached") : null),
            h("p", { class: "who" }, a.who),
            h("p", { class: "defence" }, h("b", {}, "Defence: "), a.defence),
            res && res.checks ? h("div", { class: "result" }, checklist(res.checks.filter((c) => !c.pass))) : null,
            res && res.message ? h("p", { class: "small result" }, res.message) : null,
            miss.length ? h("p", { class: "hint" }, "Needs: " + miss.join("; ") + ".") : null,
            h("button", {
              class: "btn ghost small",
              type: "button",
              text: res ? "Run again" : "Run attack",
              disabled: miss.length > 0,
              onclick: (e) =>
                busy(e.currentTarget, "Attacking…", async () => {
                  S.attackResults[a.id] = await a.run(ctx);
                  render();
                }),
            })
          );
        })
      )
    );
  };

  // ---------------------------------------------------------------- Audit trail
  let auditFilter = "all";
  const ROLE_NAMES = Object.fromEntries(["GOVERNOR", "ISSUER", "VERIFIER", "AUDITOR"].map((r) => [ethers.id(r), r.toLowerCase()]));
  const TYPE_NAMES = Object.fromEntries(["ResearcherCredential", "StudentCredential"].map((t) => [ethers.id(t), t]));

  function describeEvent(e) {
    const L = (k) => (e.labels && e.labels[k]) || short(e.args[k]);
    const b = (s) => h("b", {}, s);
    switch (e.event) {
      case "OrganizationRegistered": return ["identity", [b(e.args.name), " joined the consortium"]];
      case "RoleGranted": return ["identity", [b(L("account")), " was given the ", b(ROLE_NAMES[e.args.role] || "unknown"), " role"]];
      case "RoleRevoked": return ["identity", [b(L("account")), " lost the ", ROLE_NAMES[e.args.role] || "unknown", " role"]];
      case "OrganizationSuspended": return ["denied", [b(L("org")), " was suspended: " + e.args.reason]];
      case "DIDAnchored": return ["identity", ["DID document anchored for ", b(L("identity"))]];
      case "DIDControllerChanged": return ["identity", ["Signing key rotated for ", b(L("identity"))]];
      case "DIDDeactivated": return ["denied", ["DID deactivated: ", b(L("identity"))]];
      case "CredentialIssued": return ["credential", [b(L("issuer")), " issued a ", TYPE_NAMES[e.args.credType] || "credential", " to ", b(L("subject"))]];
      case "CredentialRevoked": return ["denied", [b(L("revokedBy")), " revoked the ", L("credId"), ": " + e.args.reason]];
      case "AssetRegistered": return ["asset", [b(L("owner")), " registered ", b(e.args.name)]];
      case "AssetUpdated": return ["asset", ["New version of ", b(L("assetId"))]];
      case "AssetTransferred": return ["asset", [b(L("assetId")), " transferred to ", b(L("to"))]];
      case "PolicySet": return ["asset", ["Access policy set for ", b(L("assetId")), " (max " + Number(e.args.maxDuration) / DAY + " days)"]];
      case "AccessGranted": return ["access", [b(L("grantee")), " was granted access to ", b(L("assetId")), " until " + fmtDate(Number(e.args.expiresAt))]];
      case "AccessRevoked": return ["denied", ["Access to ", b(L("assetId")), " revoked for ", b(L("grantee")), ": " + e.args.reason]];
      case "AccessUsed": return ["access", [b(L("user")), " opened ", b(L("assetId"))]];
      case "AccessDenied": return ["denied", ["Blocked ", b(L("user")), " on ", b(L("assetId")), ": " + e.args.reason]];
      default: return ["identity", [e.event]];
    }
  }

  views.audit = async () => {
    const events = (await api("GET", "/api/audit")).events;
    const assets = (await api("GET", "/api/assets")).assets;
    const filters = [["all", "All"], ["identity", "Identity"], ["credential", "Credentials"], ["asset", "Assets"], ["access", "Access"], ["denied", "Blocked and revoked"]];
    const rows = events.map((e) => ({ e, d: describeEvent(e) })).filter((x) => auditFilter === "all" || x.d[0] === auditFilter);

    const integrity = h("div", { class: "stack" });
    for (const a of assets) {
      const out = h("div", {});
      integrity.append(
        h(
          "div",
          { class: "panel" },
          h("div", { class: "spread" }, h("div", {}, h("h3", {}, a.name), h("p", { class: "muted small" }, "Recomputes the file hash from storage and compares it with the blockchain.")),
            h("button", {
              class: "btn ghost small",
              type: "button",
              text: "Check integrity",
              onclick: (ev) =>
                busy(ev.currentTarget, "Checking…", async () => {
                  const r = await api("GET", `/api/audit/assets/${a.assetId}/integrity`, null, "auditor");
                  out.replaceChildren(h("div", { class: "verdict " + (r.ok ? "ok" : "bad") }, r.ok ? "Intact — matches the on-chain record" : "Integrity failure"), checklist(r.checks));
                }),
            })
          ),
          out
        )
      );
    }

    return h(
      "div",
      {},
      h("div", { class: "view-head" }, h("div", {}, h("h1", {}, "Audit trail"), h("p", { class: "lede" }, "Every identity, credential, policy and access event, read straight from the smart-contract logs. Entries cannot be edited or deleted — changing one would change every later block hash."))),
      h(
        "div",
        { class: "grid-main" },
        h(
          "section",
          { class: "panel" },
          h("div", { class: "spread" }, h("h2", {}, events.length + " on-chain events"), h("div", { class: "filters", role: "group", "aria-label": "Filter events" }, filters.map(([k, label]) => h("button", { class: "chip", type: "button", "aria-pressed": String(auditFilter === k), text: label, onclick: () => { auditFilter = k; render(); } })))),
          rows.length === 0
            ? h("div", { class: "empty section-tight" }, h("strong", {}, "No events in this category"), "Run the walkthrough or the attack lab to generate some.")
            : h(
                "ol",
                { class: "timeline section-tight" },
                rows.map(({ e, d }) =>
                  h("li", { class: "event" + (d[0] === "denied" ? " denied" : "") }, h("time", { datetime: new Date(e.timestamp * 1000).toISOString() }, fmtTime(e.timestamp)), h("div", { class: "what" }, h("span", { class: "event-kind k-" + d[0], "aria-hidden": "true" }), d[1]), h("div", { class: "meta" }, h("div", {}, "block " + e.blockNumber), h("div", { class: "mono" }, short(e.txHash, 6))))
                )
              )
        ),
        h("section", { class: "stack" }, h("h2", {}, "Dataset integrity"), assets.length ? integrity : h("div", { class: "empty" }, h("strong", {}, "No datasets to check"), "Upload one in Research Institute B."))
      )
    );
  };

  // ================================================================ router
  let renderSeq = 0;
  async function render() {
    const name = (location.hash || "#overview").slice(1);
    const view = views[name] ? name : "overview";
    for (const a of document.querySelectorAll("#nav a")) {
      if (a.dataset.view === view) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
    const seq = ++renderSeq;
    try {
      const node = await views[view]();
      if (seq !== renderSeq) return;
      $("#main").replaceChildren(node);
    } catch (e) {
      console.error(e);
      if (seq !== renderSeq) return;
      $("#main").replaceChildren(h("div", { class: "empty" }, h("strong", {}, "Could not load this view"), e.message, h("div", { class: "section-tight" }, h("button", { class: "btn ghost small", type: "button", text: "Try again", onclick: render }))));
    }
    refreshNetwork();
  }

  window.addEventListener("hashchange", () => {
    render();
    $("#main").focus({ preventScroll: true });
    window.scrollTo(0, 0);
  });

  $("#time-travel").addEventListener("click", (e) =>
    busy(e.currentTarget, "Advancing…", async () => {
      const r = await api("POST", "/api/demo/time-travel", { days: 31 });
      toast("Blockchain clock moved to " + fmtTime(r.chainTime) + ". Grants older than 30 days have now expired.", "ok");
      render();
    })
  );

  (async function boot() {
    try {
      S.session = await api("GET", "/api/demo/session");
    } catch (e) {
      $("#main").replaceChildren(h("div", { class: "empty" }, h("strong", {}, "Gateway not reachable"), "Start the prototype with: node scripts/start.js"));
      return;
    }
    setInterval(refreshNetwork, 5000);
    render();
  })();
})();
