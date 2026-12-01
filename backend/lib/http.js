/* Tiny dependency-free HTTP toolkit: router, JSON bodies, static files, security headers,
 * per-IP rate limiting and organization API-key auth. */
const fs = require("fs");
const path = require("path");
const { AppError, unauthorized, forbidden } = require("./errors");
const { safeEqual, randomToken } = require("./crypto");
const config = require("./config");

// ---------------------------------------------------------------- security headers
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'self'",
].join("; ");

function securityHeaders(res) {
  res.setHeader("Content-Security-Policy", CSP);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
}

function sendJson(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(data);
}

// ---------------------------------------------------------------- rate limiting (token bucket per IP + bucket)
const buckets = new Map();
function rateLimit(req, bucket, perMinute) {
  const ip = req.socket.remoteAddress || "unknown";
  const key = bucket + "|" + ip;
  const now = Date.now();
  const b = buckets.get(key) || { tokens: perMinute, ts: now };
  b.tokens = Math.min(perMinute, b.tokens + ((now - b.ts) / 60000) * perMinute);
  b.ts = now;
  if (b.tokens < 1) throw new AppError(429, "RATE_LIMITED", "Too many requests — slow down");
  b.tokens -= 1;
  buckets.set(key, b);
}

// ---------------------------------------------------------------- body parsing
function readJson(req, limit) {
  return new Promise((resolve, reject) => {
    if (req.method === "GET" || req.method === "HEAD") return resolve({});
    const type = req.headers["content-type"] || "";
    if (!type.startsWith("application/json")) return reject(new AppError(415, "UNSUPPORTED_MEDIA", "Expected application/json"));
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > limit) {
        reject(new AppError(413, "PAYLOAD_TOO_LARGE", "Request body too large"));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => {
      try {
        const txt = Buffer.concat(chunks).toString("utf8");
        resolve(txt ? JSON.parse(txt) : {});
      } catch (_) {
        reject(new AppError(400, "BAD_JSON", "Malformed JSON body"));
      }
    });
    req.on("error", reject);
  });
}

// ---------------------------------------------------------------- org API keys
const KEYS_FILE = path.join(config.DATA_DIR, "org-keys.json");
let orgKeys = null;
function loadOrgKeys() {
  if (orgKeys) return orgKeys;
  if (fs.existsSync(KEYS_FILE)) orgKeys = JSON.parse(fs.readFileSync(KEYS_FILE, "utf8"));
  else {
    orgKeys = Object.fromEntries(Object.keys(config.ORGS).map((id) => [id, "tid_" + id + "_" + randomToken(24)]));
    fs.mkdirSync(config.DATA_DIR, { recursive: true });
    fs.writeFileSync(KEYS_FILE, JSON.stringify(orgKeys, null, 1), { mode: 0o600 });
  }
  return orgKeys;
}

/** Returns the authenticated org id; throws unless it is one of `allowed`. */
function requireOrg(req, allowed) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7).trim() : "";
  if (!token) throw unauthorized("Organization API key required (Authorization: Bearer …)");
  const keys = loadOrgKeys();
  const orgId = Object.keys(keys).find((id) => safeEqual(keys[id], token));
  if (!orgId) throw unauthorized("Invalid API key");
  if (!allowed.includes(orgId)) throw forbidden(`${config.ORGS[orgId].name} is not permitted to call this endpoint`);
  return orgId;
}

// ---------------------------------------------------------------- router
function createRouter() {
  const routes = [];
  const add = (method, pattern, handler, opts = {}) => {
    const keys = [];
    const re = new RegExp("^" + pattern.replace(/:([a-zA-Z]+)/g, (_, k) => (keys.push(k), "([^/]+)")) + "$");
    routes.push({ method, re, keys, handler, opts });
  };
  const match = (method, pathname) => {
    for (const r of routes) {
      if (r.method !== method) continue;
      const m = r.re.exec(pathname);
      if (m) return { route: r, params: Object.fromEntries(r.keys.map((k, i) => [k, decodeURIComponent(m[i + 1])])) };
    }
    return null;
  };
  return {
    get: (p, h, o) => add("GET", p, h, o),
    post: (p, h, o) => add("POST", p, h, o),
    match,
  };
}

// ---------------------------------------------------------------- static files
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon" };

function serveStatic(res, baseDir, relPath) {
  const target = path.resolve(baseDir, "." + path.posix.normalize("/" + relPath));
  if (!target.startsWith(path.resolve(baseDir) + path.sep) && target !== path.resolve(baseDir)) return false; // traversal guard
  if (!fs.existsSync(target) || !fs.statSync(target).isFile()) return false;
  res.writeHead(200, { "Content-Type": MIME[path.extname(target)] || "application/octet-stream", "Cache-Control": "no-cache" });
  fs.createReadStream(target).pipe(res);
  return true;
}

module.exports = { securityHeaders, sendJson, rateLimit, readJson, requireOrg, loadOrgKeys, createRouter, serveStatic };
