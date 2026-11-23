// flareway relay: serves a fixed workers.dev URL by forwarding every request to the current tunnel hostname.
// Bindings: TARGET, and optional RELAY_SECRET / TCP_SECRET / SSH_SECRET / ACCESS_POLICY encrypted text.
const OFFLINE_HTML = `<!doctype html><meta charset="utf-8"><title>Tunnel offline</title>
<body style="font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem">
<h1>Tunnel offline</h1><p>The flareway connector behind this address is not running right now.</p></body>`;

const CONNECTOR_MARKER = "x-flareway-connector";
const RELAY_SECRET_HEADER = "x-flareway-relay-secret";
const RELAY_HOST_HEADER = "x-flareway-relay-host";
const TCP_SECRET_HEADER = "x-flareway-tcp-secret";
const CARRIER_TOKEN_HEADER = "x-flareway-carrier-token";
const CARRIER_POP_HEADER = "x-flareway-carrier-pop";
const CLIENT_SUB_HEADER = "x-flareway-client-sub";
const CLIENT_AUTH_HEADER = "x-flareway-client-auth";
const CLIENT_JTI_HEADER = "x-flareway-client-jti";
const CLIENT_KID_HEADER = "x-flareway-client-kid";
const CLIENT_IAT_HEADER = "x-flareway-client-iat";
const CLIENT_IP_HEADER = "x-flareway-client-ip";

const STRIPPED_HEADERS = [
  RELAY_SECRET_HEADER,
  RELAY_HOST_HEADER,
  TCP_SECRET_HEADER,
  CARRIER_TOKEN_HEADER,
  CARRIER_POP_HEADER,
  CLIENT_SUB_HEADER,
  CLIENT_AUTH_HEADER,
  CLIENT_JTI_HEADER,
  CLIENT_KID_HEADER,
  CLIENT_IAT_HEADER,
];

const SSH_PATH = "/.flareway/ssh";
const TCP_PATH_PREFIX = "/.flareway/tcp";
const TCP_NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TOKEN_ISSUER = "flareway";
const TOKEN_TYP = "flareway-cap+jwt";
const POP_VERSION = "v1";
const POP_DOMAIN = "flareway-pop-v1";
const CLOCK_SKEW_SECS = 30;
const MAX_TTL_SECS = 365 * 24 * 60 * 60;
const MAX_TOKEN_BYTES = 4096;
const POP_REPLAY_WINDOW_SECS = 60;
const MAX_SEEN_NONCES = 2048;
const MAX_CACHED_KEYS = 256;
const UINT_RE = /^(?:0|[1-9]\d*)$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
// Why: matches flareway-auth Subject and MailRule 320-byte ASCII email length cap.
const SUBJECT_RE = /^[\x21-\x7e]{1,320}$/;
const TOKEN_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

/** @type {string | undefined} */
let cachedPolicyRaw;
/** @type {ParsedPolicy | null | undefined} */
let cachedPolicy;
/** @type {Map<string, Promise<CryptoKey>>} */
const keyCache = new Map();
/** @type {Map<string, number>} */
const seenNonces = new Map();

/**
 * @typedef {{
 *   i: Record<string, string>,
 *   k: Record<string, { s: string, p: string, c: string[] }>,
 *   rs: Set<string>,
 *   rj: Set<string>,
 *   nb: Record<string, number>,
 * }} ParsedPolicy
 */

/**
 * @typedef {{
 *   sub: string,
 *   auth: "shared-secret" | "token" | "pubkey",
 *   jti?: string,
 *   kid?: string,
 *   iat?: string,
 * }} CarrierIdentity
 */

export default {
  /**
   * @param {Request} request
   * @param {{TARGET: string, RELAY_SECRET?: string, TCP_SECRET?: string, SSH_SECRET?: string, ACCESS_POLICY?: string}} env
   * @returns {Promise<Response>}
   */
  async fetch(request, env) {
    const inbound = new URL(request.url);
    const expectedSecret = expectedCarrierSecret(inbound.pathname, env);
    let policy = null;
    if (env.ACCESS_POLICY) {
      policy = getPolicy(env.ACCESS_POLICY);
      if (!policy) {
        return forbidden("Invalid carrier access policy\n");
      }
    }

    /** @type {CarrierIdentity | null} */
    let identity = null;
    if (isCarrierPath(inbound.pathname) && (expectedSecret || policy)) {
      const route = carrierRoute(inbound.pathname);
      if (!route) {
        return forbidden("Carrier authentication required\n");
      }
      identity = await authorizeCarrier(request.headers, inbound, route, expectedSecret, policy);
      if (!identity) {
        return forbidden("Carrier authentication required\n");
      }
    }

    const target = new URL(env.TARGET);
    const upstream = upstreamUrl(inbound, target);
    const headers = new Headers(request.headers);
    for (const name of STRIPPED_HEADERS) {
      headers.delete(name);
    }
    headers.delete(CLIENT_IP_HEADER);
    if (env.RELAY_SECRET) {
      headers.set(RELAY_SECRET_HEADER, env.RELAY_SECRET);
      headers.set(RELAY_HOST_HEADER, inbound.host);
    }
    if (identity) {
      headers.set(CLIENT_SUB_HEADER, identity.sub);
      headers.set(CLIENT_AUTH_HEADER, identity.auth);
      if (identity.jti) headers.set(CLIENT_JTI_HEADER, identity.jti);
      if (identity.kid) headers.set(CLIENT_KID_HEADER, identity.kid);
      if (identity.iat) headers.set(CLIENT_IAT_HEADER, identity.iat);
    }
    headers.set("x-forwarded-host", inbound.host);
    headers.set("x-forwarded-proto", "https");
    const client = request.headers.get("cf-connecting-ip");
    if (client) headers.set(CLIENT_IP_HEADER, client);

    let response;
    try {
      response = await fetch(new Request(upstream, request), { headers, redirect: "manual" });
    } catch (err) {
      return offline(`fetch failed: ${err}`);
    }
    // WebSocket upgrades must be returned untouched.
    if (response.status === 101 || response.webSocket) return response;
    // Every connector response carries the marker; anything else is Cloudflare's page for a disconnected tunnel.
    if (!response.headers.has(CONNECTOR_MARKER)) {
      return offline(`upstream ${response.status} without connector marker, cf-ray ${response.headers.get("cf-ray")}`);
    }

    const forwarded = new Response(response.body, response);
    forwarded.headers.delete(CONNECTOR_MARKER);
    const location = forwarded.headers.get("location");
    if (location) forwarded.headers.set("location", rehome(location, upstream, target, inbound));
    return forwarded;
  },
};

/** @param {string} message @returns {Response} */
function forbidden(message) {
  return new Response(message, { status: 403, headers: { "cache-control": "no-store" } });
}

/** @param {string} path @param {string} prefix @returns {boolean} */
function matchesPrefix(path, prefix) {
  return path === prefix || path.startsWith(`${prefix}/`);
}

/** @param {string} path @returns {boolean} */
function isCarrierPath(path) {
  return matchesPrefix(path, SSH_PATH) || matchesPrefix(path, TCP_PATH_PREFIX);
}

/** @param {string} path @returns {string | null} */
function carrierRoute(path) {
  if (matchesPrefix(path, SSH_PATH)) {
    return "ssh";
  }
  if (!path.startsWith(`${TCP_PATH_PREFIX}/`)) {
    return null;
  }
  const rest = path.slice(TCP_PATH_PREFIX.length + 1);
  const slash = rest.indexOf("/");
  const name = slash === -1 ? rest : rest.slice(0, slash);
  return TCP_NAME_RE.test(name) ? `tcp:${name}` : null;
}

/**
 * @param {string} path
 * @param {{TCP_SECRET?: string, SSH_SECRET?: string}} env
 * @returns {string | null}
 */
function expectedCarrierSecret(path, env) {
  if (matchesPrefix(path, SSH_PATH)) {
    return env.SSH_SECRET || env.TCP_SECRET || null;
  }
  if (matchesPrefix(path, TCP_PATH_PREFIX)) {
    return env.TCP_SECRET || null;
  }
  return null;
}

/** @param {string} raw @returns {ParsedPolicy | null} */
function getPolicy(raw) {
  if (raw === cachedPolicyRaw) {
    return cachedPolicy ?? null;
  }
  let parsed = null;
  try {
    const doc = JSON.parse(raw);
    if (isPlainObject(doc) && doc.v === 1 && isPlainObject(doc.i) && isPlainObject(doc.k)) {
      const rs = new Set(Array.isArray(doc.rs) ? doc.rs.filter((x) => typeof x === "string") : []);
      const rj = new Set(Array.isArray(doc.rj) ? doc.rj.filter((x) => typeof x === "string") : []);
      const nb = isPlainObject(doc.nb) ? doc.nb : {};
      parsed = { i: doc.i, k: doc.k, rs, rj, nb };
    }
  } catch {
    parsed = null;
  }
  cachedPolicyRaw = raw;
  cachedPolicy = parsed;
  return parsed;
}

/** @param {unknown} value @returns {value is Record<string, any>} */
function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * @param {Headers} headers
 * @param {URL} inbound
 * @param {string} route
 * @param {string | null} expectedSecret
 * @param {ParsedPolicy | null} policy
 * @returns {Promise<CarrierIdentity | null>}
 */
async function authorizeCarrier(headers, inbound, route, expectedSecret, policy) {
  const secretHeader = headers.get(TCP_SECRET_HEADER);
  const tokenHeader = headers.get(CARRIER_TOKEN_HEADER);
  const popHeader = headers.get(CARRIER_POP_HEADER);
  const presented = [secretHeader, tokenHeader, popHeader].filter((v) => v !== null && v !== "");
  if (presented.length !== 1) {
    return null;
  }
  if (secretHeader) {
    if (!expectedSecret || !(await sameSecret(secretHeader, expectedSecret))) {
      return null;
    }
    return { sub: "shared-secret", auth: "shared-secret" };
  }
  if (!policy) {
    return null;
  }
  const nowSecs = Math.floor(Date.now() / 1000);
  if (tokenHeader) {
    return verifyToken(tokenHeader, inbound.host.toLowerCase(), route, policy, nowSecs);
  }
  if (popHeader) {
    return verifyPop(popHeader, inbound.host.toLowerCase(), inbound.pathname, route, policy, nowSecs);
  }
  return null;
}

/**
 * @param {string} token
 * @param {string} expectedHost
 * @param {string} route
 * @param {ParsedPolicy} policy
 * @param {number} nowSecs
 * @returns {Promise<CarrierIdentity | null>}
 */
async function verifyToken(token, expectedHost, route, policy, nowSecs) {
  if (token.length === 0 || token.length > MAX_TOKEN_BYTES || token.includes(",")) {
    return null;
  }
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return null;
  }
  const [headerB64, claimsB64, sigB64] = parts;
  const header = decodeJsonPart(headerB64);
  if (!isPlainObject(header)) {
    return null;
  }
  if (
    header.alg !== "EdDSA" ||
    header.typ !== TOKEN_TYP ||
    typeof header.kid !== "string" ||
    header.jwk !== undefined ||
    header.jku !== undefined ||
    header.crit !== undefined
  ) {
    return null;
  }
  if (!Object.hasOwn(policy.i, header.kid)) {
    return null;
  }
  const pubB64 = policy.i[header.kid];
  if (typeof pubB64 !== "string") {
    return null;
  }

  const claims = decodeJsonPart(claimsB64);
  if (!isPlainObject(claims)) {
    return null;
  }
  if (
    claims.iss !== TOKEN_ISSUER ||
    claims.aud !== expectedHost ||
    typeof claims.sub !== "string" ||
    !SUBJECT_RE.test(claims.sub) ||
    typeof claims.jti !== "string" ||
    !TOKEN_ID_RE.test(claims.jti) ||
    !Number.isSafeInteger(claims.iat) ||
    !Number.isSafeInteger(claims.exp) ||
    claims.iat < 0 ||
    claims.exp <= claims.iat ||
    claims.exp - claims.iat > MAX_TTL_SECS ||
    claims.exp <= nowSecs ||
    claims.iat > nowSecs + CLOCK_SKEW_SECS
  ) {
    return null;
  }
  if (
    !Array.isArray(claims.scopes) ||
    claims.scopes.length === 0 ||
    !claims.scopes.some((scope) => typeof scope === "string" && scopeMatchesRoute(scope, route))
  ) {
    return null;
  }
  if (policy.rs.has(claims.sub) || policy.rj.has(claims.jti)) {
    return null;
  }
  if (Object.hasOwn(policy.nb, claims.sub) && claims.iat < policy.nb[claims.sub]) {
    return null;
  }

  const sigBytes = decodeBase64Url(sigB64);
  if (!sigBytes || sigBytes.length !== 64 || encodeBase64Url(sigBytes) !== sigB64) {
    return null;
  }
  const signingInput = textEncoder.encode(`${headerB64}.${claimsB64}`);
  const ok = await verifyEd25519(pubB64, sigBytes, signingInput);
  if (!ok) {
    return null;
  }
  return {
    sub: claims.sub,
    auth: "token",
    jti: claims.jti,
    kid: header.kid,
    iat: String(claims.iat),
  };
}

/**
 * @param {string} header
 * @param {string} expectedHost
 * @param {string} pathname
 * @param {string} route
 * @param {ParsedPolicy} policy
 * @param {number} nowSecs
 * @returns {Promise<CarrierIdentity | null>}
 */
async function verifyPop(header, expectedHost, pathname, route, policy, nowSecs) {
  if (header.includes(",")) {
    return null;
  }
  const parts = header.split(".");
  if (parts.length !== 5) {
    return null;
  }
  const [version, kid, tsText, nonceB64, sigB64] = parts;
  if (version !== POP_VERSION || !kid || !UINT_RE.test(tsText)) {
    return null;
  }
  const ts = Number(tsText);
  if (!Number.isSafeInteger(ts) || Math.abs(nowSecs - ts) > CLOCK_SKEW_SECS) {
    return null;
  }
  if (!Object.hasOwn(policy.k, kid)) {
    return null;
  }
  const keyEntry = policy.k[kid];
  if (
    !isPlainObject(keyEntry) ||
    typeof keyEntry.s !== "string" ||
    !SUBJECT_RE.test(keyEntry.s) ||
    typeof keyEntry.p !== "string" ||
    !Array.isArray(keyEntry.c) ||
    policy.rs.has(keyEntry.s) ||
    !keyEntry.c.some((scope) => typeof scope === "string" && scopeMatchesRoute(scope, route))
  ) {
    return null;
  }

  const nonceBytes = decodeBase64Url(nonceB64);
  if (!nonceBytes || nonceBytes.length !== 16 || encodeBase64Url(nonceBytes) !== nonceB64) {
    return null;
  }
  const sigBytes = decodeBase64Url(sigB64);
  if (!sigBytes || sigBytes.length !== 64 || encodeBase64Url(sigBytes) !== sigB64) {
    return null;
  }

  pruneNonces(nowSecs);
  if (seenNonces.has(nonceB64)) {
    return null;
  }

  const message = textEncoder.encode(`${POP_DOMAIN}\nGET\n${expectedHost}\n${pathname}\n${tsText}\n${nonceB64}`);
  const ok = await verifyEd25519(keyEntry.p, sigBytes, message);
  if (!ok) {
    return null;
  }
  // Why: re-check after the async verify await so concurrent replay attempts cannot slip through together.
  if (seenNonces.has(nonceB64)) {
    return null;
  }
  recordNonce(nonceB64, nowSecs);
  return {
    sub: keyEntry.s,
    auth: "pubkey",
    kid,
  };
}

/** @param {number} nowSecs */
function pruneNonces(nowSecs) {
  const cutoff = nowSecs - POP_REPLAY_WINDOW_SECS;
  for (const [nonce, seenAt] of seenNonces) {
    if (seenAt < cutoff) {
      seenNonces.delete(nonce);
    } else {
      break;
    }
  }
}

/** @param {string} nonce @param {number} nowSecs */
function recordNonce(nonce, nowSecs) {
  if (seenNonces.size >= MAX_SEEN_NONCES) {
    const oldest = seenNonces.keys().next().value;
    if (oldest !== undefined) seenNonces.delete(oldest);
  }
  seenNonces.set(nonce, nowSecs);
}

/** @param {string} scope @param {string} route @returns {boolean} */
function scopeMatchesRoute(scope, route) {
  if (scope === "*" || scope === route) {
    return true;
  }
  return scope === "tcp:*" && route.startsWith("tcp:");
}

/** @param {string} part @returns {unknown} */
function decodeJsonPart(part) {
  const bytes = decodeBase64Url(part);
  if (!bytes) {
    return null;
  }
  try {
    return JSON.parse(textDecoder.decode(bytes));
  } catch {
    return null;
  }
}

/** @param {string} input @returns {Uint8Array | null} */
function decodeBase64Url(input) {
  if (!input || !B64URL_RE.test(input)) {
    return null;
  }
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  try {
    const raw = atob(padded);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) {
      out[i] = raw.charCodeAt(i);
    }
    // Why: RFC 4648 canonical base64url rejects non-zero trailing padding bits so Ed25519 signatures and token segments are non-malleable.
    if (encodeBase64Url(out) !== input) {
      return null;
    }
    return out;
  } catch {
    return null;
  }
}

/** @param {Uint8Array} bytes @returns {string} */
function encodeBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/**
 * @param {string} pubB64
 * @param {Uint8Array} sigBytes
 * @param {Uint8Array} message
 * @returns {Promise<boolean>}
 */
async function verifyEd25519(pubB64, sigBytes, message) {
  try {
    const key = await importEd25519Key(pubB64);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, message);
  } catch {
    return false;
  }
}

/** @param {string} pubB64 @returns {Promise<CryptoKey>} */
function importEd25519Key(pubB64) {
  let cached = keyCache.get(pubB64);
  if (!cached) {
    const raw = decodeBase64Url(pubB64);
    if (!raw || raw.length !== 32) {
      return Promise.reject(new Error("invalid raw Ed25519 public key"));
    }
    if (keyCache.size >= MAX_CACHED_KEYS) {
      const oldest = keyCache.keys().next().value;
      if (oldest !== undefined) keyCache.delete(oldest);
    }
    cached = crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]).catch((err) => {
      keyCache.delete(pubB64);
      throw err;
    });
    keyCache.set(pubB64, cached);
  }
  return cached;
}

/** @param {string} supplied @param {string} expected @returns {Promise<boolean>} */
async function sameSecret(supplied, expected) {
  // Why: fixed-length digests avoid leaking the length or first mismatched byte in Workers' native comparison.
  const [left, right] = await Promise.all([
    crypto.subtle.digest("SHA-256", textEncoder.encode(supplied)),
    crypto.subtle.digest("SHA-256", textEncoder.encode(expected)),
  ]);
  return crypto.subtle.timingSafeEqual(left, right);
}

/**
 * @param {URL} inbound
 * @param {URL} target
 * @returns {URL}
 */
export function upstreamUrl(inbound, target) {
  const upstream = new URL(target);
  // Why: resolving a //-prefixed path as a relative URL would replace the configured tunnel's host.
  upstream.pathname = inbound.pathname;
  upstream.search = inbound.search;
  return upstream;
}

// Redirects to the tunnel hostname are rewritten onto the fixed relay hostname.
/**
 * @param {string} location
 * @param {URL} upstream
 * @param {URL} target
 * @param {URL} inbound
 * @returns {string}
 */
function rehome(location, upstream, target, inbound) {
  // Why: an origin may send a Location that is not a URL; it cannot name the tunnel host, so it passes unchanged.
  if (!URL.canParse(location, upstream)) return location;
  const moved = new URL(location, upstream);
  if (moved.host !== target.host) return location;
  moved.protocol = "https:";
  moved.host = inbound.host;
  return moved.toString();
}

// Why: the reason is a diagnostic excerpt; 300 characters holds an exception message and a cf-ray without letting
// an arbitrary error text grow the response head.
const MAX_REASON_CHARS = 300;

/**
 * Header values must be visible ASCII or spaces; otherwise Headers.set throws and the offline page becomes a
 * Worker exception page.
 * @param {string} text
 * @returns {string}
 */
export function headerText(text) {
  return text.replace(/[^\x20-\x7e]/g, "?").slice(0, MAX_REASON_CHARS);
}

/**
 * @param {string} reason
 * @returns {Response}
 */
function offline(reason) {
  return new Response(OFFLINE_HTML, {
    status: 502,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-flareway-offline-reason": headerText(reason),
    },
  });
}
