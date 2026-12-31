// flareway relay: serves a fixed workers.dev URL by forwarding every request to the current tunnel.
// Bindings: TARGET, TUNNEL when the tunnel is reached through Workers VPC, and optional RELAY_SECRET / TCP_SECRET / SSH_SECRET / ACCESS_POLICY encrypted text.
// With HUB instead of TARGET there is no tunnel: a Durable Object joins the client with the connector (hub.ts).
import { askWeb, isReserved, serveHub } from "./hub.ts";
import { rehome, upstreamUrl } from "./rewrite.ts";
import {
  CLIENT_IP_HEADER,
  LINK_HEADER,
  RELAY_SECRET_HEADER,
  decodeBase64Url,
  forbidden,
  matchesPrefix,
  offline,
  sameSecret,
  textEncoder,
} from "./shared.ts";

// Why: Cloudflare finds the class in the main module, and refuses an upload without it once the Worker has the class.
export { Hub } from "./hub.ts";

const CONNECTOR_MARKER = "x-flareway-connector";
const RELAY_HOST_HEADER = "x-flareway-relay-host";
const TCP_SECRET_HEADER = "x-flareway-tcp-secret";
const CARRIER_TOKEN_HEADER = "x-flareway-carrier-token";
const CARRIER_POP_HEADER = "x-flareway-carrier-pop";
const CLIENT_SUB_HEADER = "x-flareway-client-sub";
const CLIENT_AUTH_HEADER = "x-flareway-client-auth";
const CLIENT_JTI_HEADER = "x-flareway-client-jti";
const CLIENT_KID_HEADER = "x-flareway-client-kid";
const CLIENT_IAT_HEADER = "x-flareway-client-iat";

const STRIPPED_HEADERS = [
  RELAY_SECRET_HEADER,
  RELAY_HOST_HEADER,
  LINK_HEADER,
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
// Why: matches flareway-auth Subject and MailRule 320-byte ASCII email length cap.
const SUBJECT_RE = /^[\x21-\x7e]{1,320}$/;
const TOKEN_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;

const textDecoder = new TextDecoder("utf-8", { fatal: true });

let cachedPolicyRaw: string | undefined;
let cachedPolicy: ParsedPolicy | null | undefined;
const keyCache = new Map<string, Promise<CryptoKey>>();
const seenNonces = new Map<string, number>();

/** The parts of the policy that are maps hold what the binding held; each use checks the entry it reads. */
interface ParsedPolicy {
  i: Record<string, unknown>;
  k: Record<string, unknown>;
  rs: Set<string>;
  rj: Set<string>;
  nb: Record<string, unknown>;
}

interface CarrierIdentity {
  sub: string;
  auth: "shared-secret" | "token" | "pubkey";
  jti?: string;
  kid?: string;
  iat?: string;
}

interface Env {
  TARGET: string;
  TUNNEL?: Fetcher;
  HUB?: DurableObjectNamespace;
  RELAY_SECRET?: string;
  TCP_SECRET?: string;
  SSH_SECRET?: string;
  ACCESS_POLICY?: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const inbound = new URL(request.url);
    const expectedSecret = expectedCarrierSecret(inbound.pathname, env);
    let policy = null;
    if (env.ACCESS_POLICY) {
      policy = getPolicy(env.ACCESS_POLICY);
      if (!policy) {
        return forbidden("Invalid carrier access policy\n");
      }
    }

    let identity: CarrierIdentity | null = null;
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

    const isHubPath = env.HUB && (isCarrierPath(inbound.pathname) || isReserved(inbound.pathname));
    if (env.HUB && isHubPath) {
      const isCarrier = carrierRoute(inbound.pathname) !== null;
      return serveHub(request, inbound.pathname, isCarrier, env.HUB, env.RELAY_SECRET);
    }

    // Why: the hub has no address of its own, so redirects can only name the public one.
    const target = env.HUB ? inbound : new URL(env.TARGET);
    const upstream = upstreamUrl(inbound, target);
    const headers = new Headers(request.headers);
    for (const name of STRIPPED_HEADERS) {
      headers.delete(name);
    }
    headers.delete(CLIENT_IP_HEADER);
    if (env.RELAY_SECRET && !env.HUB) {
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
      const forwarding: [Request, RequestInit] = [new Request(upstream, request), { headers, redirect: "manual" }];
      if (env.HUB) response = await askWeb(env.HUB, new Request(...forwarding));
      else response = await (env.TUNNEL ? env.TUNNEL.fetch(...forwarding) : fetch(...forwarding));
    } catch (err) {
      return offline(`fetch failed: ${err}`);
    }
    // WebSocket upgrades must be returned untouched.
    if (response.status === 101 || response.webSocket) return response;
    // Every connector response carries the marker; anything else is Cloudflare's page for a disconnected tunnel.
    if (!env.HUB && !response.headers.has(CONNECTOR_MARKER)) {
      return offline(`upstream ${response.status} without connector marker, cf-ray ${response.headers.get("cf-ray")}`);
    }

    const forwarded = new Response(response.body, response);
    forwarded.headers.delete(CONNECTOR_MARKER);
    const location = forwarded.headers.get("location");
    if (location) forwarded.headers.set("location", rehome(location, upstream, target, inbound));
    return forwarded;
  },
};

function isCarrierPath(path: string): boolean {
  return matchesPrefix(path, SSH_PATH) || matchesPrefix(path, TCP_PATH_PREFIX);
}

function carrierRoute(path: string): string | null {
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

function expectedCarrierSecret(path: string, env: { TCP_SECRET?: string; SSH_SECRET?: string }): string | null {
  if (matchesPrefix(path, SSH_PATH)) {
    return env.SSH_SECRET || env.TCP_SECRET || null;
  }
  if (matchesPrefix(path, TCP_PATH_PREFIX)) {
    return env.TCP_SECRET || null;
  }
  return null;
}

function getPolicy(raw: string): ParsedPolicy | null {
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

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isSafeInteger(value: unknown): value is number {
  return Number.isSafeInteger(value);
}

async function authorizeCarrier(
  headers: Headers,
  inbound: URL,
  route: string,
  expectedSecret: string | null,
  policy: ParsedPolicy | null,
): Promise<CarrierIdentity | null> {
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

async function verifyToken(
  token: string,
  expectedHost: string,
  route: string,
  policy: ParsedPolicy,
  nowSecs: number,
): Promise<CarrierIdentity | null> {
  if (token.length === 0 || token.length > MAX_TOKEN_BYTES || token.includes(",")) {
    return null;
  }
  const [headerB64, claimsB64, sigB64, ...rest] = token.split(".");
  if (!headerB64 || !claimsB64 || !sigB64 || rest.length > 0) {
    return null;
  }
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
    !isSafeInteger(claims.iat) ||
    !isSafeInteger(claims.exp) ||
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
  if (Object.hasOwn(policy.nb, claims.sub)) {
    const notBefore = policy.nb[claims.sub];
    // Why: a cutoff that cannot be read must not let the tokens it was to revoke pass.
    if (typeof notBefore !== "number" || claims.iat < notBefore) return null;
  }

  const sigBytes = decodeBase64Url(sigB64);
  if (!sigBytes || sigBytes.length !== 64) {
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

async function verifyPop(
  header: string,
  expectedHost: string,
  pathname: string,
  route: string,
  policy: ParsedPolicy,
  nowSecs: number,
): Promise<CarrierIdentity | null> {
  if (header.includes(",")) {
    return null;
  }
  const [version, kid, tsText, nonceB64, sigB64, ...rest] = header.split(".");
  if (version !== POP_VERSION || !kid || !tsText || !nonceB64 || !sigB64 || rest.length > 0 || !UINT_RE.test(tsText)) {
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
  if (!nonceBytes || nonceBytes.length !== 16) {
    return null;
  }
  const sigBytes = decodeBase64Url(sigB64);
  if (!sigBytes || sigBytes.length !== 64) {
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

function pruneNonces(nowSecs: number) {
  const cutoff = nowSecs - POP_REPLAY_WINDOW_SECS;
  for (const [nonce, seenAt] of seenNonces) {
    if (seenAt < cutoff) {
      seenNonces.delete(nonce);
    } else {
      break;
    }
  }
}

function recordNonce(nonce: string, nowSecs: number) {
  if (seenNonces.size >= MAX_SEEN_NONCES) {
    const oldest = seenNonces.keys().next().value;
    if (oldest !== undefined) seenNonces.delete(oldest);
  }
  seenNonces.set(nonce, nowSecs);
}

function scopeMatchesRoute(scope: string, route: string): boolean {
  if (scope === "*" || scope === route) {
    return true;
  }
  return scope === "tcp:*" && route.startsWith("tcp:");
}

function decodeJsonPart(part: string): unknown {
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

async function verifyEd25519(pubB64: string, sigBytes: Uint8Array, message: Uint8Array): Promise<boolean> {
  try {
    const key = await importEd25519Key(pubB64);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, message);
  } catch {
    return false;
  }
}

function importEd25519Key(pubB64: string): Promise<CryptoKey> {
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
