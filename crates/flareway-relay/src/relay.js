// flareway relay: serves a fixed workers.dev URL by forwarding every request to the current tunnel hostname.
// Bindings: TARGET, and optional RELAY_SECRET / TCP_SECRET / SSH_SECRET encrypted text.
const OFFLINE_HTML = `<!doctype html><meta charset="utf-8"><title>Tunnel offline</title>
<body style="font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem">
<h1>Tunnel offline</h1><p>The flareway connector behind this address is not running right now.</p></body>`;

export default {
  /**
   * @param {Request} request
   * @param {{TARGET: string, RELAY_SECRET?: string, TCP_SECRET?: string, SSH_SECRET?: string}} env
   * @returns {Promise<Response>}
   */
  async fetch(request, env) {
    const inbound = new URL(request.url);
    const expectedSecret = expectedCarrierSecret(inbound.pathname, env);
    if (expectedSecret) {
      const supplied = request.headers.get(TCP_SECRET_HEADER);
      if (!supplied || !(await sameSecret(supplied, expectedSecret))) {
        return new Response("TCP secret required\n", { status: 403, headers: { "cache-control": "no-store" } });
      }
    }
    const target = new URL(env.TARGET);
    const upstream = upstreamUrl(inbound, target);
    const headers = new Headers(request.headers);
    headers.delete(RELAY_SECRET_HEADER);
    headers.delete(TCP_SECRET_HEADER);
    headers.delete(RELAY_HOST_HEADER);
    if (env.RELAY_SECRET) {
      headers.set(RELAY_SECRET_HEADER, env.RELAY_SECRET);
      headers.set(RELAY_HOST_HEADER, inbound.host);
    }
    headers.set("x-forwarded-host", inbound.host);
    headers.set("x-forwarded-proto", "https");
    const client = request.headers.get("cf-connecting-ip");
    if (client) headers.set("x-flareway-client-ip", client);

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

const CONNECTOR_MARKER = "x-flareway-connector";
const RELAY_SECRET_HEADER = "x-flareway-relay-secret";
const RELAY_HOST_HEADER = "x-flareway-relay-host";
const TCP_SECRET_HEADER = "x-flareway-tcp-secret";
const SSH_PATH = "/.flareway/ssh";
const TCP_PATH_PREFIX = "/.flareway/tcp";

/** @param {string} path @param {string} prefix @returns {boolean} */
function matchesPrefix(path, prefix) {
  return path === prefix || path.startsWith(`${prefix}/`);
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

/** @param {string} supplied @param {string} expected @returns {Promise<boolean>} */
async function sameSecret(supplied, expected) {
  // Why: fixed-length digests avoid leaking the length or first mismatched byte in Workers' native comparison.
  const encoder = new TextEncoder();
  const [left, right] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(supplied)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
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
