// What both the forwarding Worker and the Durable Object hub need: comparing secrets, decoding, and plain answers.
const OFFLINE_HTML = `<!doctype html><meta charset="utf-8"><title>Tunnel offline</title>
<body style="font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem">
<h1>Tunnel offline</h1><p>The flareway connector behind this address is not running right now.</p></body>`;

export const RELAY_SECRET_HEADER = "x-flareway-relay-secret";
export const LINK_HEADER = "x-flareway-link";
export const CLIENT_IP_HEADER = "x-flareway-client-ip";

const B64URL_RE = /^[A-Za-z0-9_-]+$/;

export const textEncoder = new TextEncoder();

/** @param {string} path @param {string} prefix @returns {boolean} */
export function matchesPrefix(path, prefix) {
  return path === prefix || path.startsWith(`${prefix}/`);
}

/** @param {string} supplied @param {string} expected @returns {Promise<boolean>} */
export async function sameSecret(supplied, expected) {
  // Why: fixed-length digests avoid leaking the length or first mismatched byte in Workers' native comparison.
  const [left, right] = await Promise.all([
    crypto.subtle.digest("SHA-256", textEncoder.encode(supplied)),
    crypto.subtle.digest("SHA-256", textEncoder.encode(expected)),
  ]);
  return crypto.subtle.timingSafeEqual(left, right);
}

/** @param {string} input @returns {Uint8Array | null} */
export function decodeBase64Url(input) {
  if (!input || !B64URL_RE.test(input)) {
    return null;
  }
  try {
    const out = Uint8Array.fromBase64(input, { alphabet: "base64url", lastChunkHandling: "loose" });
    // Why: RFC 4648 canonical base64url rejects non-zero trailing padding bits so Ed25519 signatures and token segments are non-malleable.
    if (out.toBase64({ alphabet: "base64url", omitPadding: true }) !== input) {
      return null;
    }
    return out;
  } catch {
    return null;
  }
}

/** @param {string} message @returns {Response} */
export function forbidden(message) {
  return new Response(message, { status: 403, headers: { "cache-control": "no-store" } });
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
export function offline(reason) {
  return new Response(OFFLINE_HTML, {
    status: 502,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-flareway-offline-reason": headerText(reason),
    },
  });
}
