// What both the forwarding Worker and the Durable Object hub need: comparing secrets, decoding, and plain answers.
import { headerText } from "./rewrite.ts";

const OFFLINE_HTML = `<!doctype html><meta charset="utf-8"><title>Tunnel offline</title>
<body style="font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem">
<h1>Tunnel offline</h1><p>The flareway connector behind this address is not running right now.</p></body>`;

export const RELAY_SECRET_HEADER = "x-flareway-relay-secret";
export const LINK_HEADER = "x-flareway-link";
export const CLIENT_IP_HEADER = "x-flareway-client-ip";

const B64URL_RE = /^[A-Za-z0-9_-]+$/;

export const textEncoder = new TextEncoder();

export function matchesPrefix(path: string, prefix: string): boolean {
  return path === prefix || path.startsWith(`${prefix}/`);
}

export async function sameSecret(supplied: string, expected: string): Promise<boolean> {
  // Why: fixed-length digests avoid leaking the length or first mismatched byte in Workers' native comparison.
  const [left, right] = await Promise.all([
    crypto.subtle.digest("SHA-256", textEncoder.encode(supplied)),
    crypto.subtle.digest("SHA-256", textEncoder.encode(expected)),
  ]);
  return crypto.subtle.timingSafeEqual(left, right);
}

export function decodeBase64Url(input: string): Uint8Array | null {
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

export function forbidden(message: string): Response {
  return new Response(message, { status: 403, headers: { "cache-control": "no-store" } });
}

export function offline(reason: string): Response {
  return new Response(OFFLINE_HTML, {
    status: 502,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-flareway-offline-reason": headerText(reason),
    },
  });
}
