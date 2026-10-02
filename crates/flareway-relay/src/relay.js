// flareway relay: serves a fixed workers.dev URL by forwarding every request to the current tunnel hostname.
// Bindings: TARGET (plain text), the tunnel base URL, e.g. https://example.trycloudflare.com
const OFFLINE_HTML = `<!doctype html><meta charset="utf-8"><title>Tunnel offline</title>
<body style="font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem">
<h1>Tunnel offline</h1><p>The flareway connector behind this address is not running right now.</p></body>`;

export default {
  /**
   * @param {Request} request
   * @param {{TARGET: string}} env
   * @returns {Promise<Response>}
   */
  async fetch(request, env) {
    const inbound = new URL(request.url);
    const target = new URL(env.TARGET);
    const upstream = upstreamUrl(inbound, target);
    const headers = new Headers(request.headers);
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
  const moved = new URL(location, upstream);
  if (moved.host !== target.host) return location;
  moved.protocol = "https:";
  moved.host = inbound.host;
  return moved.toString();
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
      "x-flareway-offline-reason": reason,
    },
  });
}
