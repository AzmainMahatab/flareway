// What the relay rewrites on the way, as plain functions that need no Workers runtime.

// Why: the reason is a diagnostic excerpt; 300 characters holds an exception message and a cf-ray without letting
// an arbitrary error text grow the response head.
const MAX_REASON_CHARS = 300;

/**
 * Header values must be visible ASCII or spaces; otherwise Headers.set throws and the offline page becomes a
 * Worker exception page.
 */
export function headerText(text: string): string {
  return text.replace(/[^\x20-\x7e]/g, "?").slice(0, MAX_REASON_CHARS);
}

export function upstreamUrl(inbound: URL, target: URL): URL {
  const upstream = new URL(target);
  // Why: resolving a //-prefixed path as a relative URL would replace the configured tunnel's host.
  upstream.pathname = inbound.pathname;
  upstream.search = inbound.search;
  return upstream;
}

/** Moves a redirect to the tunnel's own host, or over plain HTTP to the relay's, onto the fixed relay URL. */
export function rehome(location: string, upstream: URL, target: URL, inbound: URL): string {
  // Why: an origin may send a Location that is not a URL; it cannot name either host, so it passes unchanged.
  if (!URL.canParse(location, upstream.href)) return location;
  const moved = new URL(location, upstream);
  if (moved.host !== target.host && moved.host !== inbound.host) return location;
  moved.protocol = "https:";
  moved.host = inbound.host;
  return moved.toString();
}
