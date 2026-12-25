// The do-relay backend: clients and the connector dial out over HTTPS, and one Durable Object joins their WebSockets.
// The ends resume a link by byte offset, so the hub keeps nothing: what it cannot pass on at once, it drops.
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
} from "./shared.js";
import { WEB_TAG, Web, isBrowser } from "./web.js";

const CONNECTOR_PATH = "/.flareway/connector";
const LINK_PATH = "/.flareway/link";
const PROTOCOL_HEADER = "sec-websocket-protocol";
// Which run of a connector dials. A connector that dials again is told apart by it from another one.
const CONNECTOR_ID_HEADER = "x-flareway-connector-id";

const NEW_LINK = "new";
const TICKET_DOMAIN = "flareway-link-v1";
const SESSION_BYTES = 16;
const SESSION_RE = /^[0-9a-f]{32}$/;
const CONNECTOR_ID_RE = SESSION_RE;
const HMAC = { name: "HMAC", hash: "SHA-256" };

const HUB_NAME = "hub";
// Why: requests to the hub need an absolute URL; only the path is read.
const HUB_ORIGIN = "https://hub";
const HUB_CONTROL = "/control";
const HUB_WEB = "/web";
// Why: a browser's request keeps its own path, so only the host can tell it from the requests above.
const WEB_HOST = "web";
const CONNECTOR_WEB_PATH = `${CONNECTOR_PATH}${HUB_WEB}`;

const CONTROL_TAG = "control";
/** @typedef {"client" | "connector"} Side */
/** @type {Record<Side, Side>} */
const OTHER_SIDE = { client: "connector", connector: "client" };

const CLOSE_DONE = 1000;
const CLOSE_ABNORMAL = 1006;
const CLOSE_LINK_REPLACED = 4000;
const CLOSE_CONTROL_REPLACED = 4001;
// Why: RFC 6455 reserves these for closes without a code; they may not be sent.
const UNSENDABLE_CLOSES = [1005, 1006, 1015];

/**
 * Serves every address of a Worker that has the hub. The caller has already checked a carrier's credential.
 * @param {Request} request
 * @param {string} path
 * @param {boolean} isCarrier
 * @param {DurableObjectNamespace} hub
 * @param {string | undefined} secret
 * @returns {Promise<Response>}
 */
export async function serveHub(request, path, isCarrier, hub, secret) {
  if (!secret) return forbidden("The relay has no secret\n");
  if (isCarrier) return openLink(request, hub, secret);
  if (path === LINK_PATH) return resumeLink(request, hub, secret);
  if (matchesPrefix(path, CONNECTOR_PATH)) return serveConnector(request, path, hub, secret);
  return notFound();
}

/** Whether the hub itself answers this path, and not the connector. @param {string} path @returns {boolean} */
export function isReserved(path) {
  return path === LINK_PATH || matchesPrefix(path, CONNECTOR_PATH);
}

/** Passes a browser's request on. The caller has already replaced the headers that only this Worker may set.
 * @param {DurableObjectNamespace} hub @param {Request} request @returns {Promise<Response>} */
export function askWeb(hub, request) {
  const url = new URL(request.url);
  url.host = WEB_HOST;
  return hub.get(hub.idFromName(HUB_NAME)).fetch(new Request(url, request));
}

/** @param {Request} request @param {DurableObjectNamespace} hub @param {string} secret @returns {Promise<Response>} */
async function openLink(request, hub, secret) {
  if (!isUpgrade(request) || request.headers.get(LINK_HEADER) !== NEW_LINK) return upgradeRequired();
  const session = crypto.getRandomValues(new Uint8Array(SESSION_BYTES)).toHex();
  const ticket = await createTicket(session, secret);
  return dial(request, hub, linkPath(session, "client"), { [LINK_HEADER]: ticket });
}

/** @param {Request} request @param {DurableObjectNamespace} hub @param {string} secret @returns {Promise<Response>} */
async function resumeLink(request, hub, secret) {
  const session = await ticketSession(request.headers.get(LINK_HEADER) ?? "", secret);
  if (!session) return forbidden("Link ticket required\n");
  if (!isUpgrade(request)) return upgradeRequired();
  return dial(request, hub, linkPath(session, "client"), {});
}

/**
 * @param {Request} request
 * @param {string} path
 * @param {DurableObjectNamespace} hub
 * @param {string} secret
 * @returns {Promise<Response>}
 */
async function serveConnector(request, path, hub, secret) {
  if (!(await sameSecret(request.headers.get(RELAY_SECRET_HEADER) ?? "", secret))) {
    return forbidden("Connector authentication required\n");
  }
  const hubPath = connectorHubPath(path);
  if (!hubPath) return notFound();
  const id = request.headers.get(CONNECTOR_ID_HEADER) ?? "";
  if (!isUpgrade(request) || !CONNECTOR_ID_RE.test(id)) return upgradeRequired();
  return dial(request, hub, hubPath, { [CONNECTOR_ID_HEADER]: id });
}

/** @param {string} path @returns {string | null} */
function connectorHubPath(path) {
  if (path === CONNECTOR_PATH) return HUB_CONTROL;
  if (path === CONNECTOR_WEB_PATH) return HUB_WEB;
  const session = path.slice(CONNECTOR_PATH.length + 1);
  return SESSION_RE.test(session) ? linkPath(session, "connector") : null;
}

/** @param {string} session @param {Side} side @returns {string} */
function linkPath(session, side) {
  return `/${side}/${session}`;
}

/** @param {Request} request @returns {boolean} */
function isUpgrade(request) {
  return request.headers.get("upgrade")?.toLowerCase() === "websocket";
}

/**
 * Opens a WebSocket to the hub. Only the headers named here reach it, so credentials stay in the Worker.
 * @param {Request} request
 * @param {DurableObjectNamespace} hub
 * @param {string} path
 * @param {Record<string, string>} extra
 * @returns {Promise<Response>}
 */
function dial(request, hub, path, extra) {
  /** @type {Record<string, string>} */
  const headers = { upgrade: "websocket", ...extra };
  const clientIp = request.headers.get("cf-connecting-ip");
  if (clientIp) headers[CLIENT_IP_HEADER] = clientIp;
  const protocol = request.headers.get(PROTOCOL_HEADER);
  if (protocol) headers[PROTOCOL_HEADER] = protocol;
  return askHub(hub, path, headers);
}

/**
 * @param {DurableObjectNamespace} hub
 * @param {string} path
 * @param {Record<string, string>} headers
 * @returns {Promise<Response>}
 */
async function askHub(hub, path, headers) {
  try {
    return await hub.get(hub.idFromName(HUB_NAME)).fetch(`${HUB_ORIGIN}${path}`, { headers });
  } catch (err) {
    // Why: a call fails while the object restarts, for example during a deployment; the caller dials again.
    return offline(`hub failed: ${err}`);
  }
}

/** @param {string} session @returns {Uint8Array} */
function ticketMessage(session) {
  return textEncoder.encode(`${TICKET_DOMAIN}:${session}`);
}

/** @param {string} secret @param {"sign" | "verify"} usage @returns {Promise<CryptoKey>} */
function ticketKey(secret, usage) {
  return crypto.subtle.importKey("raw", textEncoder.encode(secret), HMAC, false, [usage]);
}

/** @param {string} session @param {string} secret @returns {Promise<string>} */
async function createTicket(session, secret) {
  const proof = await crypto.subtle.sign(HMAC, await ticketKey(secret, "sign"), ticketMessage(session));
  return `${session}.${new Uint8Array(proof).toBase64({ alphabet: "base64url", omitPadding: true })}`;
}

/** The session a ticket stands for, or null when the ticket was not made with this secret.
 * @param {string} ticket @param {string} secret @returns {Promise<string | null>} */
async function ticketSession(ticket, secret) {
  const [session, proofText, ...rest] = ticket.split(".");
  if (rest.length > 0 || !SESSION_RE.test(session)) return null;
  const proof = decodeBase64Url(proofText ?? "");
  if (!proof) return null;
  // Why: WebCrypto's HMAC verification compares in constant time.
  const valid = await crypto.subtle.verify(HMAC, await ticketKey(secret, "verify"), proof, ticketMessage(session));
  return valid ? session : null;
}

/** @returns {Response} */
function upgradeRequired() {
  return new Response("A flareway client is required: this address speaks the link protocol over a WebSocket\n", {
    status: 426,
    headers: { "cache-control": "no-store", upgrade: "websocket" },
  });
}

/** @returns {Response} */
function notFound() {
  return new Response("Not found\n", {
    status: 404,
    headers: { "cache-control": "no-store", "content-type": "text/plain; charset=utf-8" },
  });
}

/**
 * What the hub must know about a socket after it slept.
 * @typedef {{ clientIp?: string, connector?: string, replaced?: boolean }} SocketNote
 */

/** The one Durable Object of a Worker. Only `serveHub` reaches it, after checking the caller. */
export class Hub {
  /** @param {DurableObjectState} ctx */
  constructor(ctx) {
    this.ctx = ctx;
    this.web = new Web(ctx);
  }

  /** @param {Request} request @returns {Promise<Response>} */
  async fetch(request) {
    const { hostname, pathname } = new URL(request.url);
    // Why: a connector that is about to stop closes its control socket first, and only finishes what it has.
    if (hostname === WEB_HOST) return this.controlSocket() ? this.web.fetch(request) : noConnector();
    if (pathname === HUB_WEB) return this.acceptWeb(request);
    if (pathname === HUB_CONTROL) return this.acceptControl(request);
    const [, side, session] = pathname.split("/");
    return side === "client" ? this.acceptClient(request, session) : this.acceptConnector(request, session);
  }

  /** @param {Request} request @returns {Response} */
  acceptControl(request) {
    const connector = connectorId(request);
    const control = this.controlSocket();
    // Why: a dial that the connector had given up on can arrive after the next one. That is no other connector.
    const isSame = control !== undefined && noteOf(control).connector === connector;
    this.replace(CONTROL_TAG, isSame ? CLOSE_LINK_REPLACED : CLOSE_CONTROL_REPLACED);
    // Why: when the previous connector's machine died, its sockets still look open here. Its links died with it, and
    // their clients must hear so from the new connector instead of waiting for the old one.
    for (const link of this.ctx.getWebSockets("connector")) {
      if (noteOf(link).connector !== connector) retire(link, CLOSE_LINK_REPLACED);
    }
    if (this.ctx.getWebSockets(WEB_TAG).some((web) => noteOf(web).connector !== connector)) this.endWeb();
    const answer = this.accept(request, [CONTROL_TAG], { connector });
    // Why: an open message sent into the connector's dead old socket is lost, while the client's own socket stays
    // healthy and gives the client no reason to dial again.
    for (const client of this.ctx.getWebSockets("client")) {
      if (isLive(client)) this.announce(client);
    }
    return answer;
  }

  /** @param {Request} request @returns {Response} */
  acceptWeb(request) {
    const connector = connectorId(request);
    const control = this.controlSocket();
    if (control && noteOf(control).connector !== connector) return replacedConnector();
    this.endWeb();
    return this.accept(request, [WEB_TAG], { connector });
  }

  /** Ends the shared connection for web requests and all that it carried. */
  endWeb() {
    this.replace(WEB_TAG, CLOSE_LINK_REPLACED);
    this.web.connectorGone();
  }

  /** @param {Request} request @param {string} session @returns {Response} */
  acceptClient(request, session) {
    if (!this.controlSocket()) return noConnector();
    const tag = linkTag("client", session);
    this.replace(tag, CLOSE_LINK_REPLACED);
    const clientIp = request.headers.get(CLIENT_IP_HEADER) ?? undefined;
    const answer = this.accept(request, ["client", tag], { clientIp });
    const client = this.liveSocket(tag);
    if (client) this.announce(client);
    return answer;
  }

  /** @param {Request} request @param {string} session @returns {Response} */
  acceptConnector(request, session) {
    const connector = connectorId(request);
    const control = this.controlSocket();
    if (control && noteOf(control).connector !== connector) return replacedConnector();
    const tag = linkTag("connector", session);
    this.replace(tag, CLOSE_LINK_REPLACED);
    return this.accept(request, ["connector", tag], { connector });
  }

  /** @param {Request} request @param {string[]} tags @param {SocketNote} note @returns {Response} */
  accept(request, tags, note) {
    const { 0: outer, 1: inner } = new WebSocketPair();
    this.ctx.acceptWebSocket(inner, tags);
    inner.serializeAttachment(note);
    return new Response(null, { status: 101, webSocket: outer, headers: answerHeaders(request.headers) });
  }

  /** Asks the connector to join a client's link, unless it already has.
   * @param {WebSocket} client */
  announce(client) {
    const { session } = this.linkEnd(client);
    if (this.liveSocket(linkTag("connector", session))) return;
    const { clientIp } = noteOf(client);
    this.controlSocket()?.send(JSON.stringify({ open: session, client_ip: clientIp }));
  }

  /** @param {string} tag @param {number} code */
  replace(tag, code) {
    for (const old of this.ctx.getWebSockets(tag)) retire(old, code);
  }

  /** @returns {WebSocket | undefined} */
  controlSocket() {
    return this.liveSocket(CONTROL_TAG);
  }

  /** @param {string} tag @returns {WebSocket | undefined} */
  liveSocket(tag) {
    return this.ctx.getWebSockets(tag).find(isLive);
  }

  /** @param {WebSocket} socket @returns {boolean} */
  isControl(socket) {
    return this.ctx.getTags(socket)[0] === CONTROL_TAG;
  }

  /** @param {WebSocket} socket @returns {{ side: Side, session: string }} */
  linkEnd(socket) {
    const [side, tag] = this.ctx.getTags(socket);
    return { side: /** @type {Side} */ (side), session: tag.slice(side.length + 1) };
  }

  /** The current socket at the other end of a socket's link.
   * @param {WebSocket} socket @returns {WebSocket | undefined} */
  peer(socket) {
    const { side, session } = this.linkEnd(socket);
    return this.liveSocket(linkTag(OTHER_SIDE[side], session));
  }

  /** @param {WebSocket} socket @param {string | ArrayBuffer} message */
  webSocketMessage(socket, message) {
    const tags = this.ctx.getTags(socket);
    if (isBrowser(tags)) return this.web.fromBrowser(socket, message);
    if (tags[0] === WEB_TAG) {
      if (message instanceof ArrayBuffer && !noteOf(socket).replaced) this.web.fromConnector(message);
      return;
    }
    // Why: a message still arriving on a replaced socket is older than the new socket's HELLO. An old byte count passed
    // on after it would look like a different peer and end the link.
    if (this.isControl(socket) || noteOf(socket).replaced) return;
    this.peer(socket)?.send(message);
  }

  /** @param {WebSocket} socket @param {number} code @param {string} reason */
  webSocketClose(socket, code, reason) {
    answerClose(socket, code);
    this.ended(socket, code, reason);
  }

  /** @param {WebSocket} socket */
  webSocketError(socket) {
    this.ended(socket, CLOSE_ABNORMAL, "");
  }

  /** @param {WebSocket} socket @param {number} code @param {string} reason */
  ended(socket, code, reason) {
    const tags = this.ctx.getTags(socket);
    if (isBrowser(tags)) return this.web.browserClosed(socket, code, reason);
    if (tags[0] === WEB_TAG) {
      if (noteOf(socket).replaced) return;
      // Why: a broken socket may be reported twice, and by then another one can be in its place.
      socket.serializeAttachment({ replaced: true });
      return this.web.connectorGone();
    }
    if (code !== CLOSE_DONE || this.isControl(socket) || noteOf(socket).replaced) return;
    this.peer(socket)?.close(CLOSE_DONE, "link ended");
  }
}

/** @param {Side} side @param {string} session @returns {string} */
function linkTag(side, session) {
  return `${side}:${session}`;
}

/** Closes a socket whose place another one takes, and ignores what still arrives on it.
 * @param {WebSocket} socket @param {number} code */
function retire(socket, code) {
  socket.serializeAttachment({ replaced: true });
  if (isLive(socket)) socket.close(code, "replaced");
}

/** @param {Request} request @returns {string | undefined} */
function connectorId(request) {
  return request.headers.get(CONNECTOR_ID_HEADER) ?? undefined;
}

/** @returns {Response} */
function replacedConnector() {
  return new Response("Another connector serves this address now\n", {
    status: 409,
    headers: { "cache-control": "no-store" },
  });
}

/** @param {WebSocket} socket @returns {boolean} */
function isLive(socket) {
  return socket.readyState === WebSocket.OPEN;
}

/** Completes a close that the other side began; the runtime does not do that for a socket that may sleep.
 * @param {WebSocket} socket @param {number} code */
function answerClose(socket, code) {
  if (socket.readyState === WebSocket.CLOSED) return;
  if (UNSENDABLE_CLOSES.includes(code)) socket.close();
  else socket.close(code);
}

/** @param {WebSocket} socket @returns {SocketNote} */
function noteOf(socket) {
  return socket.deserializeAttachment() ?? {};
}

/** @param {Headers} asked @returns {Headers} */
function answerHeaders(asked) {
  const headers = new Headers();
  const ticket = asked.get(LINK_HEADER);
  if (ticket) headers.set(LINK_HEADER, ticket);
  // Why: WebSocket clients refuse an answer that names none of the protocols they offered.
  const protocol = asked.get(PROTOCOL_HEADER)?.split(",", 1)[0].trim();
  if (protocol) headers.set(PROTOCOL_HEADER, protocol);
  return headers;
}

/** @returns {Response} */
function noConnector() {
  return offline("no connector is connected to the hub");
}
