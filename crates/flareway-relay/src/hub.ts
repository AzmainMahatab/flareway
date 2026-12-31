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
} from "./shared.ts";
import { WEB_TAG, Web, isBrowser } from "./web.ts";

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
type Side = "client" | "connector";
const OTHER_SIDE: Record<Side, Side> = { client: "connector", connector: "client" };

const CLOSE_DONE = 1000;
const CLOSE_ABNORMAL = 1006;
const CLOSE_LINK_REPLACED = 4000;
const CLOSE_CONTROL_REPLACED = 4001;
// Why: RFC 6455 reserves these for closes without a code; they may not be sent.
const UNSENDABLE_CLOSES = [1005, 1006, 1015];

/** Serves every address of a Worker that has the hub. The caller has already checked a carrier's credential. */
export async function serveHub(
  request: Request,
  path: string,
  isCarrier: boolean,
  hub: DurableObjectNamespace,
  secret: string | undefined,
): Promise<Response> {
  if (!secret) return forbidden("The relay has no secret\n");
  if (isCarrier) return openLink(request, hub, secret);
  if (path === LINK_PATH) return resumeLink(request, hub, secret);
  if (matchesPrefix(path, CONNECTOR_PATH)) return serveConnector(request, path, hub, secret);
  return notFound();
}

/** Whether the hub itself answers this path, and not the connector. */
export function isReserved(path: string): boolean {
  return path === LINK_PATH || matchesPrefix(path, CONNECTOR_PATH);
}

/** Passes a browser's request on. The caller has already replaced the headers that only this Worker may set. */
export function askWeb(hub: DurableObjectNamespace, request: Request): Promise<Response> {
  const url = new URL(request.url);
  url.host = WEB_HOST;
  return hub.get(hub.idFromName(HUB_NAME)).fetch(new Request(url, request));
}

async function openLink(request: Request, hub: DurableObjectNamespace, secret: string): Promise<Response> {
  if (!isUpgrade(request) || request.headers.get(LINK_HEADER) !== NEW_LINK) return upgradeRequired();
  const session = crypto.getRandomValues(new Uint8Array(SESSION_BYTES)).toHex();
  const ticket = await createTicket(session, secret);
  return dial(request, hub, linkPath(session, "client"), { [LINK_HEADER]: ticket });
}

async function resumeLink(request: Request, hub: DurableObjectNamespace, secret: string): Promise<Response> {
  const session = await ticketSession(request.headers.get(LINK_HEADER) ?? "", secret);
  if (!session) return forbidden("Link ticket required\n");
  if (!isUpgrade(request)) return upgradeRequired();
  return dial(request, hub, linkPath(session, "client"), {});
}

async function serveConnector(
  request: Request,
  path: string,
  hub: DurableObjectNamespace,
  secret: string,
): Promise<Response> {
  if (!(await sameSecret(request.headers.get(RELAY_SECRET_HEADER) ?? "", secret))) {
    return forbidden("Connector authentication required\n");
  }
  const hubPath = connectorHubPath(path);
  if (!hubPath) return notFound();
  const id = request.headers.get(CONNECTOR_ID_HEADER) ?? "";
  if (!isUpgrade(request) || !CONNECTOR_ID_RE.test(id)) return upgradeRequired();
  return dial(request, hub, hubPath, { [CONNECTOR_ID_HEADER]: id });
}

function connectorHubPath(path: string): string | null {
  if (path === CONNECTOR_PATH) return HUB_CONTROL;
  if (path === CONNECTOR_WEB_PATH) return HUB_WEB;
  const session = path.slice(CONNECTOR_PATH.length + 1);
  return SESSION_RE.test(session) ? linkPath(session, "connector") : null;
}

function linkPath(session: string, side: Side): string {
  return `/${side}/${session}`;
}

function isUpgrade(request: Request): boolean {
  return request.headers.get("upgrade")?.toLowerCase() === "websocket";
}

/** Opens a WebSocket to the hub. Only the headers named here reach it, so credentials stay in the Worker. */
function dial(
  request: Request,
  hub: DurableObjectNamespace,
  path: string,
  extra: Record<string, string>,
): Promise<Response> {
  const headers: Record<string, string> = { upgrade: "websocket", ...extra };
  const clientIp = request.headers.get("cf-connecting-ip");
  if (clientIp) headers[CLIENT_IP_HEADER] = clientIp;
  const protocol = request.headers.get(PROTOCOL_HEADER);
  if (protocol) headers[PROTOCOL_HEADER] = protocol;
  return askHub(hub, path, headers);
}

async function askHub(hub: DurableObjectNamespace, path: string, headers: Record<string, string>): Promise<Response> {
  try {
    return await hub.get(hub.idFromName(HUB_NAME)).fetch(`${HUB_ORIGIN}${path}`, { headers });
  } catch (err) {
    // Why: a call fails while the object restarts, for example during a deployment; the caller dials again.
    return offline(`hub failed: ${err}`);
  }
}

function ticketMessage(session: string): Uint8Array {
  return textEncoder.encode(`${TICKET_DOMAIN}:${session}`);
}

function ticketKey(secret: string, usage: "sign" | "verify"): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", textEncoder.encode(secret), HMAC, false, [usage]);
}

async function createTicket(session: string, secret: string): Promise<string> {
  const proof = await crypto.subtle.sign(HMAC, await ticketKey(secret, "sign"), ticketMessage(session));
  return `${session}.${new Uint8Array(proof).toBase64({ alphabet: "base64url", omitPadding: true })}`;
}

/** The session a ticket stands for, or null when the ticket was not made with this secret. */
async function ticketSession(ticket: string, secret: string): Promise<string | null> {
  const [session = "", proof64 = "", ...rest] = ticket.split(".");
  if (rest.length > 0 || !SESSION_RE.test(session)) return null;
  const proof = decodeBase64Url(proof64);
  if (!proof) return null;
  // Why: WebCrypto's HMAC verification compares in constant time.
  const valid = await crypto.subtle.verify(HMAC, await ticketKey(secret, "verify"), proof, ticketMessage(session));
  return valid ? session : null;
}

function upgradeRequired(): Response {
  return new Response("A flareway client is required: this address speaks the link protocol over a WebSocket\n", {
    status: 426,
    headers: { "cache-control": "no-store", upgrade: "websocket" },
  });
}

function notFound(): Response {
  return new Response("Not found\n", {
    status: 404,
    headers: { "cache-control": "no-store", "content-type": "text/plain; charset=utf-8" },
  });
}

/** What the hub must know about a socket after it slept. */
interface SocketNote {
  clientIp?: string;
  connector?: string;
  replaced?: boolean;
}

/** The one Durable Object of a Worker. Only `serveHub` reaches it, after checking the caller. */
export class Hub {
  readonly ctx: DurableObjectState;
  readonly web: Web;

  constructor(ctx: DurableObjectState) {
    this.ctx = ctx;
    this.web = new Web(ctx);
  }

  async fetch(request: Request): Promise<Response> {
    const { hostname, pathname } = new URL(request.url);
    // Why: a connector that is about to stop closes its control socket first, and only finishes what it has.
    if (hostname === WEB_HOST) return this.controlSocket() ? this.web.fetch(request) : noConnector();
    if (pathname === HUB_WEB) return this.acceptWeb(request);
    if (pathname === HUB_CONTROL) return this.acceptControl(request);
    const [, side, session = ""] = pathname.split("/");
    return side === "client" ? this.acceptClient(request, session) : this.acceptConnector(request, session);
  }

  acceptControl(request: Request): Response {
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

  acceptWeb(request: Request): Response {
    const connector = connectorId(request);
    const control = this.controlSocket();
    if (control && noteOf(control).connector !== connector) return replacedConnector();
    this.endWeb();
    return this.accept(request, [WEB_TAG], { connector });
  }

  /** Ends the shared connection for web requests and all that it carried. */
  endWeb(): void {
    this.replace(WEB_TAG, CLOSE_LINK_REPLACED);
    this.web.connectorGone();
  }

  acceptClient(request: Request, session: string): Response {
    if (!this.controlSocket()) return noConnector();
    const tag = linkTag("client", session);
    this.replace(tag, CLOSE_LINK_REPLACED);
    const clientIp = request.headers.get(CLIENT_IP_HEADER) ?? undefined;
    const answer = this.accept(request, ["client", tag], { clientIp });
    const client = this.liveSocket(tag);
    if (client) this.announce(client);
    return answer;
  }

  acceptConnector(request: Request, session: string): Response {
    const connector = connectorId(request);
    const control = this.controlSocket();
    if (control && noteOf(control).connector !== connector) return replacedConnector();
    const tag = linkTag("connector", session);
    this.replace(tag, CLOSE_LINK_REPLACED);
    return this.accept(request, ["connector", tag], { connector });
  }

  accept(request: Request, tags: string[], note: SocketNote): Response {
    const { 0: outer, 1: inner } = new WebSocketPair();
    this.ctx.acceptWebSocket(inner, tags);
    inner.serializeAttachment(note);
    return new Response(null, { status: 101, webSocket: outer, headers: answerHeaders(request.headers) });
  }

  /** Asks the connector to join a client's link, unless it already has. */
  announce(client: WebSocket): void {
    const { session } = this.linkEnd(client);
    if (this.liveSocket(linkTag("connector", session))) return;
    const { clientIp } = noteOf(client);
    this.controlSocket()?.send(JSON.stringify({ open: session, client_ip: clientIp }));
  }

  replace(tag: string, code: number): void {
    for (const old of this.ctx.getWebSockets(tag)) retire(old, code);
  }

  controlSocket(): WebSocket | undefined {
    return this.liveSocket(CONTROL_TAG);
  }

  liveSocket(tag: string): WebSocket | undefined {
    return this.ctx.getWebSockets(tag).find(isLive);
  }

  isControl(socket: WebSocket): boolean {
    return this.ctx.getTags(socket)[0] === CONTROL_TAG;
  }

  linkEnd(socket: WebSocket): { side: Side; session: string } {
    const [side, tag] = this.ctx.getTags(socket);
    if (!side || !tag) throw new Error("invariant: a socket of a link has the tags of its side and its session");
    return { side: side as Side, session: tag.slice(side.length + 1) };
  }

  /** The current socket at the other end of a socket's link. */
  peer(socket: WebSocket): WebSocket | undefined {
    const { side, session } = this.linkEnd(socket);
    return this.liveSocket(linkTag(OTHER_SIDE[side], session));
  }

  webSocketMessage(socket: WebSocket, message: string | ArrayBuffer): void {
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

  webSocketClose(socket: WebSocket, code: number, reason: string): void {
    answerClose(socket, code);
    this.ended(socket, code, reason);
  }

  webSocketError(socket: WebSocket): void {
    this.ended(socket, CLOSE_ABNORMAL, "");
  }

  ended(socket: WebSocket, code: number, reason: string): void {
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

function linkTag(side: Side, session: string): string {
  return `${side}:${session}`;
}

/** Closes a socket whose place another one takes, and ignores what still arrives on it. */
function retire(socket: WebSocket, code: number) {
  socket.serializeAttachment({ replaced: true });
  if (isLive(socket)) socket.close(code, "replaced");
}

function connectorId(request: Request): string | undefined {
  return request.headers.get(CONNECTOR_ID_HEADER) ?? undefined;
}

function replacedConnector(): Response {
  return new Response("Another connector serves this address now\n", {
    status: 409,
    headers: { "cache-control": "no-store" },
  });
}

function isLive(socket: WebSocket): boolean {
  return socket.readyState === WebSocket.OPEN;
}

/** Completes a close that the other side began; the runtime does not do that for a socket that may sleep. */
function answerClose(socket: WebSocket, code: number) {
  if (socket.readyState === WebSocket.CLOSED) return;
  if (UNSENDABLE_CLOSES.includes(code)) socket.close();
  else socket.close(code);
}

function noteOf(socket: WebSocket): SocketNote {
  return socket.deserializeAttachment() ?? {};
}

function answerHeaders(asked: Headers): Headers {
  const headers = new Headers();
  const ticket = asked.get(LINK_HEADER);
  if (ticket) headers.set(LINK_HEADER, ticket);
  // Why: WebSocket clients refuse an answer that names none of the protocols they offered.
  const protocol = asked.get(PROTOCOL_HEADER)?.split(",", 1)[0]?.trim();
  if (protocol) headers.set(PROTOCOL_HEADER, protocol);
  return headers;
}

function noConnector(): Response {
  return offline("no connector is connected to the hub");
}
