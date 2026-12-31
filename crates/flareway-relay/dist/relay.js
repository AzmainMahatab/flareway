// Generated from crates/flareway-relay/src/relay.ts by `bun run bundle`. Do not edit.
// crates/flareway-relay/src/rewrite.ts
var MAX_REASON_CHARS = 300;
function headerText(text) {
  return text.replace(/[^\x20-\x7e]/g, "?").slice(0, MAX_REASON_CHARS);
}
function upstreamUrl(inbound, target) {
  const upstream = new URL(target);
  upstream.pathname = inbound.pathname;
  upstream.search = inbound.search;
  return upstream;
}
function rehome(location, upstream, target, inbound) {
  if (!URL.canParse(location, upstream.href))
    return location;
  const moved = new URL(location, upstream);
  if (moved.host !== target.host && moved.host !== inbound.host)
    return location;
  moved.protocol = "https:";
  moved.host = inbound.host;
  return moved.toString();
}

// crates/flareway-relay/src/shared.ts
var OFFLINE_HTML = `<!doctype html><meta charset="utf-8"><title>Tunnel offline</title>
<body style="font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem">
<h1>Tunnel offline</h1><p>The flareway connector behind this address is not running right now.</p></body>`;
var RELAY_SECRET_HEADER = "x-flareway-relay-secret";
var LINK_HEADER = "x-flareway-link";
var CLIENT_IP_HEADER = "x-flareway-client-ip";
var B64URL_RE = /^[A-Za-z0-9_-]+$/;
var textEncoder = new TextEncoder;
function matchesPrefix(path, prefix) {
  return path === prefix || path.startsWith(`${prefix}/`);
}
async function sameSecret(supplied, expected) {
  const [left, right] = await Promise.all([
    crypto.subtle.digest("SHA-256", textEncoder.encode(supplied)),
    crypto.subtle.digest("SHA-256", textEncoder.encode(expected))
  ]);
  return crypto.subtle.timingSafeEqual(left, right);
}
function decodeBase64Url(input) {
  if (!input || !B64URL_RE.test(input)) {
    return null;
  }
  try {
    const out = Uint8Array.fromBase64(input, { alphabet: "base64url", lastChunkHandling: "loose" });
    if (out.toBase64({ alphabet: "base64url", omitPadding: true }) !== input) {
      return null;
    }
    return out;
  } catch {
    return null;
  }
}
function forbidden(message) {
  return new Response(message, { status: 403, headers: { "cache-control": "no-store" } });
}
function offline(reason) {
  return new Response(OFFLINE_HTML, {
    status: 502,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-flareway-offline-reason": headerText(reason)
    }
  });
}

// crates/flareway-relay/src/web.ts
var WEB_TAG = "web";
var BROWSER_TAG = "browser";
var KIND = {
  HEAD: 1,
  DATA: 2,
  END: 3,
  RESET: 4,
  CREDIT: 5,
  TEXT: 6,
  BINARY: 7,
  CLOSE: 8
};
var HEADER_BYTES = 9;
var WINDOW_BYTES = 1024 * 1024;
var CREDIT_BYTES = WINDOW_BYTES / 4;
var UPLOAD_BUDGET = 16 * WINDOW_BYTES;
var UPLOAD_CHUNK_BYTES = 32 * 1024;
var MAX_EXCHANGES = 500;
var NULL_BODY_STATUSES = [204, 205, 304];
var CLOSE_CONNECTOR_GONE = 1012;
var CLOSE_NO_CODE = 1005;
var encoder = new TextEncoder;
var decoder = new TextDecoder("utf-8", { ignoreBOM: true });

class Uploads {
  free = UPLOAD_BUDGET;
  leaving = new Map;
  waiting = [];
  changed() {
    return new Promise((resolve) => this.waiting.push(() => resolve()));
  }
  wake() {
    for (const resume of this.waiting.splice(0))
      resume();
  }
  release(bytes) {
    this.free += bytes;
    this.wake();
  }
  left(id) {
    this.release(this.leaving.get(id) ?? 0);
    this.leaving.delete(id);
  }
}

class Exchange {
  id;
  head = Promise.withResolvers();
  answer;
  written = Promise.resolve();
  uploads;
  send;
  uploading = false;
  sent = 0;
  shared = 0;
  writes = 0;
  unconfirmed = 0;
  ended = false;
  constructor(id, uploads, send) {
    this.id = id;
    this.uploads = uploads;
    this.send = send;
    this.head.promise.catch(() => {});
  }
  reserve(bytes) {
    if (this.sent + bytes > WINDOW_BYTES)
      return false;
    const isFirst = this.sent === 0;
    if (!isFirst && this.uploads.free < bytes)
      return false;
    if (!isFirst) {
      this.uploads.free -= bytes;
      this.shared += bytes;
    }
    this.sent += bytes;
    return true;
  }
  async upload(body) {
    this.uploading = true;
    const reader = body.getReader();
    for (;; ) {
      const { done, value } = await reader.read();
      if (done)
        break;
      for (let start = 0;start < value.length; start += UPLOAD_CHUNK_BYTES) {
        const chunk = value.subarray(start, start + UPLOAD_CHUNK_BYTES);
        while (!this.ended && !this.reserve(chunk.length))
          await this.uploads.changed();
        if (this.ended)
          return reader.cancel();
        this.send(KIND.DATA, chunk);
      }
    }
    if (this.ended)
      return;
    this.uploading = false;
    this.send(KIND.END);
  }
  credit(bytes) {
    const taken = Math.min(bytes, this.sent);
    const shared = Math.min(taken, this.shared);
    this.sent -= taken;
    this.shared -= shared;
    this.uploads.release(shared);
  }
  download(length) {
    const { readable, writable } = length === undefined ? new IdentityTransformStream : new FixedLengthStream(length);
    this.answer = writable.getWriter();
    return readable;
  }
  write(bytes, last) {
    const { answer } = this;
    if (!answer)
      return;
    this.writes += 1;
    this.written = this.written.then(async () => {
      if (bytes.length > 0) {
        await answer.write(bytes);
        this.unconfirmed += bytes.length;
      }
      if (last)
        await answer.close();
      this.writes -= 1;
      if (this.writes === 0 || this.unconfirmed >= CREDIT_BYTES)
        this.confirm();
    });
  }
  confirm() {
    if (this.unconfirmed === 0)
      return;
    this.send(KIND.CREDIT, u32(this.unconfirmed));
    this.unconfirmed = 0;
  }
  isUnsettled() {
    return this.uploading || this.sent > UPLOAD_CHUNK_BYTES;
  }
  finish() {
    if (this.ended)
      return;
    this.ended = true;
    const { uploads, id, sent, shared } = this;
    if (this.isUnsettled()) {
      uploads.free -= sent - shared;
      uploads.leaving.set(id, sent);
      this.send(KIND.RESET, new Uint8Array(1));
      uploads.wake();
    } else {
      uploads.release(shared);
    }
  }
  fail(reason) {
    this.finish();
    this.head.reject(reason);
    this.answer?.abort(reason).catch(() => {});
  }
}

class Web {
  ctx;
  exchanges = new Map;
  uploads = new Uploads;
  constructor(ctx) {
    this.ctx = ctx;
  }
  connector() {
    return this.ctx.getWebSockets(WEB_TAG).find((socket) => socket.readyState === WebSocket.OPEN);
  }
  async fetch(request) {
    const connector = this.connector();
    if (!connector)
      return offline("no connector is connected to the hub");
    if (this.exchanges.size >= MAX_EXCHANGES)
      return busy();
    const id = randomId();
    const exchange = new Exchange(id, this.uploads, (kind, payload) => {
      if (connector.readyState === WebSocket.OPEN)
        connector.send(message(kind, id, payload));
    });
    this.exchanges.set(id, exchange);
    request.signal.addEventListener("abort", () => this.giveUp(exchange));
    const { pathname, search } = new URL(request.url);
    const websocket = request.headers.get("upgrade")?.toLowerCase() === "websocket";
    const { method, headers, body } = request;
    const asked = { method, path: pathname + search, headers: [...headers], body: body !== null, websocket };
    try {
      exchange.send(KIND.HEAD, encoder.encode(JSON.stringify(asked)));
      if (body)
        exchange.upload(body).catch(() => this.giveUp(exchange));
      const head = await exchange.head.promise;
      return websocket && head.status === 101 ? this.upgraded(exchange, head) : this.answered(exchange, head, method);
    } catch (err) {
      this.giveUp(exchange);
      return offline(`the connector gave no answer: ${err}`);
    }
  }
  upgraded(exchange, { headers }) {
    this.exchanges.delete(exchange.id);
    const { 0: outer, 1: inner } = new WebSocketPair;
    this.ctx.acceptWebSocket(inner, [BROWSER_TAG, browserTag(exchange.id)]);
    inner.serializeAttachment({ exchange: exchange.id });
    return new Response(null, { status: 101, webSocket: outer, headers });
  }
  answered(exchange, { status, headers }, method) {
    const answer = new Headers(headers);
    if (method === "HEAD" || NULL_BODY_STATUSES.includes(status)) {
      this.exchanges.delete(exchange.id);
      exchange.finish();
      return new Response(null, { status, headers: answer });
    }
    const length = answer.get("content-length");
    const body = exchange.download(length === null ? undefined : Number(length));
    exchange.answer?.closed.catch(() => this.giveUp(exchange));
    return new Response(body, { status, headers: answer, encodeBody: "manual" });
  }
  giveUp(exchange) {
    if (!this.exchanges.delete(exchange.id))
      return;
    if (!exchange.isUnsettled())
      exchange.send(KIND.RESET);
    exchange.fail(new Error("given up"));
  }
  fromConnector(data) {
    const view = new DataView(data);
    const kind = view.getUint8(0);
    const id = view.getBigUint64(1);
    const payload = new Uint8Array(data, HEADER_BYTES);
    const exchange = this.exchanges.get(id);
    if (!exchange)
      return this.toBrowser(kind, id, payload);
    switch (kind) {
      case KIND.HEAD:
        return exchange.head.resolve(JSON.parse(decoder.decode(payload)));
      case KIND.DATA:
      case KIND.END:
        exchange.write(payload, kind === KIND.END);
        exchange.written.then(() => {
          if (kind !== KIND.END)
            return;
          this.exchanges.delete(id);
          exchange.finish();
        }, () => this.giveUp(exchange));
        return;
      case KIND.CREDIT:
        return exchange.credit(view.getUint32(HEADER_BYTES));
      case KIND.RESET:
        this.exchanges.delete(id);
        return exchange.fail(new Error("the connector ended the request"));
    }
  }
  toBrowser(kind, id, payload) {
    if (kind === KIND.RESET && payload.length > 0)
      this.uploads.left(id);
    if ((kind === KIND.DATA || kind === KIND.END) && payload.length > 0)
      this.connector()?.send(message(KIND.RESET, id));
    const browser = this.ctx.getWebSockets(browserTag(id)).find((socket) => socket.readyState === WebSocket.OPEN);
    if (!browser)
      return;
    if (kind === KIND.TEXT)
      browser.send(decoder.decode(payload));
    else if (kind === KIND.BINARY)
      browser.send(payload);
    else if (kind === KIND.CLOSE)
      closeWith(browser, payload);
    else if (kind === KIND.RESET)
      browser.close(CLOSE_CONNECTOR_GONE, "the connector ended the connection");
  }
  fromBrowser(browser, data) {
    const isText = typeof data === "string";
    const payload = isText ? encoder.encode(data) : new Uint8Array(data);
    this.connector()?.send(message(isText ? KIND.TEXT : KIND.BINARY, exchangeOf(browser), payload));
  }
  browserClosed(browser, code, reason) {
    const text = encoder.encode(reason);
    const payload = new Uint8Array(2 + text.length);
    new DataView(payload.buffer).setUint16(0, code);
    payload.set(text, 2);
    this.connector()?.send(message(KIND.CLOSE, exchangeOf(browser), payload));
  }
  connectorGone() {
    for (const exchange of this.exchanges.values())
      exchange.fail(new Error("the connector's connection is gone"));
    this.exchanges.clear();
    this.uploads = new Uploads;
    for (const browser of this.ctx.getWebSockets(BROWSER_TAG)) {
      if (browser.readyState === WebSocket.OPEN)
        browser.close(CLOSE_CONNECTOR_GONE, "the connector is gone");
    }
  }
}
function isBrowser(tags) {
  return tags[0] === BROWSER_TAG;
}
function randomId() {
  return new DataView(crypto.getRandomValues(new Uint8Array(8)).buffer).getBigUint64(0);
}
function browserTag(id) {
  return `${BROWSER_TAG}:${id}`;
}
function exchangeOf(browser) {
  return browser.deserializeAttachment().exchange;
}
function closeWith(browser, payload) {
  const code = new DataView(payload.buffer, payload.byteOffset).getUint16(0);
  if (code === CLOSE_NO_CODE)
    browser.close();
  else
    browser.close(code, decoder.decode(payload.subarray(2)));
}
function message(kind, id, payload = new Uint8Array) {
  const bytes = new Uint8Array(HEADER_BYTES + payload.length);
  const view = new DataView(bytes.buffer);
  view.setUint8(0, kind);
  view.setBigUint64(1, id);
  bytes.set(payload, HEADER_BYTES);
  return bytes;
}
function u32(value) {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value);
  return bytes;
}
function busy() {
  return new Response(`Too many requests at once
`, {
    status: 503,
    headers: { "cache-control": "no-store", "retry-after": "1" }
  });
}

// crates/flareway-relay/src/hub.ts
var CONNECTOR_PATH = "/.flareway/connector";
var LINK_PATH = "/.flareway/link";
var PROTOCOL_HEADER = "sec-websocket-protocol";
var CONNECTOR_ID_HEADER = "x-flareway-connector-id";
var NEW_LINK = "new";
var TICKET_DOMAIN = "flareway-link-v1";
var SESSION_BYTES = 16;
var SESSION_RE = /^[0-9a-f]{32}$/;
var CONNECTOR_ID_RE = SESSION_RE;
var HMAC = { name: "HMAC", hash: "SHA-256" };
var HUB_NAME = "hub";
var HUB_ORIGIN = "https://hub";
var HUB_CONTROL = "/control";
var HUB_WEB = "/web";
var WEB_HOST = "web";
var CONNECTOR_WEB_PATH = `${CONNECTOR_PATH}${HUB_WEB}`;
var CONTROL_TAG = "control";
var OTHER_SIDE = { client: "connector", connector: "client" };
var CLOSE_DONE = 1000;
var CLOSE_ABNORMAL = 1006;
var CLOSE_LINK_REPLACED = 4000;
var CLOSE_CONTROL_REPLACED = 4001;
var UNSENDABLE_CLOSES = [1005, 1006, 1015];
async function serveHub(request, path, isCarrier, hub, secret) {
  if (!secret)
    return forbidden(`The relay has no secret
`);
  if (isCarrier)
    return openLink(request, hub, secret);
  if (path === LINK_PATH)
    return resumeLink(request, hub, secret);
  if (matchesPrefix(path, CONNECTOR_PATH))
    return serveConnector(request, path, hub, secret);
  return notFound();
}
function isReserved(path) {
  return path === LINK_PATH || matchesPrefix(path, CONNECTOR_PATH);
}
function askWeb(hub, request) {
  const url = new URL(request.url);
  url.host = WEB_HOST;
  return hub.get(hub.idFromName(HUB_NAME)).fetch(new Request(url, request));
}
async function openLink(request, hub, secret) {
  if (!isUpgrade(request) || request.headers.get(LINK_HEADER) !== NEW_LINK)
    return upgradeRequired();
  const session = crypto.getRandomValues(new Uint8Array(SESSION_BYTES)).toHex();
  const ticket = await createTicket(session, secret);
  return dial(request, hub, linkPath(session, "client"), { [LINK_HEADER]: ticket });
}
async function resumeLink(request, hub, secret) {
  const session = await ticketSession(request.headers.get(LINK_HEADER) ?? "", secret);
  if (!session)
    return forbidden(`Link ticket required
`);
  if (!isUpgrade(request))
    return upgradeRequired();
  return dial(request, hub, linkPath(session, "client"), {});
}
async function serveConnector(request, path, hub, secret) {
  if (!await sameSecret(request.headers.get(RELAY_SECRET_HEADER) ?? "", secret)) {
    return forbidden(`Connector authentication required
`);
  }
  const hubPath = connectorHubPath(path);
  if (!hubPath)
    return notFound();
  const id = request.headers.get(CONNECTOR_ID_HEADER) ?? "";
  if (!isUpgrade(request) || !CONNECTOR_ID_RE.test(id))
    return upgradeRequired();
  return dial(request, hub, hubPath, { [CONNECTOR_ID_HEADER]: id });
}
function connectorHubPath(path) {
  if (path === CONNECTOR_PATH)
    return HUB_CONTROL;
  if (path === CONNECTOR_WEB_PATH)
    return HUB_WEB;
  const session = path.slice(CONNECTOR_PATH.length + 1);
  return SESSION_RE.test(session) ? linkPath(session, "connector") : null;
}
function linkPath(session, side) {
  return `/${side}/${session}`;
}
function isUpgrade(request) {
  return request.headers.get("upgrade")?.toLowerCase() === "websocket";
}
function dial(request, hub, path, extra) {
  const headers = { upgrade: "websocket", ...extra };
  const clientIp = request.headers.get("cf-connecting-ip");
  if (clientIp)
    headers[CLIENT_IP_HEADER] = clientIp;
  const protocol = request.headers.get(PROTOCOL_HEADER);
  if (protocol)
    headers[PROTOCOL_HEADER] = protocol;
  return askHub(hub, path, headers);
}
async function askHub(hub, path, headers) {
  try {
    return await hub.get(hub.idFromName(HUB_NAME)).fetch(`${HUB_ORIGIN}${path}`, { headers });
  } catch (err) {
    return offline(`hub failed: ${err}`);
  }
}
function ticketMessage(session) {
  return textEncoder.encode(`${TICKET_DOMAIN}:${session}`);
}
function ticketKey(secret, usage) {
  return crypto.subtle.importKey("raw", textEncoder.encode(secret), HMAC, false, [usage]);
}
async function createTicket(session, secret) {
  const proof = await crypto.subtle.sign(HMAC, await ticketKey(secret, "sign"), ticketMessage(session));
  return `${session}.${new Uint8Array(proof).toBase64({ alphabet: "base64url", omitPadding: true })}`;
}
async function ticketSession(ticket, secret) {
  const [session = "", proof64 = "", ...rest] = ticket.split(".");
  if (rest.length > 0 || !SESSION_RE.test(session))
    return null;
  const proof = decodeBase64Url(proof64);
  if (!proof)
    return null;
  const valid = await crypto.subtle.verify(HMAC, await ticketKey(secret, "verify"), proof, ticketMessage(session));
  return valid ? session : null;
}
function upgradeRequired() {
  return new Response(`A flareway client is required: this address speaks the link protocol over a WebSocket
`, {
    status: 426,
    headers: { "cache-control": "no-store", upgrade: "websocket" }
  });
}
function notFound() {
  return new Response(`Not found
`, {
    status: 404,
    headers: { "cache-control": "no-store", "content-type": "text/plain; charset=utf-8" }
  });
}

class Hub {
  ctx;
  web;
  constructor(ctx) {
    this.ctx = ctx;
    this.web = new Web(ctx);
  }
  async fetch(request) {
    const { hostname, pathname } = new URL(request.url);
    if (hostname === WEB_HOST)
      return this.controlSocket() ? this.web.fetch(request) : noConnector();
    if (pathname === HUB_WEB)
      return this.acceptWeb(request);
    if (pathname === HUB_CONTROL)
      return this.acceptControl(request);
    const [, side, session = ""] = pathname.split("/");
    return side === "client" ? this.acceptClient(request, session) : this.acceptConnector(request, session);
  }
  acceptControl(request) {
    const connector = connectorId(request);
    const control = this.controlSocket();
    const isSame = control !== undefined && noteOf(control).connector === connector;
    this.replace(CONTROL_TAG, isSame ? CLOSE_LINK_REPLACED : CLOSE_CONTROL_REPLACED);
    for (const link of this.ctx.getWebSockets("connector")) {
      if (noteOf(link).connector !== connector)
        retire(link, CLOSE_LINK_REPLACED);
    }
    if (this.ctx.getWebSockets(WEB_TAG).some((web) => noteOf(web).connector !== connector))
      this.endWeb();
    const answer = this.accept(request, [CONTROL_TAG], { connector });
    for (const client of this.ctx.getWebSockets("client")) {
      if (isLive(client))
        this.announce(client);
    }
    return answer;
  }
  acceptWeb(request) {
    const connector = connectorId(request);
    const control = this.controlSocket();
    if (control && noteOf(control).connector !== connector)
      return replacedConnector();
    this.endWeb();
    return this.accept(request, [WEB_TAG], { connector });
  }
  endWeb() {
    this.replace(WEB_TAG, CLOSE_LINK_REPLACED);
    this.web.connectorGone();
  }
  acceptClient(request, session) {
    if (!this.controlSocket())
      return noConnector();
    const tag = linkTag("client", session);
    this.replace(tag, CLOSE_LINK_REPLACED);
    const clientIp = request.headers.get(CLIENT_IP_HEADER) ?? undefined;
    const answer = this.accept(request, ["client", tag], { clientIp });
    const client = this.liveSocket(tag);
    if (client)
      this.announce(client);
    return answer;
  }
  acceptConnector(request, session) {
    const connector = connectorId(request);
    const control = this.controlSocket();
    if (control && noteOf(control).connector !== connector)
      return replacedConnector();
    const tag = linkTag("connector", session);
    this.replace(tag, CLOSE_LINK_REPLACED);
    return this.accept(request, ["connector", tag], { connector });
  }
  accept(request, tags, note) {
    const { 0: outer, 1: inner } = new WebSocketPair;
    this.ctx.acceptWebSocket(inner, tags);
    inner.serializeAttachment(note);
    return new Response(null, { status: 101, webSocket: outer, headers: answerHeaders(request.headers) });
  }
  announce(client) {
    const { session } = this.linkEnd(client);
    if (this.liveSocket(linkTag("connector", session)))
      return;
    const { clientIp } = noteOf(client);
    this.controlSocket()?.send(JSON.stringify({ open: session, client_ip: clientIp }));
  }
  replace(tag, code) {
    for (const old of this.ctx.getWebSockets(tag))
      retire(old, code);
  }
  controlSocket() {
    return this.liveSocket(CONTROL_TAG);
  }
  liveSocket(tag) {
    return this.ctx.getWebSockets(tag).find(isLive);
  }
  isControl(socket) {
    return this.ctx.getTags(socket)[0] === CONTROL_TAG;
  }
  linkEnd(socket) {
    const [side, tag] = this.ctx.getTags(socket);
    if (!side || !tag)
      throw new Error("invariant: a socket of a link has the tags of its side and its session");
    return { side, session: tag.slice(side.length + 1) };
  }
  peer(socket) {
    const { side, session } = this.linkEnd(socket);
    return this.liveSocket(linkTag(OTHER_SIDE[side], session));
  }
  webSocketMessage(socket, message) {
    const tags = this.ctx.getTags(socket);
    if (isBrowser(tags))
      return this.web.fromBrowser(socket, message);
    if (tags[0] === WEB_TAG) {
      if (message instanceof ArrayBuffer && !noteOf(socket).replaced)
        this.web.fromConnector(message);
      return;
    }
    if (this.isControl(socket) || noteOf(socket).replaced)
      return;
    this.peer(socket)?.send(message);
  }
  webSocketClose(socket, code, reason) {
    answerClose(socket, code);
    this.ended(socket, code, reason);
  }
  webSocketError(socket) {
    this.ended(socket, CLOSE_ABNORMAL, "");
  }
  ended(socket, code, reason) {
    const tags = this.ctx.getTags(socket);
    if (isBrowser(tags))
      return this.web.browserClosed(socket, code, reason);
    if (tags[0] === WEB_TAG) {
      if (noteOf(socket).replaced)
        return;
      socket.serializeAttachment({ replaced: true });
      return this.web.connectorGone();
    }
    if (code !== CLOSE_DONE || this.isControl(socket) || noteOf(socket).replaced)
      return;
    this.peer(socket)?.close(CLOSE_DONE, "link ended");
  }
}
function linkTag(side, session) {
  return `${side}:${session}`;
}
function retire(socket, code) {
  socket.serializeAttachment({ replaced: true });
  if (isLive(socket))
    socket.close(code, "replaced");
}
function connectorId(request) {
  return request.headers.get(CONNECTOR_ID_HEADER) ?? undefined;
}
function replacedConnector() {
  return new Response(`Another connector serves this address now
`, {
    status: 409,
    headers: { "cache-control": "no-store" }
  });
}
function isLive(socket) {
  return socket.readyState === WebSocket.OPEN;
}
function answerClose(socket, code) {
  if (socket.readyState === WebSocket.CLOSED)
    return;
  if (UNSENDABLE_CLOSES.includes(code))
    socket.close();
  else
    socket.close(code);
}
function noteOf(socket) {
  return socket.deserializeAttachment() ?? {};
}
function answerHeaders(asked) {
  const headers = new Headers;
  const ticket = asked.get(LINK_HEADER);
  if (ticket)
    headers.set(LINK_HEADER, ticket);
  const protocol = asked.get(PROTOCOL_HEADER)?.split(",", 1)[0]?.trim();
  if (protocol)
    headers.set(PROTOCOL_HEADER, protocol);
  return headers;
}
function noConnector() {
  return offline("no connector is connected to the hub");
}

// crates/flareway-relay/src/relay.ts
var CONNECTOR_MARKER = "x-flareway-connector";
var RELAY_HOST_HEADER = "x-flareway-relay-host";
var TCP_SECRET_HEADER = "x-flareway-tcp-secret";
var CARRIER_TOKEN_HEADER = "x-flareway-carrier-token";
var CARRIER_POP_HEADER = "x-flareway-carrier-pop";
var CLIENT_SUB_HEADER = "x-flareway-client-sub";
var CLIENT_AUTH_HEADER = "x-flareway-client-auth";
var CLIENT_JTI_HEADER = "x-flareway-client-jti";
var CLIENT_KID_HEADER = "x-flareway-client-kid";
var CLIENT_IAT_HEADER = "x-flareway-client-iat";
var STRIPPED_HEADERS = [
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
  CLIENT_IAT_HEADER
];
var SSH_PATH = "/.flareway/ssh";
var TCP_PATH_PREFIX = "/.flareway/tcp";
var TCP_NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
var TOKEN_ISSUER = "flareway";
var TOKEN_TYP = "flareway-cap+jwt";
var POP_VERSION = "v1";
var POP_DOMAIN = "flareway-pop-v1";
var CLOCK_SKEW_SECS = 30;
var MAX_TTL_SECS = 365 * 24 * 60 * 60;
var MAX_TOKEN_BYTES = 4096;
var POP_REPLAY_WINDOW_SECS = 60;
var MAX_SEEN_NONCES = 2048;
var MAX_CACHED_KEYS = 256;
var UINT_RE = /^(?:0|[1-9]\d*)$/;
var SUBJECT_RE = /^[\x21-\x7e]{1,320}$/;
var TOKEN_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
var textDecoder = new TextDecoder("utf-8", { fatal: true });
var cachedPolicyRaw;
var cachedPolicy;
var keyCache = new Map;
var seenNonces = new Map;
var relay_default = {
  async fetch(request, env) {
    const inbound = new URL(request.url);
    const expectedSecret = expectedCarrierSecret(inbound.pathname, env);
    let policy = null;
    if (env.ACCESS_POLICY) {
      policy = getPolicy(env.ACCESS_POLICY);
      if (!policy) {
        return forbidden(`Invalid carrier access policy
`);
      }
    }
    let identity = null;
    if (isCarrierPath(inbound.pathname) && (expectedSecret || policy)) {
      const route = carrierRoute(inbound.pathname);
      if (!route) {
        return forbidden(`Carrier authentication required
`);
      }
      identity = await authorizeCarrier(request.headers, inbound, route, expectedSecret, policy);
      if (!identity) {
        return forbidden(`Carrier authentication required
`);
      }
    }
    const isHubPath = env.HUB && (isCarrierPath(inbound.pathname) || isReserved(inbound.pathname));
    if (env.HUB && isHubPath) {
      const isCarrier = carrierRoute(inbound.pathname) !== null;
      return serveHub(request, inbound.pathname, isCarrier, env.HUB, env.RELAY_SECRET);
    }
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
      if (identity.jti)
        headers.set(CLIENT_JTI_HEADER, identity.jti);
      if (identity.kid)
        headers.set(CLIENT_KID_HEADER, identity.kid);
      if (identity.iat)
        headers.set(CLIENT_IAT_HEADER, identity.iat);
    }
    headers.set("x-forwarded-host", inbound.host);
    headers.set("x-forwarded-proto", "https");
    const client = request.headers.get("cf-connecting-ip");
    if (client)
      headers.set(CLIENT_IP_HEADER, client);
    let response;
    try {
      const forwarding = [new Request(upstream, request), { headers, redirect: "manual" }];
      if (env.HUB)
        response = await askWeb(env.HUB, new Request(...forwarding));
      else
        response = await (env.TUNNEL ? env.TUNNEL.fetch(...forwarding) : fetch(...forwarding));
    } catch (err) {
      return offline(`fetch failed: ${err}`);
    }
    if (response.status === 101 || response.webSocket)
      return response;
    if (!env.HUB && !response.headers.has(CONNECTOR_MARKER)) {
      return offline(`upstream ${response.status} without connector marker, cf-ray ${response.headers.get("cf-ray")}`);
    }
    const forwarded = new Response(response.body, response);
    forwarded.headers.delete(CONNECTOR_MARKER);
    const location = forwarded.headers.get("location");
    if (location)
      forwarded.headers.set("location", rehome(location, upstream, target, inbound));
    return forwarded;
  }
};
function isCarrierPath(path) {
  return matchesPrefix(path, SSH_PATH) || matchesPrefix(path, TCP_PATH_PREFIX);
}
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
function expectedCarrierSecret(path, env) {
  if (matchesPrefix(path, SSH_PATH)) {
    return env.SSH_SECRET || env.TCP_SECRET || null;
  }
  if (matchesPrefix(path, TCP_PATH_PREFIX)) {
    return env.TCP_SECRET || null;
  }
  return null;
}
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
function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function isSafeInteger(value) {
  return Number.isSafeInteger(value);
}
async function authorizeCarrier(headers, inbound, route, expectedSecret, policy) {
  const secretHeader = headers.get(TCP_SECRET_HEADER);
  const tokenHeader = headers.get(CARRIER_TOKEN_HEADER);
  const popHeader = headers.get(CARRIER_POP_HEADER);
  const presented = [secretHeader, tokenHeader, popHeader].filter((v) => v !== null && v !== "");
  if (presented.length !== 1) {
    return null;
  }
  if (secretHeader) {
    if (!expectedSecret || !await sameSecret(secretHeader, expectedSecret)) {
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
async function verifyToken(token, expectedHost, route, policy, nowSecs) {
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
  if (header.alg !== "EdDSA" || header.typ !== TOKEN_TYP || typeof header.kid !== "string" || header.jwk !== undefined || header.jku !== undefined || header.crit !== undefined) {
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
  if (claims.iss !== TOKEN_ISSUER || claims.aud !== expectedHost || typeof claims.sub !== "string" || !SUBJECT_RE.test(claims.sub) || typeof claims.jti !== "string" || !TOKEN_ID_RE.test(claims.jti) || !isSafeInteger(claims.iat) || !isSafeInteger(claims.exp) || claims.iat < 0 || claims.exp <= claims.iat || claims.exp - claims.iat > MAX_TTL_SECS || claims.exp <= nowSecs || claims.iat > nowSecs + CLOCK_SKEW_SECS) {
    return null;
  }
  if (!Array.isArray(claims.scopes) || claims.scopes.length === 0 || !claims.scopes.some((scope) => typeof scope === "string" && scopeMatchesRoute(scope, route))) {
    return null;
  }
  if (policy.rs.has(claims.sub) || policy.rj.has(claims.jti)) {
    return null;
  }
  if (Object.hasOwn(policy.nb, claims.sub)) {
    const notBefore = policy.nb[claims.sub];
    if (typeof notBefore !== "number" || claims.iat < notBefore)
      return null;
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
    iat: String(claims.iat)
  };
}
async function verifyPop(header, expectedHost, pathname, route, policy, nowSecs) {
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
  if (!isPlainObject(keyEntry) || typeof keyEntry.s !== "string" || !SUBJECT_RE.test(keyEntry.s) || typeof keyEntry.p !== "string" || !Array.isArray(keyEntry.c) || policy.rs.has(keyEntry.s) || !keyEntry.c.some((scope) => typeof scope === "string" && scopeMatchesRoute(scope, route))) {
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
  const message = textEncoder.encode(`${POP_DOMAIN}
GET
${expectedHost}
${pathname}
${tsText}
${nonceB64}`);
  const ok = await verifyEd25519(keyEntry.p, sigBytes, message);
  if (!ok) {
    return null;
  }
  if (seenNonces.has(nonceB64)) {
    return null;
  }
  recordNonce(nonceB64, nowSecs);
  return {
    sub: keyEntry.s,
    auth: "pubkey",
    kid
  };
}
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
function recordNonce(nonce, nowSecs) {
  if (seenNonces.size >= MAX_SEEN_NONCES) {
    const oldest = seenNonces.keys().next().value;
    if (oldest !== undefined)
      seenNonces.delete(oldest);
  }
  seenNonces.set(nonce, nowSecs);
}
function scopeMatchesRoute(scope, route) {
  if (scope === "*" || scope === route) {
    return true;
  }
  return scope === "tcp:*" && route.startsWith("tcp:");
}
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
async function verifyEd25519(pubB64, sigBytes, message) {
  try {
    const key = await importEd25519Key(pubB64);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, message);
  } catch {
    return false;
  }
}
function importEd25519Key(pubB64) {
  let cached = keyCache.get(pubB64);
  if (!cached) {
    const raw = decodeBase64Url(pubB64);
    if (!raw || raw.length !== 32) {
      return Promise.reject(new Error("invalid raw Ed25519 public key"));
    }
    if (keyCache.size >= MAX_CACHED_KEYS) {
      const oldest = keyCache.keys().next().value;
      if (oldest !== undefined)
        keyCache.delete(oldest);
    }
    cached = crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]).catch((err) => {
      keyCache.delete(pubB64);
      throw err;
    });
    keyCache.set(pubB64, cached);
  }
  return cached;
}
export {
  Hub,
  relay_default as default
};
