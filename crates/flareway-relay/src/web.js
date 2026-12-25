// Web requests through the hub. All of them share one WebSocket to the connector, as numbered exchanges.
// Each exchange has its own window in each direction, so one slow browser holds up nobody else.
import { offline } from "./shared.js";

export const WEB_TAG = "web";
const BROWSER_TAG = "browser";

/** What a message is about: one byte, then the exchange's number, then the payload. */
const KIND = {
  /** hub: `{method, path, headers, body, websocket}`; connector: `{status, headers}`. */
  HEAD: 1,
  DATA: 2,
  /** The last bytes of a body, possibly none. */
  END: 3,
  /** The sender gave the exchange up. The connector answers one that has a payload with the same. */
  RESET: 4,
  /** The receiver of a body has passed on this many more bytes (u32). */
  CREDIT: 5,
  TEXT: 6,
  BINARY: 7,
  /** A WebSocket's end: the code (u16), then the reason. */
  CLOSE: 8,
};
const HEADER_BYTES = 9;
// Why: what one direction of an exchange may have under way. The connector uses the same number.
const WINDOW_BYTES = 1024 * 1024;
// Why: one confirmation for each small chunk would cost a message each; at a quarter the sender never runs dry.
const CREDIT_BYTES = WINDOW_BYTES / 4;
// Why: uploads that the connector has not taken yet wait in this object, which has 128 MiB for everything. Up to this
// much they share; beyond that each may have only one chunk under way, so stalled uploads cannot stop the others.
const UPLOAD_BUDGET = 16 * WINDOW_BYTES;
const UPLOAD_CHUNK_BYTES = 32 * 1024;
// Why: browsers ask for up to 100 files of a page at once. Answers fill at most the connector's own budget, whatever this
// limit is, so it only keeps a flood of requests from piling up.
const MAX_EXCHANGES = 500;
const NULL_BODY_STATUSES = [204, 205, 304];
const CLOSE_CONNECTOR_GONE = 1012;
const CLOSE_NO_CODE = 1005;

const encoder = new TextEncoder();
// Why: a byte order mark at the start of a WebSocket message belongs to the message.
const decoder = new TextDecoder("utf-8", { ignoreBOM: true });

/** @typedef {{ status: number, headers: [string, string][] }} AnswerHead */

/** The upload bytes that the connector has not confirmed, of all exchanges together. */
class Uploads {
  constructor() {
    this.free = UPLOAD_BUDGET;
    /** What exchanges that were given up still have on the way, until the connector answers their RESET.
     * @type {Map<bigint, number>} */
    this.leaving = new Map();
    /** @type {(() => void)[]} */
    this.waiting = [];
  }

  /** Resolves when something may have changed. @returns {Promise<void>} */
  changed() {
    return new Promise((resolve) => this.waiting.push(() => resolve()));
  }

  wake() {
    for (const resume of this.waiting.splice(0)) resume();
  }

  /** @param {number} bytes */
  release(bytes) {
    this.free += bytes;
    this.wake();
  }

  /** @param {bigint} id */
  left(id) {
    this.release(this.leaving.get(id) ?? 0);
    this.leaving.delete(id);
  }
}

/** A request that a browser waits on, as long as the object stays awake for it. */
class Exchange {
  /** @param {bigint} id @param {Uploads} uploads @param {(kind: number, payload?: Uint8Array) => void} send */
  constructor(id, uploads, send) {
    this.id = id;
    this.uploads = uploads;
    this.send = send;
    /** @type {PromiseWithResolvers<AnswerHead>} */
    this.head = Promise.withResolvers();
    // Why: the request can be given up before anyone waits for its head.
    this.head.promise.catch(() => {});
    /** Whether the request's body is not sent to its end yet. */
    this.uploading = false;
    /** Upload bytes that the connector has not confirmed, and how many of them count against the shared budget. */
    this.sent = 0;
    this.shared = 0;
    /** @type {WritableStreamDefaultWriter<Uint8Array> | undefined} */
    this.answer = undefined;
    /** @type {Promise<void>} */
    this.written = Promise.resolve();
    this.writes = 0;
    this.unconfirmed = 0;
    this.ended = false;
  }

  /** Takes room for a chunk of an upload, if there is any. @param {number} bytes @returns {boolean} */
  reserve(bytes) {
    if (this.sent + bytes > WINDOW_BYTES) return false;
    const isFirst = this.sent === 0;
    if (!isFirst && this.uploads.free < bytes) return false;
    if (!isFirst) {
      this.uploads.free -= bytes;
      this.shared += bytes;
    }
    this.sent += bytes;
    return true;
  }

  /** @param {ReadableStream<Uint8Array>} body */
  async upload(body) {
    this.uploading = true;
    const reader = body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      for (let start = 0; start < value.length; start += UPLOAD_CHUNK_BYTES) {
        const chunk = value.subarray(start, start + UPLOAD_CHUNK_BYTES);
        while (!this.ended && !this.reserve(chunk.length)) await this.uploads.changed();
        if (this.ended) return reader.cancel();
        this.send(KIND.DATA, chunk);
      }
    }
    if (this.ended) return;
    this.uploading = false;
    this.send(KIND.END);
  }

  /** @param {number} bytes */
  credit(bytes) {
    const taken = Math.min(bytes, this.sent);
    const shared = Math.min(taken, this.shared);
    this.sent -= taken;
    this.shared -= shared;
    this.uploads.release(shared);
  }

  /** The stream the browser reads. @param {number | undefined} length @returns {ReadableStream} */
  download(length) {
    const { readable, writable } =
      length === undefined ? new IdentityTransformStream() : new FixedLengthStream(length);
    this.answer = writable.getWriter();
    return readable;
  }

  /** @param {Uint8Array} bytes @param {boolean} last */
  write(bytes, last) {
    const { answer } = this;
    if (!answer) return;
    this.writes += 1;
    this.written = this.written.then(async () => {
      if (bytes.length > 0) {
        // Why: this resolves once the browser's side has taken the bytes, so credit follows the browser's pace.
        await answer.write(bytes);
        this.unconfirmed += bytes.length;
      }
      if (last) await answer.close();
      this.writes -= 1;
      // Why also when nothing waits: a quiet answer must not keep a part of the budget that all answers share.
      if (this.writes === 0 || this.unconfirmed >= CREDIT_BYTES) this.confirm();
    });
  }

  /** Tells the connector what the browser's side has taken. */
  confirm() {
    if (this.unconfirmed === 0) return;
    this.send(KIND.CREDIT, u32(this.unconfirmed));
    this.unconfirmed = 0;
  }

  /** Whether the connector must still hear that the rest of the request does not come, or say what has arrived.
   * @returns {boolean} */
  isUnsettled() {
    return this.uploading || this.sent > UPLOAD_CHUNK_BYTES;
  }

  /** Ends the hub's part. An upload that nobody reads any more stops. */
  finish() {
    if (this.ended) return;
    this.ended = true;
    // Why: what is still on its way takes up memory here until the connector has it.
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

  /** @param {Error} reason */
  fail(reason) {
    this.finish();
    this.head.reject(reason);
    this.answer?.abort(reason).catch(() => {});
  }
}

/** The web side of the hub. */
export class Web {
  /** @param {DurableObjectState} ctx */
  constructor(ctx) {
    this.ctx = ctx;
    /** @type {Map<bigint, Exchange>} */
    this.exchanges = new Map();
    this.uploads = new Uploads();
  }

  /** @returns {WebSocket | undefined} */
  connector() {
    return this.ctx.getWebSockets(WEB_TAG).find((socket) => socket.readyState === WebSocket.OPEN);
  }

  /** @param {Request} request @returns {Promise<Response>} */
  async fetch(request) {
    const connector = this.connector();
    if (!connector) return offline("no connector is connected to the hub");
    if (this.exchanges.size >= MAX_EXCHANGES) return busy();
    const id = crypto.getRandomValues(new BigUint64Array(1))[0];
    const exchange = new Exchange(id, this.uploads, (kind, payload) => {
      if (connector.readyState === WebSocket.OPEN) connector.send(message(kind, id, payload));
    });
    this.exchanges.set(id, exchange);
    request.signal.addEventListener("abort", () => this.giveUp(exchange));
    const { pathname, search } = new URL(request.url);
    const websocket = request.headers.get("upgrade")?.toLowerCase() === "websocket";
    const { method, headers, body } = request;
    const asked = { method, path: pathname + search, headers: [...headers], body: body !== null, websocket };
    try {
      exchange.send(KIND.HEAD, encoder.encode(JSON.stringify(asked)));
      if (body) exchange.upload(body).catch(() => this.giveUp(exchange));
      const head = await exchange.head.promise;
      return websocket && head.status === 101 ? this.upgraded(exchange, head) : this.answered(exchange, head, method);
    } catch (err) {
      this.giveUp(exchange);
      return offline(`the connector gave no answer: ${err}`);
    }
  }

  /** @param {Exchange} exchange @param {AnswerHead} head @returns {Response} */
  upgraded(exchange, { headers }) {
    // Why: from here on the socket's attachment is all there is to know, so the object may sleep.
    this.exchanges.delete(exchange.id);
    const { 0: outer, 1: inner } = new WebSocketPair();
    this.ctx.acceptWebSocket(inner, [BROWSER_TAG, browserTag(exchange.id)]);
    inner.serializeAttachment({ exchange: exchange.id });
    return new Response(null, { status: 101, webSocket: outer, headers });
  }

  /** @param {Exchange} exchange @param {AnswerHead} head @param {string} method @returns {Response} */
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
    // Why: the origin's bytes are already in the encoding that its header names.
    return new Response(body, { status, headers: answer, encodeBody: "manual" });
  }

  /** @param {Exchange} exchange */
  giveUp(exchange) {
    if (!this.exchanges.delete(exchange.id)) return;
    if (!exchange.isUnsettled()) exchange.send(KIND.RESET);
    exchange.fail(new Error("given up"));
  }

  /** @param {ArrayBuffer} data */
  fromConnector(data) {
    const view = new DataView(data);
    const kind = view.getUint8(0);
    const id = view.getBigUint64(1);
    const payload = new Uint8Array(data, HEADER_BYTES);
    const exchange = this.exchanges.get(id);
    if (!exchange) return this.toBrowser(kind, id, payload);
    switch (kind) {
      case KIND.HEAD:
        return exchange.head.resolve(JSON.parse(decoder.decode(payload)));
      case KIND.DATA:
      case KIND.END:
        exchange.write(payload, kind === KIND.END);
        exchange.written.then(
          () => {
            if (kind !== KIND.END) return;
            this.exchanges.delete(id);
            exchange.finish();
          },
          () => this.giveUp(exchange),
        );
        return;
      case KIND.CREDIT:
        return exchange.credit(view.getUint32(HEADER_BYTES));
      case KIND.RESET:
        this.exchanges.delete(id);
        return exchange.fail(new Error("the connector ended the request"));
    }
  }

  /** @param {number} kind @param {bigint} id @param {Uint8Array} payload */
  toBrowser(kind, id, payload) {
    // Why the length: a RESET of the connector's own may have crossed ours, and says nothing about what has arrived.
    if (kind === KIND.RESET && payload.length > 0) this.uploads.left(id);
    // Why: the connector waits until the bytes of a body are confirmed, and nobody is left to take these.
    if ((kind === KIND.DATA || kind === KIND.END) && payload.length > 0) this.connector()?.send(message(KIND.RESET, id));
    const browser = this.ctx.getWebSockets(browserTag(id)).find((socket) => socket.readyState === WebSocket.OPEN);
    if (!browser) return;
    if (kind === KIND.TEXT) browser.send(decoder.decode(payload));
    else if (kind === KIND.BINARY) browser.send(payload);
    else if (kind === KIND.CLOSE) closeWith(browser, payload);
    else if (kind === KIND.RESET) browser.close(CLOSE_CONNECTOR_GONE, "the connector ended the connection");
  }

  /** @param {WebSocket} browser @param {string | ArrayBuffer} data */
  fromBrowser(browser, data) {
    const isText = typeof data === "string";
    const payload = isText ? encoder.encode(data) : new Uint8Array(data);
    this.connector()?.send(message(isText ? KIND.TEXT : KIND.BINARY, exchangeOf(browser), payload));
  }

  /** @param {WebSocket} browser @param {number} code @param {string} reason */
  browserClosed(browser, code, reason) {
    const text = encoder.encode(reason);
    const payload = new Uint8Array(2 + text.length);
    new DataView(payload.buffer).setUint16(0, code);
    payload.set(text, 2);
    this.connector()?.send(message(KIND.CLOSE, exchangeOf(browser), payload));
  }

  /** Ends everything that the connector's socket carried. */
  connectorGone() {
    for (const exchange of this.exchanges.values()) exchange.fail(new Error("the connector's connection is gone"));
    this.exchanges.clear();
    // Why: an upload that still waits holds on to the old one, and has ended.
    this.uploads = new Uploads();
    for (const browser of this.ctx.getWebSockets(BROWSER_TAG)) {
      if (browser.readyState === WebSocket.OPEN) browser.close(CLOSE_CONNECTOR_GONE, "the connector is gone");
    }
  }
}

/** @param {string[]} tags @returns {boolean} */
export function isBrowser(tags) {
  return tags[0] === BROWSER_TAG;
}

/** @param {bigint} id @returns {string} */
function browserTag(id) {
  return `${BROWSER_TAG}:${id}`;
}

/** @param {WebSocket} browser @returns {bigint} */
function exchangeOf(browser) {
  return browser.deserializeAttachment().exchange;
}

/** @param {WebSocket} browser @param {Uint8Array} payload */
function closeWith(browser, payload) {
  const code = new DataView(payload.buffer, payload.byteOffset).getUint16(0);
  // Why: 1005 stands for a close without a code and may not be sent.
  if (code === CLOSE_NO_CODE) browser.close();
  else browser.close(code, decoder.decode(payload.subarray(2)));
}

/** @param {number} kind @param {bigint} id @param {Uint8Array} [payload] @returns {Uint8Array} */
function message(kind, id, payload = new Uint8Array()) {
  const bytes = new Uint8Array(HEADER_BYTES + payload.length);
  const view = new DataView(bytes.buffer);
  view.setUint8(0, kind);
  view.setBigUint64(1, id);
  bytes.set(payload, HEADER_BYTES);
  return bytes;
}

/** @param {number} value @returns {Uint8Array} */
function u32(value) {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value);
  return bytes;
}

/** @returns {Response} */
function busy() {
  return new Response("Too many requests at once\n", {
    status: 503,
    headers: { "cache-control": "no-store", "retry-after": "1" },
  });
}
