// A hub in the local Workers runtime, and both of its ends.
import { expect } from "bun:test";
import { Miniflare } from "miniflare";
import { createHmac } from "node:crypto";
import { request as httpRequest } from "node:http";
import { relayWorker, text } from "./worker.js";

export const PROOF = "connector-test-proof-32-bytes-minimum";
export const TCP_SECRET = "relay-test-tcp-shared-secret-32-bytes";
export const LINK = "x-flareway-link";
export const CONNECTOR = { "x-flareway-relay-secret": PROOF, "x-flareway-connector-id": "a".repeat(32) };
export const OTHER_CONNECTOR = { ...CONNECTOR, "x-flareway-connector-id": "b".repeat(32) };
export const SESSION = "0123456789abcdef0123456789abcdef";
// Computed with Python's hmac module, so that every implementation can check against the same value.
export const EXAMPLE_PROOF = "8ySngKpW_fG9bMUdwr6UucKy9lFuBB4JExUr1AGe5D4";
// Why: a message that must not arrive is proven absent by one sent after it. Nothing here waits for silence, so this
// only bounds a test that already failed.
const WAIT_MS = 5000;

/** A client WebSocket that keeps what it received until a test asks for it. */
export class Socket {
  /** @param {WebSocket} socket */
  constructor(socket) {
    this.socket = socket;
    /** @type {(string | ArrayBuffer)[]} */
    this.received = [];
    /** @type {(() => void)[]} */
    this.waiting = [];
    /** @type {number | undefined} */
    this.closed = undefined;
    socket.binaryType = "arraybuffer";
    const wake = () => this.waiting.splice(0).forEach((resume) => resume());
    socket.addEventListener("message", ({ data }) => {
      this.received.push(data);
      wake();
    });
    socket.addEventListener("close", ({ code }) => {
      this.closed = code;
      wake();
    });
  }

  /** @template T @param {() => T | undefined} read @returns {Promise<T>} */
  async until(read) {
    const deadline = Date.now() + WAIT_MS;
    for (;;) {
      const found = read();
      if (found !== undefined) return found;
      const left = deadline - Date.now();
      if (left <= 0) throw new Error("the socket got neither the message nor the close the test waits for");
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, left);
        this.waiting.push(() => {
          clearTimeout(timer);
          resolve(undefined);
        });
      });
    }
  }

  next() {
    return this.until(() => this.received.shift());
  }

  async nextBytes() {
    return [...new Uint8Array(/** @type {ArrayBuffer} */ (await this.next()))];
  }

  async nextOpen() {
    return JSON.parse(/** @type {string} */ (await this.next()));
  }

  /** The code the hub closes this socket with. */
  async closeCode() {
    const deadline = Date.now() + WAIT_MS;
    while (this.socket.readyState === WebSocket.OPEN && Date.now() < deadline) await Bun.sleep(5);
    // Why: Bun reports a close only once the connection ends, and the local runtime keeps that open.
    if (this.socket.readyState === WebSocket.CLOSING) this.socket.terminate();
    return this.until(() => this.closed);
  }

  /** Closes this end and waits until the hub has handled it.
   * @param {number} code */
  close(code) {
    this.socket.close(code);
    return this.until(() => this.closed);
  }
}

/**
 * @typedef {{
 *   dial: (path: string, headers?: Record<string, string>, protocols?: string[]) => Promise<Socket>,
 *   host: string,
 *   request: (path: string, headers?: Record<string, string>, options?: BunFetchRequestInit) => Promise<Response>,
 *   handshake: (path: string, headers?: Record<string, string>) => Promise<{ status: number, headers: Record<string, string> }>,
 *   socketUrl: (path: string) => string,
 *   leave: (path: string) => Promise<void>,
 *   refused: (path: string, headers?: Record<string, string>) => Promise<number>,
 * }} Relay
 */

// A client that leaves: at the first bytes of an answer, or after a moment without any.
// Why a Worker: the local runtime does not tell a Worker that a client closed its connection, only that a calling Worker
// gave up. Cloudflare tells it both (tools/probes/do-relay/leaving.py).
const LEAVER = {
  config: {
    name: "leaver",
    compatibilityDate: "2026-09-01",
    env: { RELAY: { type: "worker", worker: "relay" } },
    manifest: {
      mainModule: "leaver.js",
      modules: {
        "leaver.js": {
          type: "esm",
          contents: `export default { async fetch({ url }, env) {
            const leaving = new AbortController();
            setTimeout(() => leaving.abort(), 300);
            try {
              const answer = await env.RELAY.fetch(url, { signal: leaving.signal });
              await answer.body.getReader().read();
              leaving.abort();
            } catch {}
            return new Response();
          } }`,
        },
      },
    },
  },
};

/** @param {Record<string, string>} secrets @param {(relay: Relay) => Promise<void>} check */
export async function withHub(secrets, check) {
  const env = Object.fromEntries(Object.entries(secrets).map(([name, value]) => [name, text(value)]));
  const mf = new Miniflare({
    cf: false,
    workers: [
      relayWorker(
        { ...env, HUB: { type: "durable-object", worker: "relay", exportName: "Hub" } },
        { Hub: { type: "durable-object", storage: "sqlite" } },
      ),
      LEAVER,
    ],
  });
  try {
    const base = await mf.ready;
    /** @type {Relay["request"]} */
    const request = (path, headers = {}, options = {}) => fetch(new URL(path, base), { ...options, headers });
    await check({
      host: base.host,
      request,
      dial: (path, headers = {}, protocols = []) => dial(new URL(path, base), headers, protocols),
      leave: async (path) => void (await (await mf.getWorker("leaver")).fetch(new URL(path, base).href)),
      socketUrl: (path) => webSocketUrl(new URL(path, base)).href,
      handshake: (path, headers = {}) => handshake(new URL(path, base), headers),
      refused: async (path, headers = {}) => (await handshake(new URL(path, base), headers)).status,
    });
  } finally {
    await mf.dispose();
  }
}

const UPGRADE = {
  connection: "Upgrade",
  upgrade: "websocket",
  "sec-websocket-version": "13",
  "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==",
};

/** Asks for a WebSocket and reads only the answer's head, which Bun's WebSocket does not show.
 * @param {URL} url @param {Record<string, string>} headers
 * @returns {Promise<{ status: number, headers: Record<string, string> }>} */
export function handshake(url, headers) {
  const { promise, resolve, reject } = Promise.withResolvers();
  const asking = httpRequest(url, { headers: { ...UPGRADE, ...headers } });
  const answered = (/** @type {any} */ response) => {
    resolve({ status: response.statusCode, headers: response.headers });
    asking.destroy();
  };
  asking.on("upgrade", answered).on("response", answered).on("error", reject);
  asking.end();
  return promise;
}

/** @param {URL} url @returns {URL} */
function webSocketUrl(url) {
  url.protocol = "ws:";
  return url;
}

/** @param {URL} url @param {Record<string, string>} headers @param {string[]} protocols @returns {Promise<Socket>} */
export function dial(url, headers, protocols) {
  const { promise, resolve, reject } = Promise.withResolvers();
  const socket = new WebSocket(webSocketUrl(url), { headers, protocols });
  const opened = new Socket(socket);
  socket.addEventListener("open", () => resolve(opened));
  socket.addEventListener("error", () => reject(new Error(`could not open ${url.pathname}`)));
  return promise;
}

/** @param {string} session @param {string} [secret] */
export function ticketFor(session, secret = PROOF) {
  return `${session}.${createHmac("sha256", secret).update(`flareway-link-v1:${session}`).digest("base64url")}`;
}

/** Opens a link from both ends.
 * @param {Relay} relay */
export async function openLink(relay) {
  const control = await relay.dial("/.flareway/connector", CONNECTOR);
  const client = await relay.dial("/.flareway/ssh", { [LINK]: "new" });
  const { open: session } = await control.nextOpen();
  const connector = await relay.dial(`/.flareway/connector/${session}`, CONNECTOR);
  return { control, client, connector, session, resume: { [LINK]: ticketFor(session) } };
}

/** @param {Socket} from @param {Socket} to @param {number[]} bytes */
export async function expectPassed(from, to, bytes) {
  from.socket.send(new Uint8Array(bytes));
  expect(await to.nextBytes()).toEqual(bytes);
}
