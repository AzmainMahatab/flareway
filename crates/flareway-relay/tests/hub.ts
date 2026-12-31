// A hub in the local Workers runtime, and both of its ends.
import { expect } from "bun:test";
import { Miniflare } from "miniflare";
import { createHmac } from "node:crypto";
import { type IncomingHttpHeaders, type IncomingMessage, request as httpRequest } from "node:http";
import { relayWorker, testWorker, text } from "./worker.ts";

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
  readonly socket: WebSocket;
  readonly received: (string | ArrayBuffer)[] = [];
  closed: number | undefined;
  private readonly waiting: (() => void)[] = [];

  constructor(socket: WebSocket) {
    this.socket = socket;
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

  async until<T>(read: () => T | undefined): Promise<T> {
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
    return [...new Uint8Array((await this.next()) as ArrayBuffer)];
  }

  async nextOpen() {
    return JSON.parse((await this.next()) as string);
  }

  /** The code the hub closes this socket with. */
  async closeCode() {
    const deadline = Date.now() + WAIT_MS;
    while (this.socket.readyState === WebSocket.OPEN && Date.now() < deadline) await Bun.sleep(5);
    // Why: Bun reports a close only once the connection ends, and the local runtime keeps that open.
    if (this.socket.readyState === WebSocket.CLOSING) this.socket.terminate();
    return this.until(() => this.closed);
  }

  /** Closes this end and waits until the hub has handled it. */
  close(code: number) {
    this.socket.close(code);
    return this.until(() => this.closed);
  }
}

export interface Relay {
  dial: (path: string, headers?: Record<string, string>, protocols?: string[]) => Promise<Socket>;
  host: string;
  request: (path: string, headers?: Record<string, string>, options?: BunFetchRequestInit) => Promise<Response>;
  handshake: (path: string, headers?: Record<string, string>) => Promise<Handshake>;
  socketUrl: (path: string) => string;
  leave: (path: string) => Promise<void>;
  refused: (path: string, headers?: Record<string, string>) => Promise<number>;
}

export interface Handshake {
  status: number;
  headers: IncomingHttpHeaders;
}

export async function withHub(secrets: Record<string, string>, check: (relay: Relay) => Promise<void>) {
  const env = Object.fromEntries(Object.entries(secrets).map(([name, value]) => [name, text(value)]));
  const mf = new Miniflare({
    cf: false,
    workers: [
      relayWorker(
        { ...env, HUB: { type: "durable-object", worker: "relay", exportName: "Hub" } },
        { Hub: { type: "durable-object", storage: "sqlite" } },
      ),
      await testWorker("leaver", { RELAY: { type: "worker", worker: "relay" } }),
    ],
  });
  try {
    const base = await mf.ready;
    const request: Relay["request"] = (path, headers = {}, options = {}) =>
      fetch(new URL(path, base), { ...options, headers });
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

/** Asks for a WebSocket and reads only the answer's head, which Bun's WebSocket does not show. */
export function handshake(url: URL, headers: Record<string, string>): Promise<Handshake> {
  const { promise, resolve, reject } = Promise.withResolvers<Handshake>();
  const asking = httpRequest(url, { headers: { ...UPGRADE, ...headers } });
  const answered = (response: IncomingMessage) => {
    resolve({ status: response.statusCode ?? 0, headers: response.headers });
    asking.destroy();
  };
  asking.on("upgrade", answered).on("response", answered).on("error", reject);
  asking.end();
  return promise;
}

function webSocketUrl(url: URL): URL {
  url.protocol = "ws:";
  return url;
}

export function dial(url: URL, headers: Record<string, string>, protocols: string[]): Promise<Socket> {
  const { promise, resolve, reject } = Promise.withResolvers<Socket>();
  const socket = new WebSocket(webSocketUrl(url), { headers, protocols });
  const opened = new Socket(socket);
  socket.addEventListener("open", () => resolve(opened));
  socket.addEventListener("error", () => reject(new Error(`could not open ${url.pathname}`)));
  return promise;
}

export function ticketFor(session: string, secret: string = PROOF) {
  return `${session}.${createHmac("sha256", secret).update(`flareway-link-v1:${session}`).digest("base64url")}`;
}

/** Opens a link from both ends. */
export async function openLink(relay: Relay) {
  const control = await relay.dial("/.flareway/connector", CONNECTOR);
  const client = await relay.dial("/.flareway/ssh", { [LINK]: "new" });
  const { open: session } = await control.nextOpen();
  const connector = await relay.dial(`/.flareway/connector/${session}`, CONNECTOR);
  return { control, client, connector, session, resume: { [LINK]: ticketFor(session) } };
}

export async function expectPassed(from: Socket, to: Socket, bytes: number[]) {
  from.socket.send(new Uint8Array(bytes));
  expect(await to.nextBytes()).toEqual(bytes);
}
