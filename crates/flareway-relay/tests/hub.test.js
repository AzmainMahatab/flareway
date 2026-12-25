import { expect, test } from "bun:test";
import { Miniflare } from "miniflare";
import { createHmac } from "node:crypto";
import { request as httpRequest } from "node:http";
import { relayWorker, text } from "./worker.js";

const PROOF = "connector-test-proof-32-bytes-minimum";
const TCP_SECRET = "relay-test-tcp-shared-secret-32-bytes";
const LINK = "x-flareway-link";
const CONNECTOR = { "x-flareway-relay-secret": PROOF, "x-flareway-connector-id": "a".repeat(32) };
const OTHER_CONNECTOR = { ...CONNECTOR, "x-flareway-connector-id": "b".repeat(32) };
const SESSION = "0123456789abcdef0123456789abcdef";
// Computed with Python's hmac module, so that every implementation can check against the same value.
const EXAMPLE_PROOF = "8ySngKpW_fG9bMUdwr6UucKy9lFuBB4JExUr1AGe5D4";
// Why: a message that must not arrive is proven absent by one sent after it. Nothing here waits for silence, so this
// only bounds a test that already failed.
const WAIT_MS = 5000;

/** A client WebSocket that keeps what it received until a test asks for it. */
class Socket {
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
 *   request: (path: string, headers?: Record<string, string>) => Promise<Response>,
 *   handshake: (path: string, headers?: Record<string, string>) => Promise<{ status: number, headers: Record<string, string> }>,
 *   socketUrl: (path: string) => string,
 *   refused: (path: string, headers?: Record<string, string>) => Promise<number>,
 * }} Relay
 */

/** @param {Record<string, string>} secrets @param {(relay: Relay) => Promise<void>} check */
async function withHub(secrets, check) {
  const env = Object.fromEntries(Object.entries(secrets).map(([name, value]) => [name, text(value)]));
  const mf = new Miniflare({
    cf: false,
    workers: [
      relayWorker(
        { ...env, HUB: { type: "durable-object", worker: "relay", exportName: "Hub" } },
        { Hub: { type: "durable-object", storage: "sqlite" } },
      ),
    ],
  });
  try {
    const base = await mf.ready;
    /** @type {Relay["request"]} */
    const request = (path, headers = {}) => fetch(new URL(path, base), { headers });
    await check({
      request,
      dial: (path, headers = {}, protocols = []) => dial(new URL(path, base), headers, protocols),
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
function handshake(url, headers) {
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
function dial(url, headers, protocols) {
  const { promise, resolve, reject } = Promise.withResolvers();
  const socket = new WebSocket(webSocketUrl(url), { headers, protocols });
  const opened = new Socket(socket);
  socket.addEventListener("open", () => resolve(opened));
  socket.addEventListener("error", () => reject(new Error(`could not open ${url.pathname}`)));
  return promise;
}

/** @param {string} session @param {string} [secret] */
function ticketFor(session, secret = PROOF) {
  return `${session}.${createHmac("sha256", secret).update(`flareway-link-v1:${session}`).digest("base64url")}`;
}

/** Opens a link from both ends.
 * @param {Relay} relay */
async function openLink(relay) {
  const control = await relay.dial("/.flareway/connector", CONNECTOR);
  const client = await relay.dial("/.flareway/ssh", { [LINK]: "new" });
  const { open: session } = await control.nextOpen();
  const connector = await relay.dial(`/.flareway/connector/${session}`, CONNECTOR);
  return { control, client, connector, session, resume: { [LINK]: ticketFor(session) } };
}

/** @param {Socket} from @param {Socket} to @param {number[]} bytes */
async function expectPassed(from, to, bytes) {
  from.socket.send(new Uint8Array(bytes));
  expect(await to.nextBytes()).toEqual(bytes);
}

test("connector addresses accept only the relay secret", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async ({ refused, dial }) => {
    for (const path of ["/.flareway/connector", `/.flareway/connector/${SESSION}`]) {
      expect(await refused(path)).toBe(403);
      expect(await refused(path, { ...CONNECTOR, "x-flareway-relay-secret": "wrong" })).toBe(403);
      expect(await refused(path, { "x-flareway-relay-secret": PROOF })).toBe(426);
      (await dial(path, CONNECTOR)).socket.close();
    }
  });
});

test("a hub without a relay secret refuses every address", async () => {
  await withHub({}, async ({ refused }) => {
    const addresses = ["/", "/.flareway/ready", "/.flareway/ssh", "/.flareway/connector", "/.flareway/link"];
    for (const path of addresses) {
      expect(await refused(path, { [LINK]: "new", "x-flareway-relay-secret": "" })).toBe(403);
    }
    expect(await refused("/.flareway/link", { [LINK]: `${SESSION}.${"A".repeat(43)}` })).toBe(403);
  });
});

test("the ready path and a client's dial follow the connector's control socket", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async ({ request, refused, dial }) => {
    const offline = await request("/.flareway/ready");
    expect(offline.status).toBe(502);
    expect(await offline.text()).toContain("Tunnel offline");
    expect(await refused("/.flareway/ssh", { [LINK]: "new" })).toBe(502);
    expect(await refused("/.flareway/link", { [LINK]: ticketFor(SESSION) })).toBe(502);

    const control = await dial("/.flareway/connector", CONNECTOR);
    const ready = await request("/.flareway/ready");
    expect(ready.status).toBe(204);

    expect(await control.close(1000)).toBe(1000);
    expect(await refused("/.flareway/ssh", { [LINK]: "new" })).toBe(502);
  });
});

test("requests that are not a link dial answer 426, and other paths 501", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async ({ request, refused }) => {
    expect(await refused("/.flareway/ssh")).toBe(426);
    expect(await refused("/.flareway/tcp/pg", { [LINK]: ticketFor(SESSION) })).toBe(426);
    const plain = [
      ["/.flareway/ssh", { [LINK]: "new" }],
      ["/.flareway/link", { [LINK]: ticketFor(SESSION) }],
      ["/.flareway/connector", CONNECTOR],
      [`/.flareway/connector/${SESSION}`, CONNECTOR],
    ];
    for (const [path, headers] of /** @type {[string, Record<string, string>][]} */ (plain)) {
      const response = await request(path, headers);
      expect({ path, status: response.status }).toEqual({ path, status: 426 });
      await response.text();
    }
    for (const path of ["/", "/.flareway/auth/login", "/.flareway/tcp", "/.flareway/tcp/Bad_Name"]) {
      const response = await request(path);
      expect({ path, status: response.status }).toEqual({ path, status: 501 });
      expect(await response.text()).toContain("only SSH and TCP");
    }
    expect(await refused(`/.flareway/connector/${SESSION.toUpperCase()}`, CONNECTOR)).toBe(501);
  });
});

test("a new link gets a ticket that belongs to its session and the relay secret", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async ({ dial, handshake }) => {
    const control = await dial("/.flareway/connector", CONNECTOR);
    const client = await handshake("/.flareway/tcp/pg", { [LINK]: "new" });
    expect(client.status).toBe(101);
    const { open: session } = await control.nextOpen();
    expect(session).toMatch(/^[0-9a-f]{32}$/);
    expect(client.headers[LINK]).toBe(ticketFor(session));
    expect(ticketFor(SESSION)).toBe(`${SESSION}.${EXAMPLE_PROOF}`);
  });
});

test("forged and malformed tickets are refused", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async ({ refused, dial }) => {
    await dial("/.flareway/connector", CONNECTOR);
    const [session, proof] = ticketFor(SESSION).split(".");
    const other = "f".repeat(32);
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const looseEnd = alphabet[alphabet.indexOf(proof.at(-1) ?? "") ^ 1];
    const forged = {
      none: "",
      new: "new",
      "session only": session,
      "no proof": `${session}.`,
      "another session": `${other}.${proof}`,
      "another secret": ticketFor(SESSION, "another-secret"),
      "short proof": `${session}.${proof.slice(0, 20)}`,
      "extra part": `${session}.${proof}.x`,
      "padding bits": `${session}.${proof.slice(0, -1)}${looseEnd}`,
      "signed but not a session": ticketFor("not-a-session"),
    };
    for (const [label, ticket] of Object.entries(forged)) {
      const status = await refused("/.flareway/link", { [LINK]: ticket });
      expect({ label, status }).toEqual({ label, status: 403 });
    }
    expect(await refused("/.flareway/link")).toBe(403);
    (await dial("/.flareway/link", { [LINK]: ticketFor(SESSION) })).socket.close();
  });
});

test("the connector hears of a client's dial only while it has no socket for the session", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async (relay) => {
    const control = await relay.dial("/.flareway/connector", CONNECTOR);
    await relay.dial("/.flareway/ssh", { [LINK]: "new", "cf-connecting-ip": "203.0.113.7" });
    const first = await control.nextOpen();
    expect(first.client_ip).toBeString();
    const resume = { [LINK]: ticketFor(first.open) };

    await relay.dial("/.flareway/link", resume);
    expect((await control.nextOpen()).open).toBe(first.open);

    await relay.dial(`/.flareway/connector/${first.open}`, CONNECTOR);
    await relay.dial("/.flareway/link", resume);
    await relay.dial("/.flareway/ssh", { [LINK]: "new" });
    // The dial with a connector present must have said nothing: the next message is about the other session.
    expect((await control.nextOpen()).open).not.toBe(first.open);
  });
});

test("another connector takes over and hears of every client, also of those the old one still served", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async (relay) => {
    const { control, client, connector, session } = await openLink(relay);
    const next = await relay.dial("/.flareway/connector", OTHER_CONNECTOR);
    expect(await control.closeCode()).toBe(4001);
    expect(await connector.closeCode()).toBe(4000);
    expect((await next.nextOpen()).open).toBe(session);
    expect(await relay.refused(`/.flareway/connector/${session}`, CONNECTOR)).toBe(409);
    const taken = await relay.dial(`/.flareway/connector/${session}`, OTHER_CONNECTOR);
    await expectPassed(client, taken, [1]);
  });
});

test("a connector that dials again keeps its links and hears of clients that still wait", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async (relay) => {
    const { control, client, connector } = await openLink(relay);
    await relay.dial("/.flareway/ssh", { [LINK]: "new" });
    const { open: waiting } = await control.nextOpen();

    const next = await relay.dial("/.flareway/connector", CONNECTOR);
    expect(await control.closeCode()).toBe(4000);
    expect((await next.nextOpen()).open).toBe(waiting);
    await expectPassed(client, connector, [0, 1]);

    await relay.dial("/.flareway/ssh", { [LINK]: "new" });
    const { open: later } = await next.nextOpen();
    expect(later).not.toBe(waiting);
  });
});

test("messages pass both ways unchanged and stay within their session", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async (relay) => {
    const one = await openLink(relay);
    const clientTwo = await relay.dial("/.flareway/ssh", { [LINK]: "new" });
    const { open } = await one.control.nextOpen();
    const connectorTwo = await relay.dial(`/.flareway/connector/${open}`, CONNECTOR);

    await expectPassed(one.client, one.connector, [0, 255, 128, 10]);
    await expectPassed(one.connector, one.client, [1]);
    await expectPassed(clientTwo, connectorTwo, [2]);
    await expectPassed(one.client, one.connector, [3]);

    const block = crypto.getRandomValues(new Uint8Array(65536));
    const large = new Uint8Array(256 * 1024 + 9);
    for (let at = 0; at < large.length; at += block.length) large.set(block.subarray(0, large.length - at), at);
    one.client.socket.send(large);
    const arrived = new Uint8Array(/** @type {ArrayBuffer} */ (await one.connector.next()));
    expect(Bun.hash(arrived)).toBe(Bun.hash(large));
  });
});

test("a message for an absent end is dropped", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async (relay) => {
    const control = await relay.dial("/.flareway/connector", CONNECTOR);
    const client = await relay.dial("/.flareway/ssh", { [LINK]: "new" });
    const { open } = await control.nextOpen();
    client.socket.send(new Uint8Array([7]));
    // Why: the hub answers the close after it handled the message, so the message met no connector.
    await client.close(4321);
    const connector = await relay.dial(`/.flareway/connector/${open}`, CONNECTOR);
    const again = await relay.dial("/.flareway/link", { [LINK]: ticketFor(open) });
    await expectPassed(again, connector, [8]);
  });
});

test("a new socket for the same end replaces the old one and the link goes on", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async (relay) => {
    const { client, connector, session, resume } = await openLink(relay);

    const clientAgain = await relay.dial("/.flareway/link", resume);
    expect(await client.closeCode()).toBe(4000);
    await expectPassed(connector, clientAgain, [1]);
    await expectPassed(clientAgain, connector, [2]);

    const connectorAgain = await relay.dial(`/.flareway/connector/${session}`, CONNECTOR);
    expect(await connector.closeCode()).toBe(4000);
    await expectPassed(clientAgain, connectorAgain, [3]);
    await expectPassed(connectorAgain, clientAgain, [4]);
  });
});

// Why: a thread that never yields does not see that its socket was replaced, and so keeps sending on it, as an end
// behind a slow line does. It sleeps between messages to leave room for the others.
const DEAF_CLIENT = `onmessage = ({ data: { url, headers } }) => {
  const socket = new WebSocket(url, { headers });
  socket.onopen = () => {
    for (let sent = 0; sent < 300; sent++) {
      socket.send(new Uint8Array([1]));
      Bun.sleepSync(1);
    }
    postMessage("done");
  };
};`;

test("messages from a replaced socket never reach the other end", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async (relay) => {
    const { connector, resume } = await openLink(relay);
    const script = URL.createObjectURL(new Blob([DEAF_CLIENT], { type: "application/javascript" }));
    const deaf = new Worker(script);
    try {
      const done = new Promise((resolve) => deaf.addEventListener("message", resolve, { once: true }));
      deaf.postMessage({ url: relay.socketUrl("/.flareway/link"), headers: resume });
      await connector.next();
      const again = await relay.dial("/.flareway/link", resume);
      again.socket.send(new Uint8Array([2]));
      await done;
      again.socket.send(new Uint8Array([3]));
      await connector.until(() => (lastByte(connector) === 3 ? true : undefined));
    } finally {
      deaf.terminate();
    }
    const bytes = connector.received.map((message) => new Uint8Array(/** @type {ArrayBuffer} */ (message))[0]);
    expect(bytes.slice(bytes.indexOf(2))).toEqual([2, 3]);
  });
});

/** @param {Socket} socket */
function lastByte(socket) {
  const last = socket.received.at(-1);
  return last instanceof ArrayBuffer ? new Uint8Array(last)[0] : undefined;
}

test("close 1000 ends both ends, and any other close leaves the other end waiting", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async (relay) => {
    const { control, client, connector, session, resume } = await openLink(relay);

    expect(await connector.close(4321)).toBe(4321);
    const connectorAgain = await relay.dial(`/.flareway/connector/${session}`, CONNECTOR);
    await expectPassed(client, connectorAgain, [1]);

    client.socket.terminate();
    const clientAgain = await relay.dial("/.flareway/link", resume);
    await expectPassed(clientAgain, connectorAgain, [2]);

    clientAgain.socket.send(new Uint8Array([5]));
    clientAgain.socket.close(1000);
    expect(await connectorAgain.nextBytes()).toEqual([5]);
    expect(await connectorAgain.closeCode()).toBe(1000);
    // The control socket is not part of the link.
    await relay.dial("/.flareway/ssh", { [LINK]: "new" });
    expect((await control.nextOpen()).open).not.toBe(session);
  });
});

test("the connector's close 1000 ends the client", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async (relay) => {
    const { client, connector } = await openLink(relay);
    connector.socket.close(1000);
    expect(await client.closeCode()).toBe(1000);
  });
});

test("the answer repeats the first WebSocket protocol a client offers", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async ({ dial, handshake }) => {
    await dial("/.flareway/connector", CONNECTOR);
    const offering = await dial("/.flareway/ssh", { [LINK]: "new" }, ["flareway-e2e-noise-nk-v1", "other"]);
    expect(offering.socket.protocol).toBe("flareway-e2e-noise-nk-v1");
    const silent = await handshake("/.flareway/ssh", { [LINK]: "new" });
    expect(silent.status).toBe(101);
    expect(silent.headers["sec-websocket-protocol"]).toBeUndefined();
  });
});

test("a carrier's credential is checked before the link opens", async () => {
  await withHub({ RELAY_SECRET: PROOF, TCP_SECRET }, async ({ dial, handshake, refused }) => {
    const control = await dial("/.flareway/connector", CONNECTOR);
    for (const path of ["/.flareway/ssh", "/.flareway/tcp/pg"]) {
      expect(await refused(path, { [LINK]: "new" })).toBe(403);
      expect(await refused(path, { [LINK]: "new", "x-flareway-tcp-secret": "wrong" })).toBe(403);
    }
    const client = await handshake("/.flareway/ssh", { [LINK]: "new", "x-flareway-tcp-secret": TCP_SECRET });
    // The refused dials must not have reached the connector: its first message is about the accepted one.
    const { open } = await control.nextOpen();
    expect(client.headers[LINK]).toBe(ticketFor(open));
  });
});
