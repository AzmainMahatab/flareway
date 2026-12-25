import { expect, test } from "bun:test";
import { gunzipSync, gzipSync } from "node:zlib";
import { CONNECTOR, OTHER_CONNECTOR, PROOF, withHub } from "./hub.js";

const WEB = "/.flareway/connector/web";
const MIB = 1024 * 1024;
// The numbers of ADR 022.
const KINDS = { HEAD: 1, DATA: 2, END: 3, RESET: 4, CREDIT: 5, TEXT: 6, BINARY: 7, CLOSE: 8 };

/** @typedef {{ kind: number, number: string, payload: Buffer }} Packet */

/** The connector's end of the shared connection. */
class Connector {
  /** @param {import("./hub.js").Socket} socket */
  constructor(socket) {
    this.socket = socket;
  }

  /** @returns {Promise<Packet>} */
  async next() {
    const bytes = Buffer.from(/** @type {ArrayBuffer} */ (await this.socket.next()));
    return { kind: bytes[0], number: bytes.toString("hex", 1, 9), payload: bytes.subarray(9) };
  }

  /** The next request, with what the hub says of it. */
  async asked() {
    let packet = await this.next();
    // Why: a finished exchange may still be confirmed or closed.
    while (packet.kind === KINDS.CREDIT || packet.kind === KINDS.CLOSE) packet = await this.next();
    const { kind, number, payload } = packet;
    expect(kind).toBe(KINDS.HEAD);
    const { headers, ...rest } = JSON.parse(payload.toString());
    return { number, headers: new Headers(headers), ...rest };
  }

  /** @param {number} kind @param {string} number @param {string | Uint8Array} [payload] */
  send(kind, number, payload = "") {
    this.socket.socket.send(Buffer.concat([Buffer.from([kind]), Buffer.from(number, "hex"), Buffer.from(payload)]));
  }

  /** @param {string} number @param {number} status @param {[string, string][]} [headers] */
  head(number, status, headers = []) {
    this.send(KINDS.HEAD, number, JSON.stringify({ status, headers }));
  }
}

/** @param {(relay: import("./hub.js").Relay, connector: Connector, control: import("./hub.js").Socket) => Promise<void>} check */
function withConnector(check) {
  return withHub({ RELAY_SECRET: PROOF }, async (relay) => {
    const control = await relay.dial("/.flareway/connector", CONNECTOR);
    await check(relay, new Connector(await relay.dial(WEB, CONNECTOR)), control);
  });
}

/** @param {string} code @param {string} reason */
function closing(code, reason) {
  return Buffer.concat([Buffer.from(code, "hex"), Buffer.from(reason)]);
}

test("a request and its answer cross the shared connection", async () => {
  await withConnector(async ({ request }, connector) => {
    const forged = { "x-flareway-relay-secret": "forged", "x-flareway-client-ip": "192.0.2.1", "x-flareway-client-sub": "root" };
    const answered = request("/a/b?c=d&e=%20", { ...forged, "x-own": "kept" }, { method: "POST", body: "ping" });
    const { number, method, path, headers, body, websocket } = await connector.asked();
    expect({ method, path, body, websocket }).toEqual({ method: "POST", path: "/a/b?c=d&e=%20", body: true, websocket: false });
    expect(headers.get("x-own")).toBe("kept");
    expect(headers.get("x-forwarded-host")).toStartWith("127.0.0.1");
    for (const name of Object.keys(forged)) expect(headers.get(name)).not.toBe(forged[/** @type {keyof typeof forged} */ (name)]);
    expect(await connector.next()).toEqual({ kind: KINDS.DATA, number, payload: Buffer.from("ping") });
    expect((await connector.next()).kind).toBe(KINDS.END);

    connector.head(number, 418, [["set-cookie", "a=1"], ["set-cookie", "b=2"], ["content-length", "6"], ["x-flareway-connector", "1"]]);
    connector.send(KINDS.DATA, number, "pon");
    connector.send(KINDS.END, number, "g\r\n");
    const response = await answered;
    expect(response.status).toBe(418);
    expect(response.headers.getSetCookie()).toEqual(["a=1", "b=2"]);
    expect(response.headers.has("x-flareway-connector")).toBe(false);
    expect(await response.text()).toBe("pong\r\n");
  });
});

test("answers keep their own encoding, and some have no body", async () => {
  await withConnector(async ({ request }, connector) => {
    const page = gzipSync("compressed by the origin");
    const zipped = request("/", {}, { decompress: false });
    const first = await connector.asked();
    connector.head(first.number, 200, [["content-encoding", "gzip"]]);
    connector.send(KINDS.END, first.number, page);
    expect(gunzipSync(Buffer.from(await (await zipped).arrayBuffer())).toString()).toBe("compressed by the origin");

    for (const [method, status] of /** @type {[string, number][]} */ ([["GET", 204], ["GET", 304], ["HEAD", 200]])) {
      const empty = request("/", {}, { method });
      const { number } = await connector.asked();
      connector.head(number, status, [["etag", '"1"']]);
      connector.send(KINDS.END, number);
      const response = await empty;
      expect([response.status, response.headers.get("etag"), await response.text()]).toEqual([status, '"1"', ""]);
    }
  });
});

test("redirects to the public host over plain HTTP go to HTTPS", async () => {
  await withConnector(async ({ request, host }, connector) => {
    const moved = request("/old", {}, { redirect: "manual" });
    const { number } = await connector.asked();
    connector.head(number, 302, [["location", `http://${host}/new`]]);
    connector.send(KINDS.END, number);
    expect((await moved).headers.get("location")).toBe(`https://${host}/new`);
  });
});

test("one unanswered request holds up no other", async () => {
  await withConnector(async ({ request }, connector) => {
    const slow = request("/slow");
    const { number: waiting } = await connector.asked();
    const quick = request("/quick");
    const { number } = await connector.asked();
    connector.head(number, 200);
    connector.send(KINDS.END, number, "quick");
    expect(await (await quick).text()).toBe("quick");
    connector.head(waiting, 200);
    connector.send(KINDS.END, waiting, "slow");
    expect(await (await slow).text()).toBe("slow");
  });
});

test("an upload waits for the connector to confirm a full window", async () => {
  await withConnector(async ({ request }, connector) => {
    const answered = request("/", {}, { method: "PUT", body: new Uint8Array(MIB + 1000) });
    const { number } = await connector.asked();
    let received = 0;
    // Why: chunks need not fill the window exactly, so it counts as full once the next largest one would not fit.
    while (received <= MIB - 64 * 1024) received += (await connector.next()).payload.length;
    expect(received).toBeLessThanOrEqual(MIB);
    const more = connector.next();
    expect(await Promise.race([more.then(({ kind }) => kind), Bun.sleep(100).then(() => "waiting")])).toSatisfy(
      (/** @type {unknown} */ seen) => seen === "waiting" || received < MIB,
    );
    const credit = Buffer.alloc(4);
    credit.writeUInt32BE(received);
    connector.send(KINDS.CREDIT, number, credit);
    for (let packet = await more; packet.kind !== KINDS.END; packet = await connector.next()) received += packet.payload.length;
    expect(received).toBe(MIB + 1000);
    connector.head(number, 200);
    connector.send(KINDS.END, number, "stored");
    expect(await (await answered).text()).toBe("stored");
  });
});

test("a download is confirmed as the browser reads it", async () => {
  await withConnector(async ({ request }, connector) => {
    const reading = request("/");
    const { number } = await connector.asked();
    connector.head(number, 200);
    for (let sent = 0; sent < MIB; sent += 64 * 1024) connector.send(KINDS.DATA, number, new Uint8Array(64 * 1024));
    connector.send(KINDS.END, number, "tail");
    expect((await (await reading).arrayBuffer()).byteLength).toBe(MIB + 4);
    let confirmed = 0;
    while (confirmed < MIB + 4) {
      const { kind, payload } = await connector.next();
      expect(kind).toBe(KINDS.CREDIT);
      confirmed += payload.readUInt32BE();
    }
    expect(confirmed).toBe(MIB + 4);
  });
});

test("a request that the connector gives up fails, and never looks complete", async () => {
  await withConnector(async ({ request }, connector) => {
    const early = request("/");
    connector.send(KINDS.RESET, (await connector.asked()).number);
    expect((await early).status).toBe(502);

    const cut = request("/");
    const { number } = await connector.asked();
    connector.head(number, 200);
    connector.send(KINDS.DATA, number, "half");
    const response = await cut;
    connector.send(KINDS.RESET, number);
    expect(response.text()).rejects.toThrow();
  });
});

test("a browser that leaves ends its request, before the answer and during a quiet one", async () => {
  await withConnector(async ({ leave }, connector) => {
    for (const answers of [false, true]) {
      const left = leave("/");
      const { number } = await connector.asked();
      if (answers) {
        connector.head(number, 200, [["content-type", "text/event-stream"]]);
        connector.send(KINDS.DATA, number, "data: 1\n\n");
        expect((await connector.next()).kind).toBe(KINDS.CREDIT);
      }
      expect(await connector.next()).toEqual({ kind: KINDS.RESET, number, payload: Buffer.alloc(0) });
      await left;
    }
  });
});

test("a quiet answer is confirmed at once", async () => {
  await withConnector(async ({ request }, connector) => {
    const reading = request("/");
    const { number } = await connector.asked();
    connector.head(number, 200);
    connector.send(KINDS.DATA, number, "event");
    const reader = /** @type {ReadableStream} */ ((await reading).body).getReader();
    await reader.read();
    expect(await connector.next()).toEqual({ kind: KINDS.CREDIT, number, payload: Buffer.from([0, 0, 0, 5]) });
  });
});

test("uploads that nobody takes stay within the hub's memory and do not stop others", async () => {
  await withConnector(async ({ request }, connector) => {
    const uploads = 40;
    const body = new Uint8Array(MIB);
    const answers = Array.from({ length: uploads }, () => request("/", {}, { method: "PUT", body }).catch(() => {}));
    const stalled = new Set();
    let held = 0;
    // 16 MiB are shared, and each upload may have one chunk of 32 KiB besides.
    const most = 16 * MIB + uploads * 32 * 1024;
    while (stalled.size < uploads || held < 16 * MIB) {
      const { kind, number, payload } = await connector.next();
      if (kind === KINDS.HEAD) stalled.add(number);
      else held += payload.length;
    }

    const small = request("/", {}, { method: "POST", body: "small" });
    let packet = await connector.next();
    while (packet.kind !== KINDS.HEAD) {
      held += packet.payload.length;
      packet = await connector.next();
    }
    const { number } = packet;
    expect(stalled.has(number)).toBe(false);
    packet = await connector.next();
    while (packet.number !== number) {
      held += packet.payload.length;
      packet = await connector.next();
    }
    expect(packet).toEqual({ kind: KINDS.DATA, number, payload: Buffer.from("small") });
    expect(held).toBeLessThanOrEqual(most);
    connector.head(number, 200);
    connector.send(KINDS.END, number, "stored");
    expect(await (await small).text()).toBe("stored");

    // What was given up counts until the connector has said that it arrived.
    for (const number of stalled) {
      connector.head(number, 413);
      connector.send(KINDS.END, number);
    }
    const reset = new Set();
    while (reset.size < uploads) {
      const { kind, number: left, payload } = await connector.next();
      if (kind !== KINDS.RESET) continue;
      expect(payload.length).toBe(1);
      reset.add(left);
      connector.send(KINDS.RESET, left, payload);
    }
    await Promise.all(answers);
    const next = request("/", {}, { method: "PUT", body });
    const { number: last } = await connector.asked();
    let received = 0;
    while (received < MIB) received += (await connector.next()).payload.length;
    connector.head(last, 200);
    connector.send(KINDS.END, last);
    expect((await next).status).toBe(200);
  });
});

test("an answer that the runtime refuses, or that comes before the upload's end, ends the exchange", async () => {
  await withConnector(async ({ request }, connector) => {
    const impossible = request("/");
    const { number } = await connector.asked();
    connector.head(number, 999);
    expect((await impossible).status).toBe(502);
    expect(await connector.next()).toEqual({ kind: KINDS.RESET, number, payload: Buffer.alloc(0) });

    const early = request("/", {}, { method: "PUT", body: new Uint8Array(3 * MIB) });
    const upload = await connector.asked();
    connector.head(upload.number, 413);
    connector.send(KINDS.END, upload.number, "too large");
    expect((await early).status).toBe(413);
    let packet = await connector.next();
    while (packet.kind === KINDS.DATA || packet.kind === KINDS.CREDIT) packet = await connector.next();
    expect(packet).toEqual({ kind: KINDS.RESET, number: upload.number, payload: Buffer.alloc(1) });
  });
});

test("a WebSocket carries text, bytes and both ends' closes", async () => {
  await withConnector(async ({ dial }, connector) => {
    const opening = dial("/live", {}, ["vite-hmr"]);
    const { number, websocket, headers } = await connector.asked();
    expect(websocket).toBe(true);
    expect(headers.get("sec-websocket-protocol")).toBe("vite-hmr");
    connector.head(number, 101, [["sec-websocket-protocol", "vite-hmr"]]);
    const browser = await opening;
    expect(browser.socket.protocol).toBe("vite-hmr");

    browser.socket.send("héllo");
    expect(await connector.next()).toEqual({ kind: KINDS.TEXT, number, payload: Buffer.from("héllo") });
    connector.send(KINDS.TEXT, number, "\ufeffmarked");
    expect(await browser.next()).toBe("\ufeffmarked");
    browser.socket.send(new Uint8Array([0, 255]));
    expect(await connector.next()).toEqual({ kind: KINDS.BINARY, number, payload: Buffer.from([0, 255]) });
    connector.send(KINDS.TEXT, number, "wörld");
    expect(await browser.next()).toBe("wörld");
    connector.send(KINDS.BINARY, number, new Uint8Array([1, 2]));
    expect(await browser.nextBytes()).toEqual([1, 2]);

    connector.send(KINDS.CLOSE, number, closing("0fa1", "bye"));
    expect(await browser.closeCode()).toBe(4001);

    const again = dial("/live");
    const second = await connector.asked();
    connector.head(second.number, 101);
    (await again).socket.close(4002, "done");
    expect(await connector.next()).toEqual({ kind: KINDS.CLOSE, number: second.number, payload: closing("0fa2", "done") });
  });
});

test("an origin may refuse a WebSocket", async () => {
  await withConnector(async ({ handshake }, connector) => {
    const refused = handshake("/live");
    const { number } = await connector.asked();
    connector.head(number, 403);
    connector.send(KINDS.END, number);
    expect((await refused).status).toBe(403);
  });
});

test("everything ends with the connector's connection, and nothing starts without both", async () => {
  await withConnector(async ({ request, dial }, connector, control) => {
    const opening = dial("/live");
    connector.head((await connector.asked()).number, 101);
    const browser = await opening;
    const waiting = request("/");
    await connector.asked();
    await connector.socket.close(1000);
    expect((await waiting).status).toBe(502);
    expect(await browser.closeCode()).toBe(1012);
    expect((await request("/")).status).toBe(502);

    await dial(WEB, CONNECTOR);
    await control.close(1000);
    const offline = await request("/");
    expect(offline.status).toBe(502);
    expect(await offline.text()).toContain("Tunnel offline");
  });
});

test("another connector takes the web requests over", async () => {
  await withConnector(async ({ request, dial, refused }, connector) => {
    const waiting = request("/");
    await connector.asked();
    await dial("/.flareway/connector", OTHER_CONNECTOR);
    expect((await waiting).status).toBe(502);
    expect(await refused(WEB, CONNECTOR)).toBe(409);
    const next = new Connector(await dial(WEB, OTHER_CONNECTOR));
    const answered = request("/");
    const { number } = await next.asked();
    next.head(number, 200);
    next.send(KINDS.END, number, "next");
    expect(await (await answered).text()).toBe("next");
  });
});
