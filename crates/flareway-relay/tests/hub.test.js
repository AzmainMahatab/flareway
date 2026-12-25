import { expect, test } from "bun:test";
import {
  CONNECTOR,
  EXAMPLE_PROOF,
  LINK,
  OTHER_CONNECTOR,
  PROOF,
  SESSION,
  TCP_SECRET,
  expectPassed,
  openLink,
  ticketFor,
  withHub,
} from "./hub.js";

test("connector addresses accept only the relay secret", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async ({ refused, dial }) => {
    for (const path of ["/.flareway/connector", "/.flareway/connector/web", `/.flareway/connector/${SESSION}`]) {
      expect(await refused(path)).toBe(403);
      expect(await refused(path, { ...CONNECTOR, "x-flareway-relay-secret": "wrong" })).toBe(403);
      expect(await refused(path, { "x-flareway-relay-secret": PROOF })).toBe(426);
      (await dial(path, CONNECTOR)).socket.close();
    }
  });
});

test("a hub without a relay secret refuses every address", async () => {
  await withHub({}, async ({ refused }) => {
    const addresses = ["/.flareway/ssh", "/.flareway/connector", "/.flareway/link"];
    for (const path of addresses) {
      expect(await refused(path, { [LINK]: "new", "x-flareway-relay-secret": "" })).toBe(403);
    }
    expect(await refused("/.flareway/link", { [LINK]: `${SESSION}.${"A".repeat(43)}` })).toBe(403);
  });
});

test("a client's dial follows the connector's control socket", async () => {
  await withHub({ RELAY_SECRET: PROOF }, async ({ refused, dial }) => {
    expect(await refused("/.flareway/ssh", { [LINK]: "new" })).toBe(502);
    expect(await refused("/.flareway/link", { [LINK]: ticketFor(SESSION) })).toBe(502);

    const control = await dial("/.flareway/connector", CONNECTOR);
    expect(await control.close(1000)).toBe(1000);
    expect(await refused("/.flareway/ssh", { [LINK]: "new" })).toBe(502);
  });
});

test("requests that are not a link dial answer 426, and names that no route can have 404", async () => {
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
    for (const path of ["/.flareway/tcp", "/.flareway/tcp/Bad_Name"]) {
      const response = await request(path);
      expect({ path, status: response.status }).toEqual({ path, status: 404 });
      await response.text();
    }
    expect(await refused(`/.flareway/connector/${SESSION.toUpperCase()}`, CONNECTOR)).toBe(404);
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
