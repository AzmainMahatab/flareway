import { expect, test } from "bun:test";
import { Miniflare } from "miniflare";
import { fileURLToPath } from "node:url";

const TCP_SECRET = "relay-test-tcp-shared-secret-32-bytes";
const SSH_SECRET = "relay-test-ssh-override-secret-32-byte";
const PROOF = "connector-test-proof-32-bytes-minimum";
const scriptPath = fileURLToPath(new URL("../src/relay.js", import.meta.url));

/**
 * @param {Record<string, string>} protection
 * @param {(mf: Miniflare, seen: Headers[]) => Promise<void>} check
 * @param {Record<string, string>} [originHeaders]
 * @param {number} [originStatus]
 */
async function withWorker(protection, check, originHeaders = {}, originStatus = 200) {
  const seen = [];
  const origin = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      seen.push(request.headers);
      return new Response("origin", {
        status: originStatus,
        headers: { "x-flareway-connector": "1", ...originHeaders },
      });
    },
  });
  const mf = new Miniflare({
    modules: true,
    scriptPath,
    compatibilityDate: "2026-09-01",
    cf: false,
    bindings: { TARGET: `http://127.0.0.1:${origin.port}`, ...protection },
  });
  try {
    await check(mf, seen);
  } finally {
    await mf.dispose();
    await origin.stop(true);
  }
}

test("public requests preserve public behavior and remove supplied secret headers", async () => {
  await withWorker({}, async (mf, seen) => {
    const response = await mf.dispatchFetch("https://relay.example/page", {
      headers: { "x-flareway-relay-secret": "forged", "x-flareway-tcp-secret": TCP_SECRET },
    });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("origin");
    expect(response.headers.has("x-flareway-connector")).toBe(false);
    expect(seen[0].has("x-flareway-relay-secret")).toBe(false);
    expect(seen[0].has("x-flareway-tcp-secret")).toBe(false);
  });
});

test("TCP_SECRET gates both SSH and generic TCP routes before forwarding", async () => {
  await withWorker({ RELAY_SECRET: PROOF, TCP_SECRET }, async (mf, seen) => {
    for (const path of ["/.flareway/ssh", "/.flareway/ssh/child", "/.flareway/tcp/pg", "/.flareway/tcp/pg/sub"]) {
      for (const headers of [{}, { "x-flareway-tcp-secret": "wrong" }]) {
        const response = await mf.dispatchFetch(`https://relay.example${path}`, { headers });
        expect(response.status).toBe(403);
        await response.text();
      }
    }
    expect(seen.length).toBe(0);
    for (const path of ["/.flareway/ssh", "/.flareway/tcp/pg"]) {
      const response = await mf.dispatchFetch(`https://relay.example${path}`, {
        headers: { "x-flareway-tcp-secret": TCP_SECRET, "x-flareway-relay-secret": "forged" },
      });
      expect(response.status).toBe(200);
      await response.text();
    }
    expect(seen.length).toBe(2);
    for (const headers of seen) {
      expect(headers.get("x-flareway-relay-secret")).toBe(PROOF);
      expect(headers.has("x-flareway-tcp-secret")).toBe(false);
      expect(headers.get("x-flareway-relay-host")).toBe((await mf.ready).host);
    }
  });
});

test("SSH_SECRET overrides /.flareway/ssh without relaxing TCP_SECRET on /.flareway/tcp/*", async () => {
  await withWorker({ RELAY_SECRET: PROOF, TCP_SECRET, SSH_SECRET }, async (mf, seen) => {
    const sshWithTcp = await mf.dispatchFetch("https://relay.example/.flareway/ssh", {
      headers: { "x-flareway-tcp-secret": TCP_SECRET },
    });
    expect(sshWithTcp.status).toBe(403);
    await sshWithTcp.text();

    const tcpWithSsh = await mf.dispatchFetch("https://relay.example/.flareway/tcp/pg", {
      headers: { "x-flareway-tcp-secret": SSH_SECRET },
    });
    expect(tcpWithSsh.status).toBe(403);
    await tcpWithSsh.text();
    expect(seen.length).toBe(0);

    const sshOk = await mf.dispatchFetch("https://relay.example/.flareway/ssh", {
      headers: { "x-flareway-tcp-secret": SSH_SECRET },
    });
    expect(sshOk.status).toBe(200);
    await sshOk.text();

    const tcpOk = await mf.dispatchFetch("https://relay.example/.flareway/tcp/pg", {
      headers: { "x-flareway-tcp-secret": TCP_SECRET },
    });
    expect(tcpOk.status).toBe(200);
    await tcpOk.text();
    expect(seen.length).toBe(2);
  });
});

test("SSH_SECRET alone gates SSH while leaving generic TCP paths ungated", async () => {
  await withWorker({ RELAY_SECRET: PROOF, SSH_SECRET }, async (mf, seen) => {
    const blocked = await mf.dispatchFetch("https://relay.example/.flareway/ssh");
    expect(blocked.status).toBe(403);
    await blocked.text();
    expect(seen.length).toBe(0);

    const allowed = await mf.dispatchFetch("https://relay.example/.flareway/tcp/pg");
    expect(allowed.status).toBe(200);
    await allowed.text();
    expect(seen[0].get("x-flareway-relay-secret")).toBe(PROOF);
  });
});

test("carrier protection applies at segment boundaries while HTTP receives the relay proof", async () => {
  await withWorker({ RELAY_SECRET: PROOF, TCP_SECRET }, async (mf, seen) => {
    for (const path of ["/", "/.flareway/ssh-other", "/.flareway/tcp-other", "/.flareway/auth/finish?ticket=x"]) {
      const response = await mf.dispatchFetch(`https://relay.example${path}`);
      expect(response.status).toBe(200);
      await response.text();
    }
    expect(seen.every((headers) => headers.get("x-flareway-relay-secret") === PROOF)).toBe(true);
  });
});

test("tunnel redirects move to the relay host and unparseable locations pass through", async () => {
  // Why: Miniflare presents dispatched requests on its own listener, so that host is the relay's inbound host.
  const cases = [
    ["/next?x=1", (/** @type {string} */ relayHost) => `https://${relayHost}/next?x=1`],
    ["http://[unparseable", () => "http://[unparseable"],
  ];
  for (const [location, expected] of cases) {
    await withWorker(
      {},
      async (mf) => {
        const response = await mf.dispatchFetch("https://relay.example/start", { redirect: "manual" });
        expect(response.status).toBe(302);
        expect(response.headers.get("location")).toBe(expected((await mf.ready).host));
        await response.text();
      },
      { location },
      302,
    );
  }
});
