import { expect, test } from "bun:test";
import { Miniflare } from "miniflare";
import { fileURLToPath } from "node:url";

const SECRET = "relay-test-shared-secret-32-bytes-minimum";
const PROOF = "connector-test-proof-32-bytes-minimum";
const scriptPath = fileURLToPath(new URL("../src/relay.js", import.meta.url));

/** @param {Record<string, string>} protection @param {(mf: Miniflare, seen: Headers[]) => Promise<void>} check */
async function withWorker(protection, check) {
  const seen = [];
  const origin = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      seen.push(request.headers);
      return new Response("origin", { headers: { "x-flareway-connector": "1" } });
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
      headers: { "x-flareway-relay-secret": "forged", "x-flareway-ssh-secret": SECRET },
    });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("origin");
    expect(response.headers.has("x-flareway-connector")).toBe(false);
    expect(seen[0].has("x-flareway-relay-secret")).toBe(false);
    expect(seen[0].has("x-flareway-ssh-secret")).toBe(false);
  });
});

test("SSH gate rejects missing and wrong keys before forwarding and accepts the correct key", async () => {
  await withWorker({ RELAY_SECRET: PROOF, SSH_SECRET: SECRET }, async (mf, seen) => {
    for (const path of ["/.flareway/ssh", "/.flareway/ssh/child"]) {
      for (const headers of [{}, { "x-flareway-ssh-secret": "wrong" }]) {
        const response = await mf.dispatchFetch(`https://relay.example${path}`, { headers });
        expect(response.status).toBe(403);
        await response.text();
      }
    }
    expect(seen.length).toBe(0);
    const response = await mf.dispatchFetch("https://relay.example/.flareway/ssh", {
      headers: { "x-flareway-ssh-secret": SECRET, "x-flareway-relay-secret": "forged" },
    });
    expect(response.status).toBe(200);
    await response.text();
    expect(seen[0].get("x-flareway-relay-secret")).toBe(PROOF);
    expect(seen[0].has("x-flareway-ssh-secret")).toBe(false);
    expect(seen[0].get("x-flareway-relay-host")).toBe((await mf.ready).host);
  });
});

test("SSH protection applies at segment boundaries while HTTP receives the relay proof", async () => {
  await withWorker({ RELAY_SECRET: PROOF, SSH_SECRET: SECRET }, async (mf, seen) => {
    for (const path of ["/", "/.flareway/ssh-other", "/.flareway/auth/finish?ticket=x"]) {
      const response = await mf.dispatchFetch(`https://relay.example${path}`);
      expect(response.status).toBe(200);
      await response.text();
    }
    expect(seen.every((headers) => headers.get("x-flareway-relay-secret") === PROOF)).toBe(true);
  });
});
