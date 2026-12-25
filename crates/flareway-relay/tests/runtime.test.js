import { expect, test } from "bun:test";
import { Miniflare } from "miniflare";
import { relayWorker, text } from "./worker.js";

const TCP_SECRET = "relay-test-tcp-shared-secret-32-bytes";
const SSH_SECRET = "relay-test-ssh-override-secret-32-byte";
const PROOF = "connector-test-proof-32-bytes-minimum";
const B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
// RFC 8032 Ed25519 PKCS#8 v1 vector (verified identical in Rust flareway-auth).
const RFC8032_PKCS8_HEX =
  "302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC8032_PUBKEY_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

/**
 * @param {Record<string, string>} protection
 * @param {(request: (path: string, init?: RequestInit) => Promise<Response>, host: string, seen: Headers[]) => Promise<void>} check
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
  const env = Object.fromEntries(
    Object.entries({ TARGET: `http://127.0.0.1:${origin.port}`, ...protection }).map(([key, value]) => [key, text(value)]),
  );
  const mf = new Miniflare({ cf: false, workers: [relayWorker(env)] });
  try {
    const baseUrl = await mf.ready;
    // Why: send real HTTP requests directly to workerd's loopback listener instead of Miniflare's
    // undici-specific dispatchFetch wrapper, which ignores custom Dispatchers under Bun's fetch.
    const request = (/** @type {string} */ path, /** @type {RequestInit} */ init = {}) =>
      fetch(new URL(path, baseUrl), init);
    await check(request, baseUrl.host, seen);
  } finally {
    await mf.dispose();
    await origin.stop(true);
  }
}

/** @param {Uint8Array} bytes @returns {string} */
function toBase64Url(bytes) {
  return bytes.toBase64({ alphabet: "base64url", omitPadding: true });
}

/** @param {string} text @returns {string} */
function encodeJsonB64(value) {
  return toBase64Url(new TextEncoder().encode(JSON.stringify(value)));
}

/** @returns {Promise<{privateKey: CryptoKey, pubB64: string, kid: string}>} */
async function generateEd25519() {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return await exportKeyMaterial(pair.privateKey, raw);
}

/** @param {CryptoKey} privateKey @param {Uint8Array} rawPub @returns {Promise<{privateKey: CryptoKey, pubB64: string, kid: string}>} */
async function exportKeyMaterial(privateKey, rawPub) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", rawPub));
  return {
    privateKey,
    pubB64: toBase64Url(rawPub),
    kid: toBase64Url(digest.slice(0, 8)),
  };
}

/**
 * @param {CryptoKey} privateKey
 * @param {Record<string, unknown>} header
 * @param {Record<string, unknown>} claims
 * @returns {Promise<string>}
 */
async function signToken(privateKey, header, claims) {
  const signingInput = `${encodeJsonB64(header)}.${encodeJsonB64(claims)}`;
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, new TextEncoder().encode(signingInput)));
  return `${signingInput}.${toBase64Url(sig)}`;
}

/**
 * @param {{privateKey: CryptoKey, kid: string}} key
 * @param {string} host
 * @param {string} path
 * @param {number} ts
 * @param {Uint8Array} [nonceBytes]
 * @returns {Promise<string>}
 */
async function signPop(key, host, path, ts, nonceBytes = crypto.getRandomValues(new Uint8Array(16))) {
  const nonceB64 = toBase64Url(nonceBytes);
  const msg = `flareway-pop-v1\nGET\n${host}\n${path}\n${ts}\n${nonceB64}`;
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", key.privateKey, new TextEncoder().encode(msg)));
  return `v1.${key.kid}.${ts}.${nonceB64}.${toBase64Url(sig)}`;
}

test("public requests preserve public behavior and remove supplied secret and identity headers", async () => {
  await withWorker({}, async (request, _host, seen) => {
    const response = await request("/page", {
      headers: {
        "x-flareway-relay-secret": "forged",
        "x-flareway-tcp-secret": TCP_SECRET,
        "x-flareway-carrier-token": "a.b.c",
        "x-flareway-carrier-pop": "v1.x.1.y.z",
        "x-flareway-client-sub": "spoofed",
        "x-flareway-client-auth": "token",
        "x-flareway-client-jti": "spoof-jti",
        "x-flareway-client-kid": "spoof-kid",
        "x-flareway-client-iat": "123",
        "x-flareway-client-ip": "1.2.3.4",
      },
    });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("origin");
    expect(response.headers.has("x-flareway-connector")).toBe(false);
    for (const h of [
      "x-flareway-relay-secret",
      "x-flareway-tcp-secret",
      "x-flareway-carrier-token",
      "x-flareway-carrier-pop",
      "x-flareway-client-sub",
      "x-flareway-client-auth",
      "x-flareway-client-jti",
      "x-flareway-client-kid",
      "x-flareway-client-iat",
    ]) {
      expect(seen[0].has(h)).toBe(false);
    }
    expect(seen[0].get("x-flareway-client-ip")).not.toBe("1.2.3.4");
  });
});

test("TCP_SECRET gates both SSH and generic TCP routes before forwarding", async () => {
  await withWorker({ RELAY_SECRET: PROOF, TCP_SECRET }, async (request, host, seen) => {
    for (const path of ["/.flareway/ssh", "/.flareway/ssh/child", "/.flareway/tcp/pg", "/.flareway/tcp/pg/sub"]) {
      for (const headers of [{}, { "x-flareway-tcp-secret": "wrong" }]) {
        const response = await request(path, { headers });
        expect(response.status).toBe(403);
        await response.text();
      }
    }
    expect(seen.length).toBe(0);
    for (const path of ["/.flareway/ssh", "/.flareway/tcp/pg"]) {
      const response = await request(path, {
        headers: {
          "x-flareway-tcp-secret": TCP_SECRET,
          "x-flareway-relay-secret": "forged",
          "x-flareway-client-sub": "forged",
        },
      });
      expect(response.status).toBe(200);
      await response.text();
    }
    expect(seen.length).toBe(2);
    for (const headers of seen) {
      expect(headers.get("x-flareway-relay-secret")).toBe(PROOF);
      expect(headers.has("x-flareway-tcp-secret")).toBe(false);
      expect(headers.get("x-flareway-relay-host")).toBe(host);
      expect(headers.get("x-flareway-client-sub")).toBe("shared-secret");
      expect(headers.get("x-flareway-client-auth")).toBe("shared-secret");
    }
  });
});

test("SSH_SECRET overrides /.flareway/ssh without relaxing TCP_SECRET on /.flareway/tcp/*", async () => {
  await withWorker({ RELAY_SECRET: PROOF, TCP_SECRET, SSH_SECRET }, async (request, _host, seen) => {
    const sshWithTcp = await request("/.flareway/ssh", {
      headers: { "x-flareway-tcp-secret": TCP_SECRET },
    });
    expect(sshWithTcp.status).toBe(403);
    await sshWithTcp.text();

    const tcpWithSsh = await request("/.flareway/tcp/pg", {
      headers: { "x-flareway-tcp-secret": SSH_SECRET },
    });
    expect(tcpWithSsh.status).toBe(403);
    await tcpWithSsh.text();
    expect(seen.length).toBe(0);

    const sshOk = await request("/.flareway/ssh", {
      headers: { "x-flareway-tcp-secret": SSH_SECRET },
    });
    expect(sshOk.status).toBe(200);
    await sshOk.text();

    const tcpOk = await request("/.flareway/tcp/pg", {
      headers: { "x-flareway-tcp-secret": TCP_SECRET },
    });
    expect(tcpOk.status).toBe(200);
    await tcpOk.text();
    expect(seen.length).toBe(2);
  });
});

test("SSH_SECRET alone gates SSH while leaving generic TCP paths ungated", async () => {
  await withWorker({ RELAY_SECRET: PROOF, SSH_SECRET }, async (request, _host, seen) => {
    const blocked = await request("/.flareway/ssh");
    expect(blocked.status).toBe(403);
    await blocked.text();
    expect(seen.length).toBe(0);

    const allowed = await request("/.flareway/tcp/pg");
    expect(allowed.status).toBe(200);
    await allowed.text();
    expect(seen[0].get("x-flareway-relay-secret")).toBe(PROOF);
  });
});

test("carrier protection applies at segment boundaries while HTTP and CLI OTP auth routes receive relay proof", async () => {
  const issuer = await generateEd25519();
  const policy = { v: 1, i: { [issuer.kid]: issuer.pubB64 }, k: {}, rs: [], rj: [], nb: {} };
  await withWorker(
    { RELAY_SECRET: PROOF, TCP_SECRET, ACCESS_POLICY: JSON.stringify(policy) },
    async (request, _host, seen) => {
      const start = await request("/.flareway/auth/cli/start?port=41234&challenge=abc&state=xyz");
      expect(start.status).toBe(200);
      await start.text();

      const exchange = await request("/.flareway/auth/cli/exchange", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code: "code123", code_verifier: "verifier123" }),
      });
      expect(exchange.status).toBe(200);
      await exchange.text();

      for (const path of ["/", "/.flareway/ssh-other", "/.flareway/tcp-other", "/.flareway/auth/finish?ticket=x"]) {
        const response = await request(path);
        expect(response.status).toBe(200);
        await response.text();
      }
      expect(seen.length).toBe(6);
      expect(seen.every((headers) => headers.get("x-flareway-relay-secret") === PROOF)).toBe(true);
    },
  );
});

test("ACCESS_POLICY verifies scoped Ed25519 tokens, revocations and forwarded identity headers", async () => {
  const pkcs8Key = await crypto.subtle.importKey(
    "pkcs8",
    Uint8Array.fromHex(RFC8032_PKCS8_HEX),
    { name: "Ed25519" },
    false,
    ["sign"],
  );
  const issuer = await exportKeyMaterial(pkcs8Key, Uint8Array.fromHex(RFC8032_PUBKEY_HEX));
  expect(issuer.pubB64).toBe("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
  const expectedSig = toBase64Url(
    Uint8Array.fromHex(
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
  );
  const emptySig = toBase64Url(new Uint8Array(await crypto.subtle.sign("Ed25519", issuer.privateKey, new Uint8Array(0))));
  expect(emptySig).toBe(expectedSig);
  const unknownIssuer = await generateEd25519();
  const now = Math.floor(Date.now() / 1000);
  const policy = {
    v: 1,
    i: { [issuer.kid]: issuer.pubB64 },
    k: {},
    rs: ["charlie"],
    rj: ["revoked-jti-1"],
    nb: { dave: now + 60 },
  };

  await withWorker({ RELAY_SECRET: PROOF, ACCESS_POLICY: JSON.stringify(policy) }, async (request, host, seen) => {
    const baseHeader = { alg: "EdDSA", typ: "flareway-cap+jwt", kid: issuer.kid };
    const goodPg = await signToken(issuer.privateKey, baseHeader, {
      iss: "flareway",
      aud: host,
      sub: "alice",
      jti: "valid-jti-001",
      scopes: ["tcp:pg"],
      iat: now - 5,
      exp: now + 300,
    });
    const wildcardTcp = await signToken(issuer.privateKey, baseHeader, {
      iss: "flareway",
      aud: host,
      sub: "bob",
      jti: "valid-jti-002",
      scopes: ["tcp:*"],
      iat: now - 5,
      exp: now + 300,
    });
    const allScope = await signToken(issuer.privateKey, baseHeader, {
      iss: "flareway",
      aud: host,
      sub: "admin",
      jti: "valid-jti-003",
      scopes: ["*"],
      iat: now - 5,
      exp: now + 300,
    });
    const longEmail = `${"u".repeat(60)}@${"d".repeat(60)}.${"e".repeat(60)}.example.com`;
    expect(longEmail.length).toBeGreaterThan(128);
    const longEmailToken = await signToken(issuer.privateKey, baseHeader, {
      iss: "flareway",
      aud: host,
      sub: longEmail,
      jti: "valid-jti-004",
      scopes: ["*"],
      iat: now - 5,
      exp: now + 300,
    });

    const okPg = await request("/.flareway/tcp/pg", {
      headers: {
        "x-flareway-carrier-token": goodPg,
        "x-flareway-client-sub": "spoofed",
      },
    });
    expect(okPg.status).toBe(200);
    await okPg.text();
    expect(seen[0].get("x-flareway-client-sub")).toBe("alice");
    expect(seen[0].get("x-flareway-client-auth")).toBe("token");
    expect(seen[0].get("x-flareway-client-jti")).toBe("valid-jti-001");
    expect(seen[0].get("x-flareway-client-kid")).toBe(issuer.kid);
    expect(seen[0].get("x-flareway-client-iat")).toBe(String(now - 5));
    expect(seen[0].has("x-flareway-carrier-token")).toBe(false);

    // Wrong route rejected, tcp:* and * accepted cleanly.
    const wrongScope = await request("/.flareway/ssh", {
      headers: { "x-flareway-carrier-token": goodPg },
    });
    expect(wrongScope.status).toBe(403);
    await wrongScope.text();

    const okRedis = await request("/.flareway/tcp/redis", {
      headers: { "x-flareway-carrier-token": wildcardTcp },
    });
    expect(okRedis.status).toBe(200);
    await okRedis.text();

    const okSsh = await request("/.flareway/ssh", {
      headers: { "x-flareway-carrier-token": allScope },
    });
    expect(okSsh.status).toBe(200);
    await okSsh.text();

    const okLongEmail = await request("/.flareway/ssh", {
      headers: { "x-flareway-carrier-token": longEmailToken },
    });
    expect(okLongEmail.status).toBe(200);
    await okLongEmail.text();
    expect(seen[3].get("x-flareway-client-sub")).toBe(longEmail);

    // Negative cases: tampered signature, non-canonical base64url trailing bits, expired, future iat, wrong aud, unknown kid, wrong typ, revocations, malformed tcp path.
    const dot = goodPg.lastIndexOf(".");
    const tamperedBit =
      goodPg.slice(0, dot + 5) + (goodPg[dot + 5] === "A" ? "B" : "A") + goodPg.slice(dot + 6);
    const lastSigIdx = B64URL_ALPHABET.indexOf(goodPg.at(-1));
    const nonCanonicalSig = goodPg.slice(0, -1) + B64URL_ALPHABET[lastSigIdx ^ 1];
    /** @type {Array<[string, string]>} */
    const badTokens = [
      ["tampered-bit", tamperedBit],
      ["non-canonical-sig", nonCanonicalSig],
      [
        "expired-1",
        await signToken(issuer.privateKey, baseHeader, {
          iss: "flareway",
          aud: host,
          sub: "alice",
          jti: "expired-1",
          scopes: ["*"],
          iat: now - 100,
          exp: now - 10,
        }),
      ],
      [
        "future-iat-1",
        await signToken(issuer.privateKey, baseHeader, {
          iss: "flareway",
          aud: host,
          sub: "alice",
          jti: "future-iat-1",
          scopes: ["*"],
          iat: now + 60,
          exp: now + 300,
        }),
      ],
      [
        "wrong-aud-1",
        await signToken(issuer.privateKey, baseHeader, {
          iss: "flareway",
          aud: "other.example.workers.dev",
          sub: "alice",
          jti: "wrong-aud-1",
          scopes: ["*"],
          iat: now - 5,
          exp: now + 300,
        }),
      ],
      [
        "unknown-kid-1",
        await signToken(
          unknownIssuer.privateKey,
          { ...baseHeader, kid: unknownIssuer.kid },
          {
            iss: "flareway",
            aud: host,
            sub: "alice",
            jti: "unknown-kid-1",
            scopes: ["*"],
            iat: now - 5,
            exp: now + 300,
          },
        ),
      ],
      [
        "wrong-typ-1",
        await signToken(
          issuer.privateKey,
          { ...baseHeader, typ: "JWT" },
          {
            iss: "flareway",
            aud: host,
            sub: "alice",
            jti: "wrong-typ-1",
            scopes: ["*"],
            iat: now - 5,
            exp: now + 300,
          },
        ),
      ],
      [
        "revoked-sub-1",
        await signToken(issuer.privateKey, baseHeader, {
          iss: "flareway",
          aud: host,
          sub: "charlie",
          jti: "revoked-sub-1",
          scopes: ["*"],
          iat: now - 5,
          exp: now + 300,
        }),
      ],
      [
        "revoked-jti-1",
        await signToken(issuer.privateKey, baseHeader, {
          iss: "flareway",
          aud: host,
          sub: "alice",
          jti: "revoked-jti-1",
          scopes: ["*"],
          iat: now - 5,
          exp: now + 300,
        }),
      ],
      [
        "before-cutoff-1",
        await signToken(issuer.privateKey, baseHeader, {
          iss: "flareway",
          aud: host,
          sub: "dave",
          jti: "before-cutoff-1",
          scopes: ["*"],
          iat: now,
          exp: now + 300,
        }),
      ],
    ];
    for (const [label, token] of badTokens) {
      const resp = await request("/.flareway/tcp/pg", {
        headers: { "x-flareway-carrier-token": token },
      });
      expect({ label, status: resp.status }).toEqual({ label, status: 403 });
      await resp.text();
    }
    const bareTcp = await request("/.flareway/tcp", {
      headers: { "x-flareway-carrier-token": allScope },
    });
    expect(bareTcp.status).toBe(403);
    await bareTcp.text();
    expect(seen.length).toBe(4);
  });
});

test("ACCESS_POLICY verifies PoP signatures, enforces nonce replay protection, and coexists with TCP_SECRET", async () => {
  const client = await generateEd25519();
  const now = Math.floor(Date.now() / 1000);
  const policy = {
    v: 1,
    i: {},
    k: {
      [client.kid]: { s: "bob", p: client.pubB64, c: ["ssh", "tcp:pg"] },
    },
    rs: [],
    rj: [],
    nb: {},
  };

  await withWorker(
    { RELAY_SECRET: PROOF, TCP_SECRET, ACCESS_POLICY: JSON.stringify(policy) },
    async (request, host, seen) => {
      const fixedNonce = new Uint8Array(16).fill(9);
      const pop = await signPop(client, host, "/.flareway/tcp/pg", now, fixedNonce);

      // Valid PoP succeeds and injects trusted pubkey identity.
      const ok = await request("/.flareway/tcp/pg", {
        headers: { "x-flareway-carrier-pop": pop },
      });
      expect(ok.status).toBe(200);
      await ok.text();
      expect(seen[0].get("x-flareway-client-sub")).toBe("bob");
      expect(seen[0].get("x-flareway-client-auth")).toBe("pubkey");
      expect(seen[0].get("x-flareway-client-kid")).toBe(client.kid);
      expect(seen[0].has("x-flareway-carrier-pop")).toBe(false);

      // Exact same nonce replayed must be refused immediately.
      const replay = await request("/.flareway/tcp/pg", {
        headers: { "x-flareway-carrier-pop": pop },
      });
      expect(replay.status).toBe(403);
      await replay.text();

      // Presenting multiple credential types simultaneously must be refused.
      const freshPop = await signPop(client, host, "/.flareway/tcp/pg", now);
      const ambiguous = await request("/.flareway/tcp/pg", {
        headers: { "x-flareway-carrier-pop": freshPop, "x-flareway-tcp-secret": TCP_SECRET },
      });
      expect(ambiguous.status).toBe(403);
      await ambiguous.text();

      // Wrong path, wrong host signature, out-of-window timestamps, and non-canonical trailing padding bits are rejected.
      const wrongPath = await signPop(client, host, "/.flareway/tcp/redis", now);
      const stalePop = await signPop(client, host, "/.flareway/tcp/pg", now - 60);
      const wrongHost = await signPop(client, "other.workers.dev", "/.flareway/tcp/pg", now);
      const lastPopIdx = B64URL_ALPHABET.indexOf(pop.at(-1));
      const nonCanonicalPop = pop.slice(0, -1) + B64URL_ALPHABET[lastPopIdx ^ 1];
      for (const [path, header] of [
        ["/.flareway/tcp/redis", wrongPath],
        ["/.flareway/tcp/pg", stalePop],
        ["/.flareway/tcp/pg", wrongHost],
        ["/.flareway/tcp/pg", nonCanonicalPop],
      ]) {
        const resp = await request(path, {
          headers: { "x-flareway-carrier-pop": header },
        });
        expect(resp.status).toBe(403);
        await resp.text();
      }

      // Migration coexistence: TCP_SECRET alone still works on the same Worker.
      const legacy = await request("/.flareway/ssh", {
        headers: { "x-flareway-tcp-secret": TCP_SECRET },
      });
      expect(legacy.status).toBe(200);
      await legacy.text();
      expect(seen[1].get("x-flareway-client-sub")).toBe("shared-secret");
      expect(seen[1].get("x-flareway-client-auth")).toBe("shared-secret");
      expect(seen.length).toBe(2);
    },
  );
});

test("without a hub the link protocol's addresses and header mean nothing special", async () => {
  await withWorker({ RELAY_SECRET: PROOF }, async (request, _host, seen) => {
    for (const path of ["/.flareway/connector", "/.flareway/link", "/.flareway/ssh", "/.flareway/ready"]) {
      const response = await request(path, { headers: { "x-flareway-link": "new" } });
      expect(response.status).toBe(200);
      expect(await response.text()).toBe("origin");
      expect(response.headers.has("x-flareway-link")).toBe(false);
    }
    expect(seen.length).toBe(4);
    for (const headers of seen) {
      expect(headers.has("x-flareway-link")).toBe(false);
      expect(headers.get("x-flareway-relay-secret")).toBe(PROOF);
    }
  });
});

test("tunnel redirects move to the relay host and unparseable locations pass through", async () => {
  const cases = [
    ["/next?x=1", (/** @type {string} */ relayHost) => `https://${relayHost}/next?x=1`],
    ["http://[unparseable", () => "http://[unparseable"],
    ["https://elsewhere.example/x", () => "https://elsewhere.example/x"],
  ];
  for (const [location, expected] of cases) {
    await withWorker(
      {},
      async (request, host) => {
        const response = await request("/start", { redirect: "manual" });
        expect(response.status).toBe(302);
        expect(response.headers.get("location")).toBe(expected(host));
        await response.text();
      },
      { location },
      302,
    );
  }
});

// A Worker stands in for the tunnel binding: both are called as `env.TUNNEL.fetch`, and either may throw.
const TUNNEL_WORKER = `export default {
  fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/offline") throw new Error("ProxyError: destination_not_found");
    const host = request.headers.get("x-forwarded-host");
    if (url.pathname === "/moved") {
      return new Response(null, { status: 302, headers: { "x-flareway-connector": "1", location: "http://" + host + "/new" } });
    }
    return new Response(url.href + " " + host, { headers: { "x-flareway-connector": "1" } });
  },
};`;

test("a tunnel binding carries the requests, redirects to the relay's own host and the offline page", async () => {
  const tunnel = {
    config: {
      name: "tunnel",
      compatibilityDate: "2026-09-01",
      manifest: { mainModule: "main.js", modules: { "main.js": { type: "esm", contents: TUNNEL_WORKER } } },
      env: {},
    },
  };
  const relay = relayWorker({ TARGET: text("http://127.0.0.1"), TUNNEL: { type: "worker", worker: "tunnel" } });
  const mf = new Miniflare({ cf: false, workers: [relay, tunnel] });
  try {
    const baseUrl = await mf.ready;
    const page = await fetch(new URL("/page?x=1", baseUrl));
    expect(await page.text()).toBe(`http://127.0.0.1/page?x=1 ${baseUrl.host}`);
    const moved = await fetch(new URL("/moved", baseUrl), { redirect: "manual" });
    expect(moved.headers.get("location")).toBe(`https://${baseUrl.host}/new`);
    const offline = await fetch(new URL("/offline", baseUrl));
    expect(offline.status).toBe(502);
    expect(offline.headers.get("x-flareway-offline-reason")).toContain("destination_not_found");
    expect(await offline.text()).toContain("Tunnel offline");
  } finally {
    await mf.dispose();
  }
});
