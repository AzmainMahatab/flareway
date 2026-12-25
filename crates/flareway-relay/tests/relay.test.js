import { expect, test } from "bun:test";
import { upstreamUrl } from "../src/relay.js";
import { headerText } from "../src/shared.js";

test("offline reasons become bounded header-safe text", () => {
  expect(headerText("fetch failed: TypeError: Network\r\nconnection lost — retry")).toBe(
    "fetch failed: TypeError: Network??connection lost ? retry",
  );
  expect(headerText("x".repeat(1000)).length).toBe(300);
  expect(() => new Headers({ "x-flareway-offline-reason": headerText("line\nbreak\u0000ü") })).not.toThrow();
});

test("leading slashes cannot redirect forwarding away from the tunnel", () => {
  const target = new URL("https://tunnel.trycloudflare.com");
  const inbound = new URL("https://relay.example//unrelated.invalid/example?x=1");
  const upstream = upstreamUrl(inbound, target);
  expect(upstream.origin).toBe(target.origin);
  expect(upstream.pathname).toBe(inbound.pathname);
  expect(upstream.search).toBe(inbound.search);
  expect(target.href).toBe("https://tunnel.trycloudflare.com/");
});

test("forwarding preserves encoded paths and query values", () => {
  const target = new URL("https://tunnel.trycloudflare.com");
  const inbound = new URL("https://relay.example/a%2Fb?value=%2F%3F&next=https%3A%2F%2Fother.example");
  const upstream = upstreamUrl(inbound, target);
  expect(upstream.origin).toBe(target.origin);
  expect(upstream.pathname).toBe("/a%2Fb");
  expect(upstream.search).toBe(inbound.search);
});
