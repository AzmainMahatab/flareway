// The relay Worker as Miniflare runs it: every module that a deployment uploads.
import { readFileSync } from "node:fs";

const MODULES = ["relay.js", "hub.js", "web.js", "shared.js"];

/** @param {string} value */
export function text(value) {
  return { type: "text", value };
}

/** @param {Record<string, object>} env @param {Record<string, object>} [exports] */
export function relayWorker(env, exports) {
  const modules = Object.fromEntries(
    MODULES.map((name) => [
      name,
      { type: "esm", contents: readFileSync(new URL(`../src/${name}`, import.meta.url), "utf8") },
    ]),
  );
  return {
    config: {
      name: "relay",
      compatibilityDate: "2026-09-01",
      compatibilityFlags: ["enable_request_signal"],
      manifest: { mainModule: "relay.js", modules },
      env,
      ...(exports && { exports }),
    },
  };
}
