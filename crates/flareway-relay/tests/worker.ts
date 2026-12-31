// Workers as Miniflare runs them: the relay exactly as a deployment uploads it, and those that only tests need.
import { join } from "node:path";
import type { MiniflareOptions } from "miniflare";

type Config = MiniflareOptions["workers"][number]["config"];
type Env = NonNullable<Config["env"]>;

const COMPATIBILITY_DATE = "2026-09-01";
const RELAY = await Bun.file(join(import.meta.dir, "../dist/relay.js")).text();

export function text(value: string): { type: "text"; value: string } {
  return { type: "text", value };
}

function manifest(contents: string) {
  return { mainModule: "main.js", modules: { "main.js": { type: "esm" as const, contents } } };
}

export function relayWorker(env: Env, exports?: Config["exports"]) {
  return {
    config: {
      name: "relay",
      compatibilityDate: COMPATIBILITY_DATE,
      compatibilityFlags: ["enable_request_signal"],
      manifest: manifest(RELAY),
      env,
      ...(exports && { exports }),
    },
  };
}

/** The Worker in `workers/<name>.ts`. */
export async function testWorker(name: string, env: Env = {}) {
  const { outputs } = await Bun.build({ entrypoints: [join(import.meta.dir, `workers/${name}.ts`)] });
  const [script] = outputs;
  if (!script) throw new Error(`the test Worker ${name} gave no output`);
  return { config: { name, compatibilityDate: COMPATIBILITY_DATE, env, manifest: manifest(await script.text()) } };
}
