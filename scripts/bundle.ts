// Bundles the TypeScript that flareway embeds into the JavaScript that the Rust crates include.
// The bundles are committed, so ordinary Rust builds do not need Bun.
//
// Usage: bun run bundle [--check]    --check only compares, and fails when a bundle is out of date.
import { join } from "node:path";
import { parseArgs } from "node:util";

const ROOT = join(import.meta.dir, "..");
const BUNDLES = [
  { source: "crates/flareway-relay/src/relay.ts", output: "crates/flareway-relay/dist/relay.js", format: "esm" },
  {
    source: "crates/flareway-edge/src/service/passkey.ts",
    output: "crates/flareway-edge/dist/passkey.js",
    format: "iife",
  },
] as const;

async function bundle({ source, format }: (typeof BUNDLES)[number]): Promise<string> {
  // Why not minified: a stack trace from the Worker and a change to a bundle stay readable.
  const built = await Bun.build({ entrypoints: [join(ROOT, source)], root: ROOT, target: "browser", format });
  const [script] = built.outputs;
  if (!script) throw new Error(`${source} gave no output`);
  return `// Generated from ${source} by \`bun run bundle\`. Do not edit.\n${await script.text()}`;
}

const { values } = parseArgs({ options: { check: { type: "boolean", default: false } } });
const outdated: string[] = [];
for (const entry of BUNDLES) {
  const script = await bundle(entry);
  const file = Bun.file(join(ROOT, entry.output));
  if ((await file.exists()) && (await file.text()) === script) continue;
  outdated.push(entry.output);
  if (!values.check) await file.write(script);
}
if (values.check && outdated.length > 0) {
  console.error(`out of date, run \`bun run bundle\`: ${outdated.join(", ")}`);
  process.exitCode = 1;
}
