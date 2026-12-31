# ADR 023: Scripts are TypeScript, embedded as committed bundles

- Status: accepted ([R51](../roadmap/R51.md))
- Date: 2026-12-31

## Context

The relay Worker had grown to four JavaScript modules, and the passkey page's script was a string inside Rust code. Their
types were comments that nothing checked. A Worker and a browser run only JavaScript, and the Rust crates embed the
scripts at compile time.

## Decision

- Every script is written in TypeScript: the relay Worker, the passkey page's script, the tests and the probe Workers.
- `bun run bundle` makes one JavaScript file from each embedded script, in the `dist` folder of the crate that includes it.
  These bundles are committed, as the generated Cap'n Proto code is. CI fails when a bundle does not match its source.
- The bundles are not minified, so stack traces and changes to them stay readable.
- The TypeScript is one Bun project at the root of the repository, with a separate type-check configuration for each
  runtime: Workers, browsers and Bun.
- The Worker's tests run the committed bundle, which is the file that a deployment uploads.

## Alternatives

- **Run Bun from a build script:** every program that embeds the library would need Bun to compile it.
- **Strip the types in a Rust build script:** every such program would compile a TypeScript parser, for a result that never
  differs between them.
- **Rust compiled to WebAssembly:** unchanged from [ADR 004](004-relay-worker-in-javascript.md).

## Consequences

A change to a script needs `bun run bundle` before the Rust code sees it. The bundle is part of the deployment fingerprint, so
the first start after such a change uploads the Worker again.
