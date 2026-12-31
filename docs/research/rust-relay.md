# Rust relay migration findings

> Reviewed: 2026-10-05. Repository baseline: `6b6df28`. SDK inspected: `worker` 0.8.7.
> Status: research only. No Rust Worker was built, benchmarked or deployed.

Flareway can move its remaining production JavaScript logic into Rust through Cloudflare's `workers-rs` SDK.
That would provide Rust application source throughout, but the Worker would still run as WebAssembly with
generated JavaScript glue. The migration has build and maintenance costs; neither a performance penalty nor
a performance improvement has been demonstrated. The current recommendation is to retain the small JavaScript
relay until shared Rust logic or another concrete requirement justifies an experiment.

## Current scope

The connector, CLI, SSH carrier and Cloudflare REST client already use Rust. The remaining production JavaScript
is `relay.js` (now [TypeScript](../adr/023-typescript-with-committed-bundles.md)), measured at 3,106 bytes in the reviewed working tree.
It forwards requests to the quick tunnel, adds forwarding headers, preserves WebSocket upgrades, rewrites
redirects and supplies an offline response. It does not implement the tunnel protocol or SSH encryption.

Python live-test tooling and Bun relay tests are development tools. Replacing those would be a separate scope
decision if a future requirement includes every repository language rather than production application logic.

## What pure Rust can mean

| Goal | Finding |
|---|---|
| All handwritten production application logic in Rust | Feasible through `workers-rs`, compiling the relay to Wasm. |
| No JavaScript entrypoint or runtime at the Worker | The supported `workers-rs` route does not achieve this; its JavaScript entrypoint is generated automatically. |
| A native Rust relay executable | Requires a different hosting substrate, such as Containers or another server, rather than the current Wasm Worker deployment. |

Cloudflare exposes Workers APIs and bindings to Rust through `workers-rs`; its Rust documentation currently labels
the language support Beta and explains the generated JavaScript entrypoint. This is a language-integration status,
not evidence that every Rust Worker needs a paid plan. [Cloudflare Rust guide](https://developers.cloudflare.com/workers/languages/rust/)

Cloudflare Containers can host a native executable, but require the $5/month Workers Paid plan, with additional
compute, storage and network charges beyond the included allowances. Incoming container requests also involve
Workers and Durable Objects. This would change Flareway's current free-hosting model. [Containers pricing](https://developers.cloudflare.com/containers/platform/pricing/)

## Native forwarding appears feasible

Source review of `worker` 0.8.7 found that `ResponseBody::Stream` holds a platform `ReadableStream`, and converting
that variant to a platform response uses the existing stream rather than first buffering its contents in Rust.
`IntoResponse` also accepts a raw `web_sys::Response`. These APIs provide a route to preserving native response
forwarding, including returning an upstream WebSocket upgrade directly. [Response body API](https://docs.rs/worker/0.8.7/worker/enum.ResponseBody.html), [response conversion API](https://docs.rs/worker/0.8.7/worker/trait.IntoResponse.html)

Consequently, Rust does not inherently require every body chunk or WebSocket frame to pass through Rust code.
A prototype should retain platform stream and response handles instead of adding a Rust body-processing loop
or accepting and relaying WebSocket messages itself. This is an inference from the available APIs, not a live
demonstration of equivalent behavior. Compression, response metadata and upgrade behavior still need verification.

## Benefits and tradeoffs

| Area | Expected effect |
|---|---|
| Source consistency | Rust throughout application logic, with compile-time checking and potential reuse of authentication or validation code. Little shared domain logic exists in the relay today. |
| Build pipeline | Adds the Wasm target, Worker build tooling and generated JavaScript/Wasm artifacts to the current native Rust build. |
| Packaging and upload | Proposed approach: prebuild the Worker, embed its artifacts in the CLI, and extend the REST upload to include its modules. End users could retain one executable without installing a Worker compiler or Wrangler. |
| Maintenance and debugging | Adds SDK and Wasm/JavaScript boundary behavior to investigate. Cloudflare's Rust support remains labelled Beta. |
| Artifact size and startup | Adds a compiled Wasm module and glue. Exact bundle size, startup time and CLI size change have not been measured. |
| Request performance | Unmeasured. Preserving native forwarding avoids an unnecessary body-processing loop, but does not prove equal latency, CPU use or memory consumption. |
| Hosting cost | Rust/Wasm can use the existing Workers plan, subject to its limits. Changing language does not remove those limits. |

The standard documented Rust Worker route uses `wasm32-unknown-unknown` and Worker build tooling.
The native connector's networking implementation should remain separate from the Worker adapter rather than
assuming its native runtime can be compiled into a Worker unchanged. [Rust build guide](https://developers.cloudflare.com/workers/languages/rust/), [SDK architecture and build tools](https://github.com/cloudflare/workers-rs)

## Free plan limits and the earlier rationale

At the review date, Workers Free allows 100,000 requests per day and 10 ms of CPU per invocation. Waiting for
network I/O does not count toward request CPU. Worker startup has a separate one-second limit for parsing and
executing global scope. Larger bundles or expensive initialization can affect startup, but those limits alone
do not establish that a Rust relay would exceed the free allowance. [Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/), [CPU and startup limits](https://developers.cloudflare.com/workers/platform/limits/)

The earlier rationale conflated cold startup with the 10 ms request CPU allowance and described an older,
roughly ten-line relay. [ADR 004](../adr/004-relay-worker-in-javascript.md) now uses the more precise rationale:
the current relay is small, while Rust adds build and packaging work without a measured runtime benefit.
The accepted JavaScript decision remains in place.

## Evidence needed before migration

1. Recheck current Cloudflare support, SDK releases, pricing and limits; pin the versions used by the experiment.
2. Build an isolated Rust relay with a small host adapter and pure URL/header decision logic. Preserve raw platform
   streams and WebSocket responses. Measure the complete generated bundle and startup time.
3. Verify the existing [relay contract](../../SPEC.md): methods, paths, queries, `//` paths retaining the target
   origin, forwarding headers, manual redirects, connector-marker handling and offline responses. Include compressed
   bodies, empty responses and streamed uploads/downloads in the comparison.
4. Use a disposable real Cloudflare Worker to verify SSH commands, SFTP byte integrity, large transfers and
   WebSocket close/disconnect behavior through the actual `flareway proxy` executable. Local platform testing can
   supplement this; substitute platform implementations cannot establish Cloudflare integration parity.
5. Compare request CPU, memory, latency and startup against the JavaScript relay under equivalent traffic.
   Keep cold and warm observations separate and report limits of the measurements.
6. Review asset embedding, module upload, deployment checkpoints and release builds before adopting the change.
   Replace the JavaScript implementation and update ADR 004 only if the measured results and concrete benefits
   justify the added complexity.

Authentication or substantial reusable policy logic would make this route more valuable. A Rust relay could
also be chosen for source consistency, provided the generated JavaScript and extra build pipeline are acceptable.
Neither motivation makes the migration tradeoff-free.
