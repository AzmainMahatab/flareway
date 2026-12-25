# ADR 017: No Android `Context`

**Status:** accepted (2026-12-25)

## Context

- Android hands out its trust store and its DNS resolvers only through Java, with the app's `Context`.
- `rustls-platform-verifier` and `hickory-resolver` ask for that `Context` through JNI and panic when nobody has
  supplied it. In a host built with `panic = "abort"` that ends the app.
- An app that links flareway as a native library may have no place to supply it, and the two crates want it in two
  different ways.

## Decision

- On Android, flareway trusts the public web roots compiled into it (`webpki-roots`) wherever other platforms use the
  system's trust store: Cloudflare's APIs, the readiness check, the login broker, the browser login's token exchange and
  HTTPS origins. `flareway-auth`'s `client_tls_config` is the only place that decides this, for both crypto backends.
- On Android, edge discovery asks Cloudflare's resolvers over TLS (port 853), and over plain DNS where a network blocks
  that port. Other platforms ask the system's resolver first, as before.
- Other names, such as `workers.dev` hosts, are still looked up through the C library, which needs no `Context`.

Rejected: taking a `Context` from the embedder. Every host would have to write JNI glue for something that works without.

## Consequences

- Certificate authorities that a user or an administrator added to the device are not trusted. A private origin needs
  `HttpRoute::with_ca_pem`, a carrier `tls_config`, and a network that inspects TLS an `http_client` of the host's own.
  The browser login has no such setting.
- The web roots are as old as the build. A release has to update `webpki-roots`.
- A network that allows no DNS except its own resolver cannot discover the edge. The host can pass addresses itself
  through `CloudflareEndpoints::edge`.
- `tools/probes/android` checks all of this in an app that has no Java code, so nothing in it can supply a `Context`.
