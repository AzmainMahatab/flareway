# ADR 019: Password login served by the connector

**Status:** accepted (2026-12-25). Extends [ADR 009](009-optional-authentication.md) and
[ADR 013](013-cli-email-otp-login.md).

## Context

- Email login depends on Cloudflare's quick-tunnel login broker. It works only behind a quick tunnel, so the `vpc`
  backend cannot offer it.
- People keep passwords in password managers, which fill in and save a login form only on the site's own origin.
- On a relay backend the Worker checks carrier credentials and proves itself to the connector. A quick tunnel has no
  Worker, so nothing in front of the connector can do either.

## Decision

- The connector itself serves the login form, on the tunnel's own origin, at `/.flareway/auth/login`. Nothing outside the
  tunnel takes part, so password login works on every backend and on `quick`.
- Accounts are `NAME:HASH` lines in a file, with Argon2id hashes in PHC form from the `argon2` crate. A password has at
  least 15 characters, the minimum of NIST SP 800-63B-4 for a password that is the only factor.
- Each client address gets five free failures. After that it waits after every failure, starting at one second and
  doubling up to 15 minutes. All addresses of one IPv6 `/64` count as one client. An unknown name costs one hash too, so
  the answer's timing does not tell which names exist.
- The form carries the login's random state, and the login is bound to the browser that began it by a cookie. A form
  posted from another site has no such cookie and is refused.
- A password protects every route: HTTP routes with a session cookie, SSH and TCP routes with the token that the existing
  PKCE command-line login hands out. When mail rules are set too, either method signs in.
- HTTP Basic authentication is opt-in. Only clients that do not look like browsers are asked for it, because a browser
  would show its bare prompt in place of the form. The connector removes the credentials before the origin sees them.
- On a quick tunnel the connector verifies carrier tokens itself, with the same policy code that it uses for
  revocation behind the relay.

Rejected:

- PBKDF2: it needs no memory, so guessing hardware gains far more from it than from Argon2id.
- Passwords on the command line or in the configuration file: other local users can read argv, and configuration files
  get shared. The commands and the configuration take only the path of a file with hashes.
- Checking passwords in the Worker: `quick` has none, and a hash that is slow enough exceeds the free plan's CPU limit.

## Consequences

- Sessions and tokens end when the connector restarts, as with email login.
- With Basic authentication on, an origin that uses HTTP Basic itself never receives its own credentials.
- The guessing limit counts per client address, so it locks nobody else out. A guesser with many addresses is slowed only
  by the strength of the passwords.
