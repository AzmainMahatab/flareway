# ADR 020: Passkeys verified by the connector

**Status:** accepted (2026-12-26). Extends [ADR 019](019-password-login.md) and amends the dependency reasoning of
[ADR 016](016-selectable-crypto-backend.md).

## Context

- A password can be phished and guessed. A passkey can be neither: the browser signs a challenge only for the address
  the passkey was made for.
- `WebAuthn` ties a passkey to a host name. Relay tunnels keep theirs; quick tunnels get a new one on every start.
- `WebAuthn` verification covers CBOR, COSE keys, several signature algorithms and many flags, each with a history of
  mistakes in home-made implementations.

## Decision

- The connector is the relying party. The RP ID is the tunnel's exact host name, never a parent domain, so a passkey
  does not work at another Worker of the same account.
- Verification uses `webauthn-rs`. Only discoverable passkeys with user verification are accepted, so the login page needs
  no name and the passkey is a full login by itself.
- A person adds a passkey through an invitation: a link with a random secret that works once and expires. The store keeps
  only a digest of the secret. Nobody can add a passkey without one.
- Passkeys live in a `PasskeyStore`. The command line uses a JSON file; an embedding application brings its own. The file
  holds public keys, no secrets, but whoever can write it can let themselves in, so it is private to its owner.
- A running connector rereads the store every second. When a passkey is gone, its browser sessions, unused command-line
  codes, carrier tokens and open carrier streams end.
- The login page needs a script to reach the browser's passkey functions. It runs only with a random nonce in the page's
  content security policy, and its answer returns as an ordinary form.
- A passkey protects the same routes as a password. The page offers it first, beside password and email.
- An address under `trycloudflare.com` is refused with an error, because a passkey made there is lost at the next start.

`webauthn-rs` brings back the `rsa` crate, which ADR 016 avoided because of RUSTSEC-2023-0071, a timing leak of *private*
keys. flareway holds no RSA key here: it only verifies signatures with public keys, which have nothing to leak.

Rejected:

- A verifier of our own on `ring`: smaller, but it would have to repeat the parsing and checks above.
- Passkeys as a second factor after the password: a verified passkey already proves possession and a fingerprint, face
  or PIN.
- Letting the first visitor of a new tunnel add a passkey: the address is public, so the first visitor may be anyone.

## Consequences

- Renaming the Worker changes the host name, and everyone has to add a passkey again.
- An invitation link is a credential until it is used. Its lifetime is one hour unless `--expires` says otherwise.
- If the store cannot be read, logins fail, and sessions that are already open continue until it can be read again.
