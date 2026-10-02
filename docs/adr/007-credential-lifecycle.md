# 007: Persist quick credentials and supervise tunnel lifetimes in the CLI

Status: accepted. Date: 2026-10-02.

## Context

Quick credentials can register again under the same hostname while the edge retains the tunnel. The live reuse
measurements in feasibility §8.1 show that retention is temporary. Re-provisioning on every restart wastes a
usable hostname and requires another Worker upload. Permanent refusals must replace the credentials and relay
target, while transient connection errors should reconnect using the same credentials.

## Decision

The binary persists quick-tunnel data and the last successfully deployed hostname, scoped by account and Worker
name. Atomic file replacement protects existing state, and an OS lock gives each state file one serving owner.
Missing state provisions a tunnel; malformed state and IO failures are explicit errors.

The CLI supervises tunnel lifetimes and owns one interrupt listener. A typed permanent registration refusal
replaces saved credentials, or credentials that registered successfully earlier. A fresh tunnel refused before
registration stops to prevent unbounded provisioning. The old lifetime finishes draining before replacement.

Relay publishing occurs after registration and uploads only a changed or previously undeployed hostname. State
records a deployment only after upload and route enablement succeed. Interrupted API work may be retried with
the same target because deployment is idempotent. Publishing ends immediately when shutdown or a permanent
refusal becomes known.

Edge discovery remains in the library. Each keeper refreshes its address snapshot after every address in its
assigned region fails registration, without restarting healthy keepers. Discovery errors are reported and
retried with backoff; they do not count as proof that a quick tunnel needs replacement.

## Consequences

The edge library stays independent of platform paths, persistence and relay APIs. The recovery and publishing
policies can be tested using application-owned boundaries. An opt-in real-edge test verifies four graceful
unregisters and credential reuse without an account.

State assumes flareway controls its relay Worker. External edits or deletion require resetting this name's
state. Windows uses inherited directory ACLs; explicit Windows ACL hardening remains future work. File contents
are synced before replacement, but the containing directory is not separately synced for power-loss durability.
