#!/usr/bin/env sh
# Regenerates crates/flareway-proto/src/*_capnp.rs from proto/*.capnp.
# Needs `capnp` (Cap'n Proto compiler, https://capnproto.org/install.html) and `capnpc-rust` (`cargo install capnpc`)
# on PATH; the generated files are committed, so ordinary builds need neither.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/crates/flareway-proto/src"

capnp compile "-orust:$out" --src-prefix="$root/proto" \
  "$root/proto/tunnelrpc.capnp" \
  "$root/proto/quic_metadata_protocol.capnp" \
  "$root/proto/rpc.capnp"

echo "regenerated bindings in $out"
