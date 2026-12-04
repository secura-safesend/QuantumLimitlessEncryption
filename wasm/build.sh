#!/bin/sh
# Rebuild the WebAssembly package used by the website.
#
#   wasm/build.sh            writes site/pkg
#   wasm/build.sh DIR        writes DIR instead, to compare with site/pkg
#
# Needs rustup (it fetches the compiler named in rust-toolchain.toml) and
#   cargo install wasm-bindgen-cli --locked --version 0.2.130
# (the version pinned in Cargo.toml).
#
# The build is meant to give the same bytes on any Linux machine, so that
# anyone can check the committed file against the source:
# - the compiler is pinned in rust-toolchain.toml;
# - cargo mixes the absolute path of a local crate into its symbol names, so
#   the sources are copied to one fixed place and built there;
# - the path of cargo's download directory is replaced by a fixed name.
set -eu
cd "$(dirname "$0")"
out="$(mkdir -p "${1:-../site/pkg}" && cd "${1:-../site/pkg}" && pwd)"
build=/tmp/qle-wasm-build
rm -rf "$build"
mkdir -p "$build"
(cd .. && tar -cf - --exclude=target rust wasm) | (cd "$build" && tar -xf -)
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
sep="$(printf '\037')"
# getrandom needs the cfg to use the browser's crypto.getRandomValues. Setting
# flags here replaces the ones in .cargo/config.toml, so it is repeated.
CARGO_ENCODED_RUSTFLAGS="--cfg${sep}getrandom_backend=\"wasm_js\"${sep}--remap-path-prefix=${cargo_home}=/cargo"
export CARGO_ENCODED_RUSTFLAGS
cd "$build/wasm"
cargo build --release --locked --target wasm32-unknown-unknown
wasm-bindgen --target web --no-typescript --out-dir "$out" \
  target/wasm32-unknown-unknown/release/qle_wasm.wasm
rm -rf "$build"
ls -l "$out"
