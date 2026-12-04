#!/bin/sh
# Rebuild the WebAssembly package used by the website into site/pkg.
# Needs: rustup target add wasm32-unknown-unknown
#        cargo install wasm-bindgen-cli --locked --version <the version pinned in Cargo.toml>
set -eu
cd "$(dirname "$0")"
cargo build --release --locked --target wasm32-unknown-unknown
wasm-bindgen --target web --no-typescript --out-dir ../site/pkg \
  target/wasm32-unknown-unknown/release/qle_wasm.wasm
ls -l ../site/pkg
