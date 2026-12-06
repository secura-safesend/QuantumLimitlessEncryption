#!/bin/sh
# Rebuild the WebAssembly modules used by the website.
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
#   the sources are copied to one fixed place and built there (so only one
#   build can run at a time on a machine);
# - the path of cargo's download directory is replaced by a fixed name.
set -eu
cd "$(dirname "$0")"
out="$(mkdir -p "${1:-../site/pkg}" && cd "${1:-../site/pkg}" && pwd)"
build=/tmp/qle-wasm-build
# Cargo also reads .cargo/config.toml in every folder above the one it builds
# in, and any user can create /tmp/.cargo. Hold /tmp/.cargo, empty, for the
# length of the build, so that nobody else can, and refuse to build if someone
# else already has, or if /.cargo exists.
if [ -e /.cargo ]; then
  echo "wasm/build.sh: /.cargo exists, and cargo would read it; remove it first" >&2
  exit 1
fi
if [ -e /tmp/.cargo ] || [ -L /tmp/.cargo ]; then
  # Acceptable only if it is an empty folder of ours, left by a killed run.
  if [ -L /tmp/.cargo ] || [ ! -d /tmp/.cargo ] || [ -n "$(ls -A /tmp/.cargo)" ] ||
    [ -z "$(find /tmp/.cargo -prune -user "$(id -u)")" ]; then
    echo "wasm/build.sh: /tmp/.cargo exists, and cargo would read it; remove it first" >&2
    exit 1
  fi
else
  # Fails if another user creates it first.
  mkdir -m 700 /tmp/.cargo
fi
trap 'rm -rf "$build"; rmdir /tmp/.cargo 2>/dev/null || true' EXIT
trap 'exit 1' HUP INT TERM
rm -rf "$build"
# Without -p, this fails if another user has created the folder meanwhile.
mkdir -m 700 "$build"
(cd .. && tar -cf - --exclude=target rust wasm) | (cd "$build" && tar -xf -)
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
sep="$(printf '\037')"
# getrandom needs the cfg to use the browser's crypto.getRandomValues. Setting
# flags here replaces the ones in .cargo/config.toml, so it is repeated. The
# quotes are part of the value: rustc is given getrandom_backend="wasm_js".
# shellcheck disable=SC2089,SC2090
export CARGO_ENCODED_RUSTFLAGS="--cfg${sep}getrandom_backend=\"wasm_js\"${sep}--remap-path-prefix=${cargo_home}=/cargo"
cd "$build/wasm"
cargo build --release --locked --target wasm32-unknown-unknown --workspace
# qle_wasm: the library. qle_policy_wasm: the password floor and passphrase
# generator, which the website loads only in password mode.
for module in qle_wasm qle_policy_wasm; do
  wasm-bindgen --target web --no-typescript --out-dir "$out" \
    "target/wasm32-unknown-unknown/release/$module.wasm"
done
ls -l "$out"
