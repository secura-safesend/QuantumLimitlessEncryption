# Contributing

QLE is experimental. Review, criticism and attempts to break it are the most useful
contributions.

## Reporting problems

- **Security problems:** report privately; see [`SECURITY.md`](SECURITY.md).
- **Specification ambiguities:** anything in `docs/SPEC.md` that two careful readers
  could implement differently is a bug. Open an issue.
- **Everything else:** open an issue or a pull request.

## Before opening a pull request

Run the full check set from the repository root. The Python packages are the exact,
hash-checked versions CI uses:

```bash
pip install --require-hashes -r reference/python/requirements.lock
```

```bash
python3 reference/python/verify_vectors.py
```

```bash
python3 reference/python/verify_nist.py
```

```bash
python3 reference/python/verify_frodokem_kat.py
```

```bash
cargo test --release --locked --manifest-path rust/Cargo.toml
```

```bash
cargo test --release --locked --no-default-features --manifest-path rust/Cargo.toml
```

```bash
cargo clippy --release --locked --all-targets --manifest-path rust/Cargo.toml -- -D warnings
```

```bash
cargo clippy --release --locked --all-targets --features ct-hooks --manifest-path rust/Cargo.toml -- -D warnings
```

```bash
cargo build --release --locked --manifest-path rust/Cargo.toml
```

```bash
python3 reference/python/interop_test.py rust/target/release/qle
```

```bash
python3 tests/e2e.py rust/target/release/qle
```

```bash
npm test
```

A change to code that handles secrets must also pass the constant-time checks, on x86-64
Linux with Valgrind ([`rust/ct/README.md`](rust/ct/README.md)):

```bash
sh rust/ct/run.sh && sh rust/ct/run.sh --pure && sh rust/ct/run.sh --baseline
```

A change to dependencies must pass `cargo audit` and `cargo deny` on every lock file
([`docs/VERIFY.md`](docs/VERIFY.md), section 8). CI runs all of these, and fuzzes weekly.

## Rules for changes

- A change to behaviour must change the specification, both implementations and the
  test vectors together. Version 1 (`docs/SPEC-V1.md`) is frozen: change it only to
  correct an error, never its format.
- Do not add algorithm choices, options or modes. Each format version has exactly one
  suite; a new suite needs a new format version.
- Do not add a cryptographic primitive implemented in this repository: QLE composes
  existing libraries. The one exception is the Python reference's FrodoKEM
  (`reference/python/frodokem.py`), written because no Python library offered it, used
  only by the reference and checked against the FrodoKEM team's known answers.
- Update `docs/KNOWN-ISSUES.md` section 9 if a change alters what enforces a rule.
- A change to the library (`rust/src/`), to `wasm/` or to their lock files changes the
  website's WebAssembly files, `site/pkg/qle_wasm*` and, through `rust/src/policy.rs`,
  `site/pkg/qle_policy_wasm*`. Rebuild them with `sh wasm/build.sh` and commit
  `site/pkg`; CI fails if the committed files are not what the source builds.
- Code is contributed under Apache-2.0; specification and vector changes under CC0.
