# Contributing

QLE is experimental. Review, criticism and attempts to break it are the most useful
contributions.

## Reporting problems

- **Security problems:** report privately; see [`SECURITY.md`](SECURITY.md).
- **Specification ambiguities:** anything in `docs/SPEC.md` that two careful readers
  could implement differently is a bug. Open an issue.
- **Everything else:** open an issue or a pull request.

## Before opening a pull request

Run the full check set from the repository root:

```bash
python3 reference/python/verify_vectors.py
```

```bash
cargo test --release --locked --manifest-path rust/Cargo.toml
```

```bash
cargo test --release --locked --no-default-features --manifest-path rust/Cargo.toml
```

```bash
cargo clippy --release --all-targets --manifest-path rust/Cargo.toml -- -D warnings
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
python3 reference/python/verify_nist.py
```

```bash
npm test
```

## Rules for changes

- A change to behaviour must change `docs/SPEC.md`, both implementations and the test
  vectors together.
- Do not add algorithm choices, options or modes. One suite is a design goal.
- Do not add a cryptographic primitive implemented in this repository. QLE only
  composes existing libraries.
- Update `docs/KNOWN-ISSUES.md` section 9 if a change alters what enforces a rule.
- A change to `rust/src/lib.rs`, `wasm/` or their lock files changes the website's
  WebAssembly file. Rebuild it with `wasm/build.sh` and commit `site/pkg`; CI fails if
  the committed file is not what the source builds.
- Code is contributed under Apache-2.0; specification and vector changes under CC0.
