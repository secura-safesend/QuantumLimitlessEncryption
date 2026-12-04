# QLE — Quantum Limitless Encryption

> **Status: draft specification with two implementations. Experimental and unaudited.
> Do not use to protect real data yet.** Much of this project was written with AI
> assistance under human direction, and no independent expert has reviewed it.

QLE is an open, post-quantum encryption format for files and messages. It encrypts to
public keys or to a password, and the sender can sign. It uses **only NIST-standardised algorithms**; the way it
combines them is its own design, set out in a public specification that anyone can
implement and check.

It does not invent new ciphers, and it has no algorithm choices to get wrong.

| Layer | Choice | Standard |
|---|---|---|
| Key exchange | ML-KEM-1024 and ECDH P-384 | FIPS 203, SP 800-56A |
| Combining the two | HKDF-SHA-384 over both secrets and ciphertexts | QLE-specific; no published proof |
| Encryption | AES-256-GCM in 64 KiB chunks | FIPS 197, SP 800-38D |
| Key derivation and header MAC | HKDF / HMAC with SHA-384 | SP 800-56C, FIPS 198-1 |
| Password mode | PBKDF2-HMAC-SHA-512 | SP 800-132 |
| Sender signature (optional) | ML-DSA-87 over the header and content, then encrypted | FIPS 204; how it is bound to the file is QLE-specific |
| Optional | Pre-shared key mixed into key derivation | — |

ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512 are drawn from the NSA's CNSA 2.0 list. P-384 and
PBKDF2 are NIST-approved but not on that list. The composition is **not** a
NIST-approved scheme. QLE is **not** FIPS validated or compliant, and is **not** endorsed
by the NSA or any government body.

## Should you use this or age?

For real data today, use [age](https://age-encryption.org): it is mature, widely
reviewed, and since version 1.3 has its own post-quantum hybrid recipients. QLE's overall
structure follows age's.

QLE exists to explore a different set of choices in the open:

- the highest standard parameter sets throughout (ML-KEM-1024, P-384, AES-256, SHA-384),
  where age uses ML-KEM-768, X25519 and ChaCha20-Poly1305;
- an optional pre-shared key that keeps a file safe even if both public-key algorithms fail;
- a fixed-size binary header with no parsing options;
- sender signatures built into the format, bound to the exact file and its recipients,
  and encrypted so that only readers of the file learn who signed it;
- chunks processed in parallel, at about 3.5 GiB per second on a 4-core machine.

Whether those choices are worth a new format is an open question, and until QLE has
been independently reviewed the honest answer for production use is age.

## Verify it yourself

Two implementations must agree on 97 test-vector checks (69 files, 5 key derivations,
23 key-parsing cases), and each must read what the other writes. The libraries
underneath are also checked against NIST's own ML-KEM-1024 and ML-DSA-87 vectors:

```bash
pip install -r reference/python/requirements.txt
```

```bash
python3 reference/python/verify_vectors.py
```

```bash
python3 reference/python/verify_nist.py
```

```bash
cargo test --release --locked --manifest-path rust/Cargo.toml
```

```bash
cargo test --release --locked --no-default-features --manifest-path rust/Cargo.toml
```

The last command uses pure-Rust code for everything, so it shares no cryptographic code
with the Python side. More in [`docs/VERIFY.md`](docs/VERIFY.md), including what cannot
be verified yet.

## Try it

Build the command-line tool (needs Rust and a C compiler):

```bash
cargo build --release --locked --manifest-path rust/Cargo.toml
```

```bash
rust/target/release/qle keygen /tmp/qle-readme.key
```

This writes a secret key and prints the matching public key. Then:

```bash
rust/target/release/qle encrypt -r "$(rust/target/release/qle pub /tmp/qle-readme.key)" README.md /tmp/readme.qle
```

```bash
rust/target/release/qle decrypt -k /tmp/qle-readme.key /tmp/readme.qle /tmp/readme.copy
```

To sign what you send, add `--sign` with your own key file. The reader names the sender
they expect with `--from`:

```bash
rust/target/release/qle sigpub /tmp/qle-readme.key > /tmp/qle-readme.sig
```

```bash
rust/target/release/qle encrypt -r "$(rust/target/release/qle pub /tmp/qle-readme.key)" --sign /tmp/qle-readme.key README.md /tmp/readme-signed.qle
```

```bash
rust/target/release/qle decrypt -k /tmp/qle-readme.key --from /tmp/qle-readme.sig /tmp/readme-signed.qle /tmp/readme-signed.copy
```

Use `-p` for a password instead of keys. `rust/target/release/qle --help` lists every option.

To use the library from Rust, see the example at the top of `rust/src/lib.rs`. It is
not yet published to a package registry.

## Documents

| Document | What it is for |
|---|---|
| [`docs/SPEC.md`](docs/SPEC.md) | The exact format and key schedule |
| [`docs/IMPLEMENTING.md`](docs/IMPLEMENTING.md) | Step-by-step guide and checklist for your own implementation |
| [`docs/VERIFY.md`](docs/VERIFY.md) | How to check every claim from this repository |
| [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) | What QLE protects, against whom, and what it leaves to you |
| [`docs/KNOWN-ISSUES.md`](docs/KNOWN-ISSUES.md) | Known weaknesses of each building block, the rule for each, and what enforces it today |
| [`docs/DEPENDENCIES.md`](docs/DEPENDENCIES.md) | The cryptographic libraries each implementation relies on |
| [`CHANGELOG.md`](CHANGELOG.md) | What changed, and the stability policy |
| [`SECURITY.md`](SECURITY.md) | How to report a vulnerability |

## Repository layout

```
docs/               specification and guides
site/               the website (static; deployed with Netlify from netlify.toml)
netlify/            the one server function: the public record of solved challenge levels
wasm/               WebAssembly bindings for the website; wasm/build.sh rebuilds site/pkg
challenge/          generator for the public decryption challenge
reference/python/   readable reference implementation, vector and interop tests
rust/               Rust library and `qle` command-line tool (streaming, any file size)
vectors/            test files: 20 valid, 49 that must be rejected, plus manifest.json and NIST's vectors
```

## Website and challenge

`site/` is a static website with an in-browser demo (the Rust library compiled to
WebAssembly), a speed test, and a three-level decryption challenge. Levels 1 and 2 are
deliberately weakened and solvable; level 3 is QLE as specified. To preview locally:

```bash
python3 -m http.server --directory site 8000
```

The challenge answers and the level 3 secret key are not in this repository.

If anyone checks a correct level 3 flag on the site, the site records it and from then
on shows every visitor a notice that QLE was broken and that we lost. This is automatic:
a small server function (`netlify/functions/challenge.mjs`) stores the time of the first
solve in Netlify Blobs. A local preview has no such function, so it shows no record.
The function's logic is tested with `npm test`; it has not yet been exercised on a live
Netlify deployment.

Two things the site's operator must do to keep that record honest:

- **Before publishing the level 3 secret key**, add `"closed": true` to
  `site/challenge/challenge.json` and deploy. After that, correct flags are confirmed
  but no longer recorded. Otherwise anyone could decrypt level 3 with the published key
  and trigger the notice.
- **Turn off deploy previews for pull requests** in Netlify. The record is shared by
  every deploy of the site, and a preview runs the pull request's own code. The
  function refuses to write outside the production deploy, but a pull request could
  remove that check.

## What QLE does not do (version 1)

- An unsigned file proves nothing about who sent it. A signed file proves which key
  signed it; knowing whose key that is remains up to you.
- It does not hide file size or the number of recipients.
- It has no forward secrecy: a stolen secret key decrypts past files.
- It has not been audited or formally verified. Fuzzing has only had short runs.
- It cannot stop someone who can decrypt a file from making a changed copy. Only a
  signature, checked against a sender you name, tells you who wrote what you received.
- Password mode uses PBKDF2, which resists guessing less well than newer password hashes. Prefer keys.

## Roadmap

Sustained fuzzing and constant-time checks in CI, published packages, a formal analysis of the combiner,
and an external audit.

## Licence

Code is licensed under [Apache-2.0](LICENSE). The specification, guides and test
vectors (`docs/`, `vectors/`) are dedicated to the public domain under
[CC0 1.0](LICENSES/CC0-1.0.txt), so anyone may implement QLE freely. See [`NOTICE`](NOTICE).
