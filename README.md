# QLE — Quantum Limitless Encryption

> **Status: draft specification with two implementations. Experimental and unaudited.
> Do not use to protect real data yet.** Almost all of the code, specification and
> tests were written by an AI assistant under human direction, and the reviews recorded
> in the changelog were done the same way. No independent expert has reviewed any of it.

QLE is an open, post-quantum encryption format for files and messages. It encrypts to
public keys or to a password, and the sender can sign. It uses only published,
well-studied algorithms; the way it combines them is its own design, set out in a public
specification that anyone can implement and check.

It does not invent new ciphers, and each format version has one fixed set of algorithms,
so there are no choices to get wrong. Version 2, the default, adds two algorithms that
are not on NIST's list where they buy something: FrodoKEM-1344, a key exchange that does
not rest on structured lattices, and the Argon2id password hash. Version 1 uses only
NIST-standardised algorithms and remains available for deployments that require that.

About the name: "Quantum Limitless" is a project name, not a technical claim. QLE runs
on ordinary computers and uses conventional cryptography chosen to resist attack by
quantum computers. Like every encryption system it has limits, and the specification
states them: about 192-bit classical security, files up to 256 TiB, at most 1024
recipients.

| Layer | Version 2 (default) | Version 1 | Standard |
|---|---|---|---|
| Key exchange | ML-KEM-1024, ECDH P-384 and FrodoKEM-1344 | ML-KEM-1024 and ECDH P-384 | FIPS 203, SP 800-56A; FrodoKEM: not NIST |
| Combining them | HKDF-SHA-384 over every secret and ciphertext | the same, over two | QLE-specific; argument in [`docs/COMBINER.md`](docs/COMBINER.md), no published proof |
| Encryption | AES-256-GCM in 64 KiB chunks | the same | FIPS 197, SP 800-38D |
| Key derivation and header MAC | HKDF / HMAC with SHA-384 | the same | SP 800-56C, FIPS 198-1 |
| Password mode | Argon2id | PBKDF2-HMAC-SHA-512 | RFC 9106; SP 800-132 |
| Sender signature (optional) | ML-DSA-87 and ECDSA P-384, both required | ML-DSA-87 | FIPS 204, FIPS 186-5; how it is bound to the file is QLE-specific |
| Optional | Pre-shared key mixed into key derivation | the same | — |

ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512 are drawn from the NSA's CNSA 2.0 list.
P-384 and PBKDF2 are NIST-approved but not on that list; FrodoKEM-1344 and Argon2id are
on neither. The composition is **not** a NIST-approved scheme. QLE is **not** FIPS
validated or compliant, and is **not** endorsed by the NSA or any government body.

## Should you use this or age?

For real data today, use [age](https://age-encryption.org): it is mature, widely
reviewed, and since version 1.3 has its own post-quantum hybrid recipients. QLE's overall
structure follows age's.

QLE exists to explore a different set of choices in the open:

- larger parameter sets (ML-KEM-1024, P-384, AES-256, SHA-384), where age uses
  ML-KEM-768, X25519 and ChaCha20-Poly1305;
- a third key-exchange component, FrodoKEM-1344, which rests on unstructured lattices,
  so that a break of structured lattices (ML-KEM) alone does not open a version 2 file;
- an optional pre-shared key (32 random bytes, kept secret) that keeps a file's content
  safe even if every public-key algorithm fails;
- a binary header made only of fixed-size fields, with no parsing options;
- sender signatures built into the format, bound to the exact file and its recipients,
  encrypted so that only readers of the file learn who signed it, and in version 2
  made with both a lattice and an elliptic-curve algorithm;
- chunks processed in parallel; measured speeds are in [`docs/VERIFY.md`](docs/VERIFY.md).

Whether those choices are worth a new format is an open question, and until QLE has
been independently reviewed the honest answer for production use is age.

## Verify it yourself

Two implementations must agree on 290 test-vector checks (113 for version 1 and 177 for
version 2: 187 files, 10 key derivations and 93 key-parsing cases), and each must read
what the other writes. The libraries underneath are also checked against NIST's own
ML-KEM-1024 and ML-DSA-87 vectors, the FrodoKEM team's known answers and 2,272 cases of
Project Wycheproof. You need Python 3.12 or later, Rust 1.89 or later, and a C compiler:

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
cargo test --release --locked --manifest-path rust/Cargo.toml
```

```bash
cargo test --release --locked --no-default-features --manifest-path rust/Cargo.toml
```

The last command uses pure-Rust code for everything, so it shares no cryptographic code
with the Python side. More in [`docs/VERIFY.md`](docs/VERIFY.md), including the
constant-time checks of the compiled code, fuzzing, and what cannot be verified yet;
[`docs/SECURITY-TOOLS.md`](docs/SECURITY-TOOLS.md) records the tools independent
reviewers use, what each found when run on QLE, and what is left to run.

## Try it

Build the command-line tool:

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

The tool never overwrites a file, so remove these before running the commands again
(the first one is a secret key):

```bash
rm /tmp/qle-readme.key /tmp/qle-readme.sig /tmp/readme.qle /tmp/readme.copy /tmp/readme-signed.qle /tmp/readme-signed.copy
```

Before you rely on a key someone sent you, compare its fingerprint with the one its
owner sees, in person or by phone: `qle fingerprint` prints it for a key or a file of
keys, and `qle pub` and `qle sigpub` print the owner's. Use `-p` for a password instead
of keys; `qle passphrase` makes a strong one, and a weak new password is refused. To
move a version 1 file to version 2, use `qle reencrypt`
([`docs/MIGRATION.md`](docs/MIGRATION.md)).
`rust/target/release/qle --help` lists every option.

To use the library from Rust, see the example at the top of `rust/src/lib.rs`. It is
not yet published to a package registry, and Cargo cannot fetch this repository as a
git dependency because it uses git's SHA-256 object format: clone it and use a `path`
dependency.

## Documents

| Document | What it is for |
|---|---|
| [`docs/SPEC.md`](docs/SPEC.md) | The exact format and key schedule of version 2 |
| [`docs/SPEC-V1.md`](docs/SPEC-V1.md) | Version 1, frozen |
| [`docs/COMBINER.md`](docs/COMBINER.md) | The argument for combining the key exchanges this way, and what it does not establish |
| [`docs/MIGRATION.md`](docs/MIGRATION.md) | Moving from version 1 to version 2 |
| [`docs/IMPLEMENTING.md`](docs/IMPLEMENTING.md) | Step-by-step guide and checklist for your own implementation |
| [`docs/VERIFY.md`](docs/VERIFY.md) | How to check every claim from this repository |
| [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) | What QLE protects, against whom, and what it leaves to you |
| [`docs/KNOWN-ISSUES.md`](docs/KNOWN-ISSUES.md) | Known weaknesses of each building block, the rule for each, and what enforces it today |
| [`docs/THREAT-REVIEW-2026-12.md`](docs/THREAT-REVIEW-2026-12.md) | How QLE stands against the encryption news of 2025 and 2026, including the December 2026 disclosures, and what to do next |
| [`docs/DEPENDENCIES.md`](docs/DEPENDENCIES.md) | The cryptographic libraries each implementation relies on |
| [`docs/AUDIT-SCOPE.md`](docs/AUDIT-SCOPE.md) | The scope and briefing for an external audit |
| [`docs/SECURITY-TOOLS.md`](docs/SECURITY-TOOLS.md) | The tools independent reviewers use, which were run on QLE, what they found, and how to repeat them |
| [`docs/ADVISORY-P384.md`](docs/ADVISORY-P384.md) | An advisory written in advance, for the case where P-384 is broken |
| [`rust/ct/README.md`](rust/ct/README.md), [`rust/fuzz/README.md`](rust/fuzz/README.md) | The constant-time checks and the fuzz targets |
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
rust/               Rust library and `qle` command-line tool (streaming; files up to 256 TiB)
rust/fuzz/          coverage-guided fuzz targets
rust/ct/            constant-time checks under Valgrind
tests/              end-to-end tests of the tool and tests of the server function
vectors/            version 1 test files (25 valid, 56 that must be rejected) and manifest.json;
                    vectors/v2/ the same for version 2 (24 and 82); NIST's, the FrodoKEM
                    team's and Project Wycheproof's vectors
```

## Website and challenge

`site/` is a static website with an in-browser demo (the Rust library compiled to
WebAssembly), a speed test, and a three-level decryption challenge. Levels 1 and 2 are
deliberately weakened and solvable; level 3 is QLE format version 1 as specified. To preview locally:

```bash
python3 -m http.server --directory site 8000
```

An unsolved challenge does not show that an encryption system is secure. It is here to
show how encryption fails in practice, and to make one promise checkable: if level 3
falls, the site says so.

The challenge answers and the level 3 secret key are not in this repository. The
challenge files were made with `challenge/make_challenge.py` in the environment where
the code was written, and the answers were then handed to the project owner. Whoever
runs that script has seen the level 3 key; for a challenge whose key has only ever
existed on a machine you control, run it yourself and commit its output.

If anyone checks a correct level 3 flag on the site, the site records it and from then
on shows every visitor a notice that QLE was broken and that we lost. This is automatic:
a small server function (`netlify/functions/challenge.mjs`) stores the time of the first
solve in Netlify Blobs. A local preview has no such function, so it shows no record.
The function's logic is tested with `npm test`; it has not yet been exercised on a live
Netlify deployment.

What the site's operator must do to keep that record honest:

- **After the first deploy**, open `/api/challenge` on the live site. It must answer
  with `"recording": true`. The function records a solve only when Netlify tells it
  that it is the site's published production deploy; if the answer is `false`, no
  solve would be recorded.
- **Before publishing the level 3 secret key**, add `"closed": true` to
  `site/challenge/challenge.json`, deploy, and check that `/api/challenge` now says
  `"closed": true`. After that, correct flags are confirmed but no longer recorded.
  Otherwise anyone could decrypt level 3 with the published key and trigger the
  notice. Older deploys stay reachable at their own addresses, but they are no longer
  the published deploy, so they cannot record either. That check also writes the
  closure into the record, so that a deploy from before it still counts the challenge
  as closed if production is ever rolled back to it. Deploys whose function predates
  that rule (draft 0.2) do not read it: after closing, never roll back to one of them.
- **Turn off deploy previews for pull requests** in Netlify. The record is shared by
  every deploy of the site, and a preview runs the pull request's own code. The
  function refuses to write outside the published production deploy, but a pull
  request could remove that check.

## What QLE does not do

- An unsigned file proves nothing about who sent it. A signed file proves which key
  signed it; knowing whose key that is remains up to you.
- It does not hide file size or the number of recipients.
- It has no forward secrecy: a stolen secret key decrypts past files.
- It has not been audited or formally verified. Its constant-time checks cover x86-64
  only, and fuzzing runs weekly rather than continuously.
- It cannot stop someone who can decrypt a file from making a changed copy. Only a
  signature, checked against a sender you name, tells you who wrote what you received.
- No password hash can save a weak password. Version 2 uses Argon2id; version 1 uses
  PBKDF2, which resists guessing far less well. Prefer keys.

## Roadmap

Continuous fuzzing with a kept corpus, constant-time checks on aarch64 and WebAssembly
and a statistical timing test, published packages, an independent review of the
combiner argument, and an external audit ([`docs/AUDIT-SCOPE.md`](docs/AUDIT-SCOPE.md)).

## Licence

Code, including the website, is licensed under [Apache-2.0](LICENSE). The
specification, guides and QLE's own test vectors (`docs/`, and `vectors/` except the
three third-party sets below) are dedicated to the public domain under
[CC0 1.0](LICENSES/CC0-1.0.txt), so anyone may implement QLE freely.
`vectors/nist-acvp.json` is NIST's work, redistributed under NIST's own terms;
`vectors/frodokem-kat.json` comes from the FrodoKEM team's reference implementation
(MIT licence); `vectors/wycheproof/` holds extracts of Project Wycheproof (Apache-2.0).
See [`NOTICE`](NOTICE).
