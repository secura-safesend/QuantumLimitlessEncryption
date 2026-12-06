# Changelog

## Stability policy

QLE is at **draft 0.1**. Until a version is declared stable:

- the file format and key formats **may change without notice**, and files written by
  one draft may not be readable by the next;
- the Rust API may change in any release;
- nothing here should be used to protect real data.

Once the format is declared stable, any incompatible change will use a new magic value
(`QLE2`, ...) so that old and new files can never be confused.

## Unreleased (draft 0.1)

### Format
- First draft of the QLE1 format: ML-KEM-1024 and P-384 hybrid, AES-256-GCM chunks,
  HKDF/HMAC-SHA-384, PBKDF2-HMAC-SHA-512, optional pre-shared key.
- Pre-shared keys are exactly 32 bytes. Passwords are 1 to 128 bytes with no zero byte.
- Text key encodings must be canonical unpadded base64url.
- An invalid recipient stanza is skipped, not fatal.
- Optional sender signatures: ML-DSA-87 over the header MAC and a hash of the content,
  stored encrypted at the end of the file. Flag bit `0x02` marks a signed file. New
  `QLE1SIG_` text form for signing public keys. Unsigned files are unchanged, and files
  written before this change still decrypt.

- A pre-shared key of 32 zero bytes is refused: it behaved exactly like no key.
- Only space, tab, line feed and carriage return may surround a key's text form.
- Fingerprints are defined for encryption public keys as well as signing keys.

### Implementations
- Python reference implementation and test-vector generator.
- Rust library and `qle` command-line tool with streaming, multi-threaded chunk
  processing and an optional AWS-LC backend for bulk AES-GCM.
- WebAssembly bindings and demo website. The site is built to record solved challenge
  levels on the server and to announce a level 3 solve to every visitor automatically;
  this has been tested locally but not yet on a live deployment.
- `qle encrypt --sign`, `qle decrypt --from` and `qle sigpub`; `encrypt_signed` and
  `decrypt_verified` in the Rust library; `signer=` and `decrypt_verified` in Python.

### Reviewed against the December 2026 disclosures

An AI-assisted review, like the others in this file; not an independent expert review.

- Added [`docs/THREAT-REVIEW-2026-12.md`](docs/THREAT-REVIEW-2026-12.md): how QLE stands
  against the encryption news of 2025 and 2026, including the undisclosed classical
  weakness announced on 2 to 5 December 2026 and the AI-found quantum attack on
  structured lattices, with prioritised recommendations. No primitive QLE uses was found
  broken or weakened at its parameters; the main gap is unverified implementation
  assurance.
- The known-issues register records these events and the guidance that followed (new
  items 1.7, 1.8, 2.11, 3.5 and 8a.13; updates to 1.1, 2.1, 2.9, 3.2, 3.4, 4.5, 6.1,
  8.7, 8a.8, 8a.12, R-37 and sections 10 and 11).
- `docs/DEPENDENCIES.md`: the floor for `crypto-bigint` is 0.7.9, because 0.7.6 to
  0.7.8, the first releases with the RUSTSEC-2026-0387 fix, were yanked. The pinned
  0.7.11 was already correct.
- No change to the format, the code or the dependencies.

### Fixed after a pre-release audit

The reviews named in this file were AI-assisted reviews arranged by the authors. None
was an independent expert review.

- `qle decrypt` hung when its input was a named pipe, and could not try a second form
  of a password on input that can only be read once. The input is now read once.
- The challenge record: a mistyped `closed` value left recording switched on; older
  deploys could still write after the challenge was closed; a visitor checking an
  already-recorded flag was told they had just broken QLE. Only the site's published
  production deploy now writes, and every reply says whether it is recording.
- The challenge was regenerated with 256-bit flags. The earlier flags had 96 random
  bits, so the "QLE was broken" notice could in principle be triggered by searching for
  a flag instead of breaking the encryption.
- The website claimed that any change to a file makes decryption fail, without saying
  that this holds only against people who cannot decrypt it, and told readers to build
  the tool "for real use". Both are corrected.
- The website's WebAssembly file is now built reproducibly, and CI checks that the
  committed file is exactly what the source builds.
- Vector `bad-psk-wrong` used an all-zero key, so since the all-zero rule it no longer
  tested a wrong key. It now uses the right key with one bit flipped.
- The recipients file and the website still removed any Unicode whitespace around keys.
- The unit test for the 2^32 chunk limit could not fail on the reading side.
- Clearer messages for a lone `-`, a key file given to `-r`, a missing output
  directory and a password prompt without a terminal. The browser demo now requires a
  password of 12 characters, like the tool.

### Fixed after a second review, fuzzing and NIST vectors
- Documentation claimed that header integrity and signature stripping were prevented
  against everyone. They are prevented only against those who cannot decrypt the file;
  a recipient holds the file key and can always build a different file. The
  specification, threat model and register now say so, with test vectors.
- `qle` could not write to drives without hard links (FAT, exFAT, some phone and network
  storage), panicked when worker threads could not be started, could leave its
  temporary file behind after a panic, failed on very long output names, and could not
  open password files from other software whose password was not Unicode-normalised.
- Option parsing: `qle keygen --help` created a key file named `--help`; a missing
  option value silently swallowed the next option; repeated options were ignored.
- The Python reference accepted Unicode whitespace around keys, accepted two credentials
  at once, and treated an empty signer as "do not sign". Its vector checker trimmed key
  text itself, which hid the first of these.
- The challenge record could be set after the challenge key is published, could be
  written from preview deploys, and failed silently; see `netlify/lib/challenge-core.mjs`.
- Added NIST's ML-KEM-1024 and ML-DSA-87 vectors, three fuzz targets, and tests for the
  2^32 chunk limit.

### Fixed after internal review
- `qle` wrote decrypted output through a world-readable temporary file with a
  predictable name, left it behind if interrupted, and could overwrite a file created
  while it was running. The temporary file is now private, randomly named, removed on
  interruption, and never moved over an existing file.
- Key derivation used a variable-time big-integer library on secret data; it now uses a
  constant-time reduction.
- Upgraded the elliptic-curve libraries past a published timing advisory
  (RUSTSEC-2026-0387).
- Several secrets were not wiped from memory; wiping is now enabled in the ML-KEM and
  AES-GCM libraries and applied to shared secrets.
- The Python reference accepted malformed key text that the Rust library rejected.
- The `QLE_PASSWORD` environment variable was replaced by `--password-file`.
