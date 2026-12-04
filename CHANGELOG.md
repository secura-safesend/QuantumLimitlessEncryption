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
- WebAssembly bindings and demo website. The site records solved challenge levels on
  the server and automatically announces a level 3 solve to every visitor.
- `qle encrypt --sign`, `qle decrypt --from` and `qle sigpub`; `encrypt_signed` and
  `decrypt_verified` in the Rust library; `signer=` and `decrypt_verified` in Python.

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
