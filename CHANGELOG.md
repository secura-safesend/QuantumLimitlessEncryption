# Changelog

## Stability policy

QLE is at **draft 0.2**. Until a version is declared stable:

- the file format and key formats **may change without notice**, and files written by
  one draft may not be readable by the next;
- the Rust API may change in any release;
- nothing here should be used to protect real data.

Every incompatible change to the file format uses a new magic value (`QLE2` for format
version 2, `QLE3` for the next), so that files of different versions can never be
confused. Once a format version is declared stable, it will not change. So far nothing
has been dropped: draft 0.2 reads every file that draft 0.1 wrote, and no end date has
been set for reading version 1 ([`docs/MIGRATION.md`](docs/MIGRATION.md)).

## Draft 0.2 (unreleased)

The tools write format version 2 by default and still read version 1, which is frozen.
Most of this release acts on the December 2026 review
([`docs/THREAT-REVIEW-2026-12.md`](docs/THREAT-REVIEW-2026-12.md)); its status note says
which recommendations are done. Like everything in this file, the work was AI-assisted
and has not been reviewed independently.

### Format version 2 (`QLE2`, [`docs/SPEC.md`](docs/SPEC.md))
- Key exchange adds FrodoKEM-1344-SHAKE, which rests on unstructured lattices, as a
  third component: a file stays confidential unless P-384, ML-KEM-1024 and
  FrodoKEM-1344 all fail (R-46). A public key is 23,185 bytes and each recipient adds
  23,409 bytes to a file.
- Password files use Argon2id (256 to 2048 MiB, 1 to 4 passes; the tool's default is
  1024 MiB and 3 passes) instead of PBKDF2.
- Signatures are composite: ML-DSA-87 and ECDSA P-384 sign one message that names the
  composite, and both must verify (R-47). Writers verify each new signature before
  writing it (R-48).
- One secret key serves both versions; `qle pub` and `qle sigpub` take `--format 1|2`.
- Version 1 ([`docs/SPEC-V1.md`](docs/SPEC-V1.md)) is unchanged for writers; its readers
  gain the rule below. It is still written with `--format 1`, for deployments that
  must use only NIST-approved algorithms.
- Readers of both versions refuse a file whose stanzas, once unwrapped, give different
  file keys, before computing any header MAC (section 8, step 3 of each
  specification). A crafted version 2 file of 1024 stanzas, each wrapping a different
  key for the reader, cost 1024 MACs over its 24 MB header: 67 seconds in the tool.
  It is now refused in about 6, the cost of trying each stanza. No file a writer makes
  is affected.
- Specification clarifications: ECDSA hashes the signed message once; point
  coordinates must be below the field prime; there is no `QLE2SEC_` form; which
  generators may supply randomness; the order of the shared secrets in the combiner
  and why; the `signing_public_keys` field of the version 2 vector manifest.

### Library and command-line tool
- `decrypt` is all-or-nothing: it returns plaintext only after every chunk and any
  signature have been checked. `decrypt_streaming` writes as it goes, for callers that
  can discard its output.
- Signing reports failure instead of panicking (ml-dsa's fallible `sign_randomized`),
  as does the file-key wrap; Argon2id memory is reserved fallibly and wiped after use.
- Recipients of mixed versions are refused, as are version 1 keys without
  `--format 1`, rather than silently changing the file's version.
- New passwords need at least 12 characters and 10^12 guesses by zxcvbn's estimate, in
  the tool and on the website. `qle passphrase` draws 5 to 12 words (default 6, about
  77 bits) from the EFF Large Wordlist.
- `qle reencrypt` moves a file to version 2 without a plaintext copy on disk, and
  writes nothing if the source fails to verify ([`docs/MIGRATION.md`](docs/MIGRATION.md)).
  It says when a signature or a pre-shared key is not carried over, and when `--sign`
  replaces the original signer.
- `qle fingerprint` prints the fingerprint of a key received from someone else, or of
  each key in a file, so that it can be compared with its owner's. Given a secret key,
  it refuses without echoing it.
- On Linux, output is an unnamed `O_TMPFILE` file linked into place only on success,
  so nothing is left behind even after SIGKILL.
- A secret key's text form reaches only the constant-time base64 decoder (`base64ct`
  replaces `base64`), and the library marks the secret-derived values that are public
  by design for the constant-time harness (feature `ct-hooks`, off by default). P-384
  public keys, each file's ephemeral key among them, are encoded from their
  coordinates, because `sec1`'s encoder branched on a tag byte derived from the secret.
- The pure-Rust build compiles without warnings for Windows, which remains untested and
  unsupported (register 8.15).
- File keys are kept in their own heap allocations, so moving one moves a pointer and
  leaves no copy of the key in freed memory (register 8.11).
- From an audit of this release's own work, the tool:
  - never repeats a secret key, seed or password given where a file name belongs, in
    any message; reads files given to options (`--key`, `--password-file`, `--psk`,
    `-R`, `-f`) with a size limit; shows file names with control characters escaped;
    and refuses an argument that is not UTF-8 with a message instead of a panic;
  - turns off core dumps, and on Linux makes itself non-dumpable, so that a crash
    writes no key or plaintext to disk;
  - cleans up on Ctrl-\ (SIGQUIT) as on Ctrl-C, and after Ctrl-C at a password
    prompt restores the terminal's echo and exits with code 130;
  - writes the key file of `qle keygen` whole or not at all, like every other output;
  - where the file system has no hard links, puts the output in place with
    `renameat2(RENAME_NOREPLACE)` on Linux, and elsewhere by first claiming the name
    with an empty file, which an interrupt now removes;
  - in `qle reencrypt`, reports the encrypting side's error instead of a broken pipe,
    and says in every case what became of the input's signature;
  - where output goes through a named temporary file (every system but Linux, and
    Linux file systems without `O_TMPFILE`), no longer leaves that file behind when an
    interrupt arrives just as it is created. The interrupt handler runs on its own
    thread while the program runs on, and could look for the file before it existed;
    it now holds the lock under which the file is created and recorded until the
    process ends. Found from an intermittent failure of the end-to-end tests on macOS.
    With the race widened by fault injection (`tests/interrupt_race`), 200 interrupted
    runs left 17 and 47 files behind before the fix, and none after.
- The password floor also refuses control characters, a tab among them; U+FFFD, the
  mark of a password the terminal could not encode; and passwords of fewer than 20
  characters that are mostly outside ASCII, since zxcvbn's word lists are English
  only and it counts an unknown character as 10 guesses. A password is also scored
  with every separator that occurs more than once removed, and the lower score
  counts, so `1 2 3 4 5 6 7 8` and `c0rr3ct-h0rs3-b4tt3ry` are refused. None of
  20,000 generated five-word passphrases is refused.

### Assurance
- Constant-time checks of the compiled code: a Valgrind harness ([`rust/ct`](rust/ct))
  runs key generation, encryption and decryption in every mode of both versions,
  signing, and each primitive alone, with every random byte the library draws marked
  secret, in the default and the pure-Rust builds, with three controls, and is a CI
  gate. It found no leak of a key, password or
  plaintext; 29 reports in third-party code are accepted with their reasons. The
  compiled cryptographic code contains no hardware division (the cause of KyberSlash).
- Project Wycheproof's test vectors (2,272 cases for AES-256-GCM, HMAC and HKDF with
  SHA-384, PBKDF2, P-384 ECDH and ECDSA, ML-KEM-1024 and ML-DSA-87) run against the
  crates QLE uses, called as QLE calls them (`rust/tests/wycheproof.rs`).
- FrodoKEM known-answer tests from the FrodoKEM team's reference implementation run in
  both implementations.
- Fuzzing: four targets covering both versions; two campaigns before this release, the
  first of which showed that libFuzzer had kept two targets to inputs of a few bytes,
  since fixed ([`rust/fuzz/README.md`](rust/fuzz/README.md)); and a weekly CI run of 30
  minutes per target on four cores.
- CI also runs weekly and on demand; tests Linux aarch64 and macOS on Apple silicon
  besides Linux x86-64; installs the Python dependencies from a hash-checked lock file
  (`cryptography` 51.0.1, with OpenSSL 4.1.1); and checks dependencies with `cargo
  audit`, `cargo deny` ([`deny.toml`](deny.toml)) and `osv-scanner`, which also sees
  advisories published only in GitHub's database.
- End-to-end tests: 18 scenarios. New: Ctrl-C at a typed-password prompt, and a
  secret key, seed or password given in place of a file name in each command, which
  must never be repeated. The interrupt test adds SIGQUIT and a later signal, and
  checks that any output left is whole. Two tests that could fail by chance were
  fixed: one could type before the prompt had turned echo off, and one split
  passphrases on dashes, which some words contain.
- Test vectors: 290 checks, up from 261, each new file that must be rejected shown to be
  otherwise consistent by opening it with only the rule under test switched off. In both
  versions: stanzas that wrap different file keys (refused) and the reader listed twice
  (accepted); a file whose key is wrapped under the empty password (refused); ephemeral
  keys with a coordinate written as itself plus p (refused); and P-384 points with x = 0
  and with y = 1, valid, beside the same points with a coordinate not reduced. Version 1:
  the PBKDF2 bounds with a correct header MAC (599,999 and 10,000,001 iterations refused,
  10,000,000 accepted), the default count, a one-byte password and 1024 recipients.
  Version 2: Argon2id with 4 passes and with 300 MiB, and `bad-frodo-c2`, which a
  FrodoKEM decapsulation that compared only B′ with its re-encryption would accept.
- Corrected vectors: version 1's `bad-magic` and `bad-mode` now have a correct header MAC,
  so only the magic and the mode can reject them, and two version 1 key texts were
  refused for the wrong reason (a changed prefix; a length no base64 text can have).
  The notes of the signature vectors that are refused before any signature is checked
  say what refuses them, and those of `bad-frodo-ciphertext` and `bad-frodo-salt` say
  what they test. New additive generators (`gen_added_vectors_v2.py`, and an extended
  `gen_added_vectors.py`) replace only their own cases.
- The checks of the checks: both vector checkers fail if a manifest gives a different
  number of checks or leaves out a file; the FrodoKEM known-answer check also changes c2
  and the salt, so it catches a decapsulation that compares only B′ (it did not before);
  the NIST check fixes its count; and the interop test, now 133 checks, uses explicit
  checks rather than `assert`, which `python -O` removes, and adds each side's default
  password stretching.
- Mutation testing (`cargo-mutants` 27.1.0) of the signature and key-wrap code: of 95
  mutants, 64 were caught by the tests, 30 did not compile, and one survived, a
  length check in signature verification, now caught by a new unit test. A second run
  on the final code, adding the decryption function: of 133 mutants, 107 were caught
  (2 of them by timing out), 25 did not compile, and the one survivor cannot change
  behaviour (`^` for `|` between two different flag bits).
- The constant-time harness has 25 checks. The new one, `decrypt-listed-twice`, opens a
  file that lists its reader twice: the comparison of the file keys a reader's stanzas
  give runs only when more than one stanza opens, so no other check reached it. As a
  control, that comparison was replaced once by one that stops at the first differing
  byte, and the check reported it.
- The tools independent reviewers use were run, and are recorded with their versions,
  results and commands in [`docs/SECURITY-TOOLS.md`](docs/SECURITY-TOOLS.md):
  coverage (93.7% of lines, counting the end-to-end and interop runs), mutation testing,
  Miri, cargo-audit, cargo-deny, osv-scanner, pip-audit, npm audit, actionlint, zizmor,
  semgrep, gitleaks, bandit, ruff, ShellCheck, and Clippy with nine extra lints. No
  dependency has a known vulnerability, and nothing secret is in the history. As a result,
  `tests/e2e.py` and `challenge/make_challenge.py` refuse to run under `python -O`, which
  strips out the `assert` statements most of their checks rely on, and the FrodoKEM
  known-answer check's copy of NIST's random generator runs AES in counter mode rather
  than ECB, with the same output, which clears the one alert from GitHub's CodeQL that
  was not a test password. CodeQL now analyses the Rust as well; its 18 alerts there
  were fixed test values, a counter nonce and a buffer filled with random bytes on the next
  line, none of them a fault. The code at each was rewritten so that CodeQL no longer
  reports it, without changing any file QLE writes
  ([`docs/SECURITY-TOOLS.md`](docs/SECURITY-TOOLS.md), section 2.5). Left for the
  repository's owner: pinning four GitHub Actions to commit SHAs.
- New documents: the combiner's security argument
  ([`docs/COMBINER.md`](docs/COMBINER.md)), the migration plan
  ([`docs/MIGRATION.md`](docs/MIGRATION.md)), an advisory written in advance for the
  case where P-384 is broken ([`docs/ADVISORY-P384.md`](docs/ADVISORY-P384.md)), and
  the scope for an external audit ([`docs/AUDIT-SCOPE.md`](docs/AUDIT-SCOPE.md)).
- The register covers version 2: new sections 3a (FrodoKEM) and 6a (Argon2id), rules
  R-46 to R-48, and updated statuses for R-03, R-05, R-19a, R-30, R-31 and R-37.

## Draft 0.1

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
