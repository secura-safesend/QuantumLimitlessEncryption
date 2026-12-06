# Fuzz targets

Coverage-guided fuzzing with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
(needs a nightly Rust toolchain). Every target covers both format versions.

| Target | What it checks |
|---|---|
| `decrypt` | Arbitrary bytes opened as a file never panic, hang or exhaust memory; streaming and all-or-nothing decryption agree on every input; a file that opens still opens with a sender named exactly when that key signed it |
| `keys` | Arbitrary bytes through every key parser; anything accepted encodes back to the same bytes and keeps its version |
| `tamper` | Any list of edits to a valid file (version 1 or 2, signed or not, empty or not) that changes it makes decryption fail |
| `roundtrip` | Arbitrary plaintext and options: the file has exactly the length the specification gives, decryption gives back exactly the plaintext and signer, and another recipient, a wrong pre-shared key, another sender or the signer's key of the other version fails. The input sets the plaintext's length directly, so every chunk boundary is reachable |

```bash
cargo install cargo-fuzz --locked --version 0.13.2
```

Seed the `decrypt` target with the test vectors of both versions (all but the three over
300 KB), then run it for five minutes. Each copy is named after its path, because the two
versions' vectors share 72 file names:

```bash
mkdir -p rust/fuzz/corpus/decrypt && find vectors -name '*.qle' -size -300k | while read -r f; do cp "$f" "rust/fuzz/corpus/decrypt/$(echo "$f" | tr / _)"; done
```

```bash
cd rust && cargo +nightly fuzz run decrypt -- -max_total_time=300 -max_len=300000
```

Password-mode files are parsed but never key-stretched here, because Argon2id (or
600,000 rounds of PBKDF2) per input would make fuzzing useless; that path is covered by
the test vectors and `rust/tests/robustness.rs`.

The other targets need no seed files. Give `tamper` and `roundtrip` `-len_control=0`:
libFuzzer otherwise starts with tiny inputs and lengthens them only as fast as it runs,
which for these slow targets means hardly at all (see Results):

```bash
cd rust && cargo +nightly fuzz run keys -- -max_total_time=300
```

```bash
cd rust && cargo +nightly fuzz run tamper -- -max_total_time=300 -len_control=0
```

```bash
cd rust && cargo +nightly fuzz run roundtrip -- -max_total_time=300 -len_control=0
```

Add `-fork=N` to run N fuzzing processes on N cores. A crash still stops the run, but in
that mode libFuzzer carries on past an input that hangs or runs out of memory; add
`-ignore_timeouts=0 -ignore_ooms=0 -timeout=120`, as CI does, to stop on those too.

## Speed

Every input to `decrypt`, `tamper` and `roundtrip` does real key-exchange work, and
cargo-fuzz builds with AddressSanitizer and coverage instrumentation, under which a
FrodoKEM operation takes about half a second instead of 9 ms. Measured on one core of
the 4-core development machine: a version 1 round trip takes about 60 ms, a version 2
round trip to one recipient about 0.7 s and to two recipients about 4 s. So these
targets manage one to four inputs a second, against hundreds for `keys`. A five-minute
run is a smoke test, not a fuzzing campaign. The scheduled CI workflow runs each target
for half an hour on four cores every week, and keeps no corpus between runs.

## Results

**First campaign, December 2026** (nightly Rust, cargo-fuzz 0.13.2, x86-64, one core
per target, no seed files except the test vectors for `decrypt`):

| Target | Time | Inputs run | Coverage (edges) | Corpus kept | Peak memory | Findings |
|---|---|---|---|---|---|---|
| `keys` | 20 min | 322,757 | 1,503 | 257 | 385 MB | none |
| `decrypt` | 40 min | 4,207 | 3,279 | 475 | 292 MB | none |
| `tamper` | 40 min | 8,700 | 5,351 | 603 | 204 MB | none |
| `roundtrip` | 40 min | 1,940 | 5,598 | 556 | 242 MB | none |

The logs showed that libFuzzer's length limit had grown only to 8 bytes for `tamper`
and 4 bytes for `roundtrip`: `tamper` had only ever made one edit at a time, and
`roundtrip` had never encrypted more than 3 bytes, so no chunk boundary was reached.
`decrypt` was not affected, because its seed files set the length. It did start from
fewer seeds than intended, 99 rather than 164: the seeding command given here at the time
copied both versions' vectors into one folder, where the 65 names they share overwrote
each other. The command above keeps every file. Three changes
followed: `-len_control=0` for these targets, here and in CI; `roundtrip` now takes the
plaintext's length from its input, and checks the file's exact length and a wrong
pre-shared key of the right length; and `decrypt` checks the expected sender exactly,
but only for files that open, which saves a decryption per key for every signed file
that does not.

**Second campaign, December 2026**, with those changes (two processes per target):

| Target | Time | Inputs run | Coverage (edges) | Corpus kept | Findings |
|---|---|---|---|---|---|
| `tamper` | 20 min | 8,475 | 5,419 | 301 | none |
| `roundtrip` | 20 min | 1,179 | 5,528 | 234 | none |

In half the time, `tamper` reached more edges and more distinct behaviours (10,506
features against 9,572) than in the first campaign. Of the inputs it kept, 270 make
more than one edit, up to 541. Of `roundtrip`'s, 82 encrypt more than 64 KiB, 40 more
than 128 KiB and two an exact multiple of 64 KiB, across 22 of the 64 combinations of
options. Its edge count is not comparable with the first campaign's, because the target
changed.
