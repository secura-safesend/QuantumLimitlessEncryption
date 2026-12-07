# Review tools: what was run, what it found, what is left

Independent reviewers of encryption software use much the same set of tools. This
document lists them, says which were run against QLE on 6 December 2026, with versions,
results and what was done about each finding, and gives the commands to repeat every run.

**This is not an independent review.** The tools were run, and their findings sorted, by
the same AI-assisted process that wrote the code. A tool that reports nothing has only
found nothing it was built to find. An external audit is still needed:
[`AUDIT-SCOPE.md`](AUDIT-SCOPE.md) sets out its scope.

Unless stated otherwise, the runs were against commit `5b89d24`. The changes made
after those runs are listed in section 3: a fix for a race in the tool's handling of
interrupts, a new constant-time check, a guard in two Python scripts and one character
written as an escape. The Rust tests, the constant-time harness, mutation testing, the
Python checks and the end-to-end and interop tests were run again on the tree with those
changes.

## 1. What reviewers use, and what was run

| Kind of check | Tools reviewers use | Run here? |
|---|---|---|
| Known answers and edge cases for each primitive | Project Wycheproof, NIST ACVP vectors, the FrodoKEM team's known answers | Yes, in CI: 2,272 Wycheproof cases, 120 NIST checks in Rust and 85 in Python, 10 FrodoKEM cases in both |
| Two implementations checked against each other | Shared test vectors; differential testing | Yes, in CI: 290 vector checks run by both implementations; 133 interop checks between the `qle` tool and the Python reference |
| Constant time, by tracking secrets through the compiled code | ctgrind (Valgrind's Memcheck with secrets marked), TIMECOP, BINSEC/Rel, cargo-checkct | ctgrind's method, in CI (`rust/ct`). The others were not run |
| Constant time, by measuring | dudect, dudect-bencher | No |
| Fuzzing | cargo-fuzz (libFuzzer); OSS-Fuzz or ClusterFuzzLite for continuous runs | cargo-fuzz, 4 targets, weekly in CI. No continuous service |
| Undefined behaviour | Miri | Yes, on 4 of the library's unit tests |
| How much the tests check | cargo-llvm-cov (coverage), cargo-mutants (mutation testing) | Yes |
| Proofs | Kani (model checking of Rust), hax with F\* (as for libcrux), Tamarin and ProVerif (protocols), CryptoVerif and EasyCrypt (computational proofs) | No |
| Known vulnerabilities in dependencies | cargo-audit, cargo-deny, osv-scanner, pip-audit, npm audit; cargo-vet for audited supply chains | All but cargo-vet, in CI |
| Static analysis | Clippy with extra lints, semgrep, CodeQL, bandit and ruff (Python) | Clippy, semgrep, bandit and ruff. CodeQL runs on the repository through GitHub, on the Rust too since 6 December; its alerts are sorted in section 2.5 |
| CI and supply chain | zizmor, actionlint, OpenSSF Scorecard | zizmor and actionlint. Scorecard is for the owner to run (section 4) |
| Secrets committed by mistake | gitleaks | Yes, over the whole history |
| Shell scripts | ShellCheck | Yes |
| The tool's file handling under faults | Fault injection | Yes: checks written for the audit (section 2.6), and a stress test of interrupts (section 2.7) |

## 2. Results

### 2.1 Known answers, vectors and the two implementations

All passed. The Python checks used Python 3.13.18 with the locked `cryptography` 51.0.1;
the Rust tests used rustc 1.97.0, in the default build and in the pure-Rust build
(`--no-default-features`), which shares no cryptographic code with the Python side.

| Check | Result |
|---|---|
| `reference/python/verify_vectors.py` | 290 of 290 (113 for version 1, 177 for version 2) |
| `reference/python/verify_nist.py` | 85 of 85 |
| `reference/python/verify_frodokem_kat.py` | 10 of 10 |
| `cargo test --release`, both builds | every test passes: 5 unit tests in the library and 9 in the tool; `vectors` (the 290 checks), `nist` (120), `frodokem_kat`, `wycheproof` (2,272 cases), `robustness` (10 tests) and the doc test |
| `reference/python/interop_test.py` | 133 of 133, also under `python -O` |
| `tests/e2e.py` | 18 of 18 scenarios |

### 2.2 Constant time

The harness in [`rust/ct`](../rust/ct) runs QLE's own code and each primitive under
Valgrind's Memcheck with every secret marked, including every random byte the library
draws, and reports any branch or memory address that depends on one
([`rust/ct/README.md`](../rust/ct/README.md) explains the method, its controls and the 29
reports accepted in third-party code).

On the final tree, with rustc 1.97.0 and Valgrind 3.22.0: all 25 checks pass in the
default build and in the pure-Rust build; the canary, a planted leak, is reported in
both, as it must be; and the baseline, with nothing marked secret and no suppressions,
is clean. Each run took 80 to 95 seconds.

The 25th check, `decrypt-listed-twice`, is new. Commit `2c85c41` made a reader compare
the file keys its stanzas give before computing the header MAC, and no check reached that
comparison, because every other check's file lists its reader once. The new check opens
a file that lists its reader twice. As a control, the comparison was replaced once by
one that stops at the first differing byte, and the check reported it, at
`src/lib.rs` line 528.

### 2.3 Fuzzing and undefined behaviour

- **cargo-fuzz** 0.13.2 with nightly Rust, four targets (`decrypt`, `keys`, `tamper`,
  `roundtrip`): nothing found. [`rust/fuzz/README.md`](../rust/fuzz/README.md) records the
  campaigns, including the first one's finding that two targets were stuck on inputs of
  a few bytes, since fixed. CI runs each target for 30 minutes every week.
- **Miri**, nightly 1.102.0 (`522d96a57`, 5 December 2026): the 4 library unit tests that
  do no cryptography (`par_map_keeps_order`, `secret_buffer_grows_and_keeps_everything`,
  `chunk_count_limit`, `holdback_keeps_exactly_the_tail`) passed in 23 minutes, with no
  undefined behaviour reported. QLE's own crates forbid `unsafe`, so Miri is aimed at the
  dependencies' `unsafe` code; tests that run the real primitives were not attempted,
  as Miri interprets them far too slowly.

### 2.4 How much the tests check

**Coverage**, cargo-llvm-cov 0.9.4, release build, the Rust tests together with the
end-to-end and interop runs: 93.73% of lines (130 of 2,073 missed), 92.43% of regions and
90.38% of functions.

| File | Lines covered |
|---|---|
| `ct.rs`, `policy.rs` | 100% |
| `payload.rs` | 98.44% |
| `wrap.rs` | 98.20% |
| `sign.rs` | 97.14% |
| `keys.rs` | 96.53% |
| `util.rs` | 93.51% |
| `lib.rs` | 91.46% |
| `main.rs` (the `qle` tool) | 91.29% |

**Mutation testing**, cargo-mutants 27.1.0. Each mutant is a small change to the code,
such as `<` for `<=` or a deleted `!`; a mutant that every test still passes points at
behaviour no test checks.

On the final library code: the signature code (`sign.rs`), the key wrap (`wrap.rs`) and
the decryption function (`decrypt_streaming` in `lib.rs`, which reads the header, checks
the recipient count and the password parameters, compares the stanzas' file keys, and
checks the header MAC and the signature). 133 mutants, run two at a time against the
library's unit tests and the `vectors` and `robustness` tests, in 55 minutes:

| Code | Mutants | Caught | Caught by timing out | Did not compile | Survived |
|---|---|---|---|---|---|
| `sign.rs` | 20 | 19 | 0 | 1 | 0 |
| `wrap.rs` | 63 | 40 | 0 | 23 | 0 |
| `decrypt_streaming` | 50 | 46 | 2 | 1 | 1 |

The survivor turns `FLAG_PSK | FLAG_SIGNED` into `FLAG_PSK ^ FLAG_SIGNED` (`src/lib.rs`
line 470). The flags are 0x01 and 0x02, so both give 0x03, and no test can tell them
apart. The two that timed out switch off the check of the password parameters (line
508): random inputs of the robustness tests with hostile parameters then ran their full
password stretching, and the tests did not finish within the 324-second limit (one of the
two also failed a test outright). The three mutants of the new comparison
of the stanzas' file keys (lines 528 and 529) are caught: by the vectors whose stanzas
disagree, by the robustness test with the most recipients, and, for the one that refuses
every file, by most of the tests.

An earlier run on `sign.rs` and `wrap.rs`, before commit `2c85c41`, left one survivor:
`replace || with && in verify` at `src/sign.rs` line 74, a length check in signature
verification that no test reached. The unit test `wrong_lengths_are_refused`, added in
that commit, catches it, as the final run confirms.

### 2.5 Dependencies, CI, secrets and static analysis

| Tool | Version | What it covered | Result |
|---|---|---|---|
| cargo-audit | 0.23.0 (1,617 RustSec advisories) | the four Rust lock files: `rust` (140 crates), `wasm` (122), `rust/fuzz` (139), `rust/ct` (139) | no known vulnerability |
| cargo-deny | 0.22.3 | the same four trees, with [`deny.toml`](../deny.toml) | advisories, bans, licences and sources all pass |
| osv-scanner | 2.7.1 | the four Rust lock files, `reference/python/requirements.lock` and `package-lock.json` (59 packages) | no issues |
| pip-audit | 2.10.1 | `reference/python/requirements.lock` | no known vulnerability |
| npm audit | npm 10.9.9 | the server function's production dependencies | 0 vulnerabilities |
| actionlint | 1.7.12 | `.github/workflows/` | no findings |
| ShellCheck | 0.11.0 | `rust/ct/run.sh`, `wasm/build.sh` | no findings |
| zizmor | 1.33.1, offline | `.github/workflows/verify.yml` | 4 high: the actions pinned by tag, not by commit (below) |
| semgrep | 1.188.0 | 278 rules from `p/rust`, `p/python`, `p/javascript`, `p/github-actions` and `p/secrets`, over 289 files | 10 findings (below) |
| gitleaks | 8.30.1 | every commit (24, 11.7 MB) | 109 findings, all test data or published values (below) |
| bandit | 1.9.4 | `reference/python`, `tests`, `challenge` | 162 findings, 161 low and 1 medium (below) |
| ruff | 0.16.9 | the same | 242 findings with the security, bug and pylint rules (below) |
| Clippy | 0.1.97 | the library and the tool, with nine extra lints | 165 warnings (below) |
| CodeQL | GitHub's default setup, default queries | the workflows, the JavaScript, the Python, the C test shim and the Rust, weekly and on every push to main | 22 alerts, none a fault: all cleared by changes to the code (below) |
| Dependabot alerts | GitHub | the dependencies GitHub's dependency graph finds in the repository | none, open or closed |

**zizmor.** The first run, before commit `8ac3404`, reported 11 findings; 7 were fixed
there (6 `anonymous-definition`, 1 `concurrency-limits`). The 4 left are real: the
workflow uses `actions/setup-python@v5` (lines 40 and 73) and
`actions/upload-artifact@v4` (lines 141 and 274) by tag, and whoever controls a tag can
move it. Pinning each to a full commit SHA needs the SHA read from that action's own
repository, which this review could not reach; it is left to the owner (section 4).

**semgrep.** 10 findings:

- 4 mutable action tags: the same as zizmor's.
- `gha-curl-pipe-shell`, `verify.yml` line 79: where a runner has no Rust, CI pipes the
  rustup installer from `sh.rustup.rs` into `sh`, over HTTPS with TLS 1.2 or later. Real,
  and minor: GitHub's runners already have rustup, so the line normally does not run.
  A pinned, hash-checked `rustup-init` would remove it (section 4).
- `dangerous-subprocess-use-tainted-env-args`, `interop_test.py` line 45: the test runs the
  binary whose path it is given on its command line. That is its purpose.
- `unsafe-usage`, `rust/ct/src/main.rs` line 70: the harness's own `getrandom` backend,
  which marks each random byte secret. The harness is a test program; the library and the
  tool forbid `unsafe`.
- `args`, `rust/ct/src/main.rs` line 363, and `args-os`, `rust/src/main.rs` line 89: the
  rules warn that a program's own name in its arguments can be anything. Neither program
  uses it.
- `temp-dir`, `rust/src/main.rs` line 1227: in the unit tests only.

**gitleaks.** All 109 are its `generic-api-key` rule matching hexadecimal test data: 93 in
the Wycheproof files (39 in `aes_gcm`, 33 in `hmac_sha384`, 21 in `pbkdf2_hmacsha512`), 6
in the two vector manifests, 5 labels in `gen_vectors_v2.py`, 4 SHA-256 commitments in
`site/challenge/challenge.json` and 1 heading in `COMBINER.md`. None is a secret.

**bandit.** 135 are `assert` statements (B101); 22 are the test scripts starting
processes (B603, B607, B404, B606), which is how they run the `qle` tool and `tar`; 3 are test
passwords (B105); 1 is a `continue` in an exception handler of a vector generator's
lenient reader (B112). The one medium finding (B305, `verify_frodokem_kat.py` line 55) was
AES in ECB mode inside NIST's CTR_DRBG, which is how SP 800-90A defines it; it only
regenerates the known-answer inputs. CodeQL reported the same line (below). The DRBG now
runs AES in counter mode, which gives the same blocks, so no tool flags it (section 3).

The `assert` findings mattered once. `python -O` removes `assert` statements, and
`tests/e2e.py` made 68 of its checks with them, so under `-O` (or with `PYTHONOPTIMIZE`
set) it would have reported success without checking them. It now refuses to run under
`-O`, as does `challenge/make_challenge.py`, whose checks of the files it writes are
asserts. The interop test had already stopped using `assert` (commit `5b89d24`). The
vector generators' asserts check their own output, which both implementations check
again.

**ruff** with the `S`, `B`, `PL` and `RUF` rules: 135 `assert` (as above), 27 magic values
in comparisons, 17 processes started, 13 `subprocess.run` calls without `check=` (each
call checks the exit status itself), 13 functions with many arguments, and smaller counts,
mostly style or repeats of bandit's. Those that could hide a bug were each read:

- `B023`, `verify_vectors.py` lines 86 and 87: a function that uses the loop variable, but
  is called within the same pass of the loop. Correct.
- `B905`, `zip()` without `strict=`: in `make_challenge.py` line 133 a shorter input would
  make the comparison fail, not pass; in `verify_frodokem_kat.py` line 64 both inputs are
  48 bytes by construction.
- `RUF001`, `gen_added_vectors.py` line 255: a no-break space in a string, which is the
  point of that vector. It is now written as `\u00a0`, so an editor cannot silently
  change it; the string is the same.

With every ruff rule there are 1,837 findings, almost all about style (docstrings, type
annotations, line length).

**Clippy.** CI already runs Clippy with warnings as errors, and it is clean. Nine extra
lints (`pedantic`, `indexing_slicing`, `arithmetic_side_effects`, `unwrap_used`,
`expect_used`, `panic`, `as_conversions`, `integer_division`, `string_slice`) give 165
warnings, 114 in the library and 51 in the tool: 42 indexing or slicing, 42 arithmetic, 19
`must_use` candidates, 15 `expect`, 12 `as` conversions, 10 missing `# Errors`
sections, and 25 others. They were not read one by one. The 84 indexing and arithmetic
sites are where a length mistake would be; Rust checks every index, and QLE's release
profile keeps overflow checks on, so such a mistake stops the program instead of reading
or writing the wrong memory. They are the natural targets for Kani (section 4).

**CodeQL and Dependabot** are GitHub's own scanners, set up on the repository rather
than run by this review. GitHub's default CodeQL setup has been on since 4 December 2026 and
runs the default queries weekly and on every push to main. It analyses the workflows,
the JavaScript, the Python and, since 6 December, the C test shim and the Rust, which
holds all of the cryptography. This review's access to GitHub does not reach CodeQL's
results, so the owner copied out the alerts open on main on 7 December: each alert's
rule, file and line, without its message, so what follows is read from the code at those
lines. The first four, all rated high and all in the Python:

- "Use of a broken or weak cryptographic algorithm", `verify_frodokem_kat.py` line 56:
  the ECB mode bandit also reported. Fixed (section 3).
- "Clear-text storage of sensitive information", `interop_test.py` line 137 and
  `tests/e2e.py` lines 277 and 347: each test writes its fixed test password, which is in
  its own source, to a file in a temporary folder only its user can open, to test
  `--password-file`. That is what the tests are for. The rule goes by the constant's
  name, so the alerts cleared when `PASSWORD` and `STRONG_PASSWORD` were renamed `PHRASE`
  and `STRONG`; the tests do what they did.

Analysing the Rust then raised 18 more (alerts 6 to 23), all "Hard-coded cryptographic
value" and all rated critical. The rule reports a constant that reaches a key, a nonce, a
salt, or any argument of a parameter named `password`, `nonce`, `salt` or `iv`. None of
the 18 was a secret or a fault. At the owner's request the code was changed so that the
rule no longer reports them, rather than dismissing them in GitHub:

| Alerts | Where (line on main at `00b4d30`) | What the constant was | The change |
|---|---|---|---|
| 19 | `rust/src/lib.rs` 375 | The salt's buffer, zero only until the next line filled it from the system's random generator | The salt comes from a new `util::random_array`, which returns the bytes only once they are filled |
| 18, 6, 7 | `rust/src/payload.rs` 96, 296, 297 | The zeroed buffer `chunk_nonce` wrote a chunk's index and last-chunk flag into, and a unit test's two calls of it. The nonce is a counter by design (SPEC.md) | `chunk_nonce` packs the index and the flag into one number and takes its low 12 bytes: the same nonce, which a new unit test compares byte by byte with the old construction |
| 8 to 11, 21 to 23 | `rust/src/policy.rs` 134 to 149 | The weak and strong example passwords the password-strength test runs through `weakness` | The parameter of `weakness`, which judges a password and never uses it as one, is named `candidate` |
| 12 to 14 | `rust/src/main.rs` 1368 to 1371 | Example passwords in the `new_password_floor` test | The same, for `check_strength` |
| 15 to 17 | `rust/ct/src/main.rs` 252, 254, 263 | The fixed AES key, nonce and HMAC key of two constant-time checks | The checks draw them from the system's random generator, whose bytes the harness already marks secret |
| 20 | `rust/tests/frodokem_kat.rs` 24 | The all-zero starting key of NIST's CTR_DRBG, which `rng.c` fixes, in the known-answer test | Written `Default::default()`: still all zero, as it must be |

The changes to alerts 18 and 19 are in code that ships; the files they write are the same
byte for byte, which the test vectors and the interoperability test with the Python
check. The renames and `Default::default()` change nothing but how the code reads to
the rule. CodeQL 2.27.6 with the default queries, run on a copy of the repository,
reported the 18 Rust and 3 Python alerts before the changes and none after.

Dependabot, which matches the dependency graph against GitHub's advisory database, has
raised no alert, open or closed: the same answer as the scanners above.

### 2.6 Checks written for the audit

The audit of the `qle` tool also used checks written for it, kept outside the
repository:

- a shared library loaded with `LD_PRELOAD` that makes `O_TMPFILE` and hard links fail,
  as on filesystems without them, and slows `rename` to widen race windows;
- runs on a small, full `tmpfs`, and as an unprivileged user;
- the audit's own lenient readers, which accept a file once a single rule is switched
  off, to show that each vector that must be rejected fails for the reason it states.

The fixes they led to are in commit `2c85c41`: among them, an atomic rename that does not
replace an existing file where hard links fail, and removal of a claimed output name on
interrupt.

### 2.7 CI's record, and the race it showed

CI ran 8 times on this release's branch before this round: 6 runs passed, and 2 failed,
both in the end-to-end tests on macOS. The first failure (commit `8ac3404`) came from two
tests that could fail by chance, fixed in `2c85c41`. The second (`2c85c41`) was a
temporary file left behind after SIGQUIT. The next commit passed without touching that
code, so the failure was intermittent, and it came from a race in the tool.

The tool handles an interrupt on a thread of its own while the main thread runs on.
Where the output goes through a named temporary file (every system but Linux, and Linux
file systems without `O_TMPFILE`), the handler could look for that file just before it
was created, find nothing, and exit, while the main thread created it; or it could look
between the file's creation and its being recorded. Either way the file stayed behind,
holding part of the plaintext, readable by its owner only.

[`tests/interrupt_race`](../tests/interrupt_race) reproduces it on Linux: a shim loaded
with `LD_PRELOAD` makes the tool use a named temporary file and can widen either window,
and a script interrupts 200 decryptions at random moments in their first 50 ms, with
SIGQUIT, SIGINT, SIGTERM and SIGHUP in turn.

| Temporary files left in 200 interrupted runs | Before the fix | After |
|---|---|---|
| With a 20 ms pause right after the file is created | 17 | 0 |
| With a 50 ms pause in `exit` | 47 | 0 |

Without added pauses the race is rare: 2 files were left in 2,400 runs before the fix,
and none in 2,200 after. The fix makes creating the file and recording it one step,
under a lock that the handler takes before it looks and keeps until the process ends.

## 3. What this round changed

- The `qle` tool no longer leaves a temporary file behind when an interrupt arrives just
  as the file is created (section 2.7). The fault-injection test is in
  [`tests/interrupt_race`](../tests/interrupt_race).
- `tests/e2e.py` and `challenge/make_challenge.py` refuse to run under `python -O`
  (section 2.5, bandit).
- `gen_added_vectors.py` writes its no-break space as `\u00a0` (section 2.5, ruff).
- The constant-time harness has a 25th check, `decrypt-listed-twice`. No check had
  reached the comparison of the file keys that a reader's stanzas give, added in commit
  `2c85c41`, since every other check's file lists its reader once (section 2.2).
- The FrodoKEM known-answer check's copy of NIST's CTR_DRBG (`verify_frodokem_kat.py`)
  runs AES in counter mode from V + 1, instead of encrypting each incremented V in ECB
  mode. The blocks are the same: the 10 known answers still match, and so did 1,800
  outputs of the old and new versions compared side by side, a third of the runs with
  the counter wrapping past 2^128. Neither bandit nor CodeQL flags it now (section 2.5).

The fixes from the earlier audits of this release are in commits `8ac3404` (website,
server function and CI), `2c85c41` (library and tool) and `5b89d24` (vectors and the
Python checks); [`CHANGELOG.md`](../CHANGELOG.md) lists them.

## 4. Not run yet, and recommended

In rough order of value:

1. **An external audit** of the design and the code ([`AUDIT-SCOPE.md`](AUDIT-SCOPE.md)).
2. **Pin the four GitHub Actions to full commit SHAs**, for example
   `actions/setup-python@<40-character SHA> # v5`, and let Dependabot keep them current.
   This needs the owner. Then run OpenSSF Scorecard on the repository.
3. **Replace the `curl | sh` Rust install** in CI with a pinned `rustup-init` whose
   SHA-256 is checked, or remove it, since the runners have Rust.
4. **Statistical timing tests** (dudect-bencher) on real x86-64 and aarch64 machines.
   Memcheck sees branches and addresses, not how long instructions take.
5. **Constant-time analysis of the other targets**: aarch64 and WebAssembly are not
   checked at all (BINSEC/Rel or cargo-checkct, for example).
6. **Kani proofs** for the header parsing and the length and count arithmetic (the 84
   indexing and arithmetic sites in section 2.5).
7. **Formal models**: Tamarin or ProVerif for the signature's binding to the file and for
   the recipient stanzas; CryptoVerif or EasyCrypt for the combiner argument in
   [`COMBINER.md`](COMBINER.md). Verification complements an audit rather than replacing
   it: an audit of the formally verified libcrux found 13 vulnerabilities, 4 of them in
   verified specifications or proofs, and a verified HPKE library reused AES-GCM nonces.
8. **Continuous fuzzing** with a kept corpus (OSS-Fuzz or ClusterFuzzLite).
9. **cargo-vet**, to record who has audited each pinned crate.
10. **Mutation testing of the rest of the library**: `lib.rs` outside `decrypt_streaming`,
    `keys.rs`, `payload.rs` and `util.rs` (about 390 mutants), and the tool (about 530).
11. **Check that CodeQL's 21 alerts close** once the changes of section 2.5 are on main:
    GitHub closes an alert as fixed when its next analysis of main no longer reports it.
12. **Miri on more tests**, in a scheduled job: it is too slow for every push.

## 5. Repeating the runs

From the repository's root, on x86-64 Linux. Install the tools at the versions above
(`cargo install --locked NAME --version V` for the Rust tools; `pip install` for semgrep,
zizmor, bandit, pip-audit and ruff; `go install` for osv-scanner, actionlint and
gitleaks). Semgrep sends usage data unless told not to, hence `--metrics=off`.

The suites, the constant-time harness, cargo-audit and cargo-deny are in
[`VERIFY.md`](VERIFY.md); the commands below cover the rest. osv-scanner needs the
`requirements.txt:` prefix to read the Python lock file, whose name it does not
recognise.

```bash
osv-scanner scan source -L rust/Cargo.lock -L wasm/Cargo.lock -L rust/fuzz/Cargo.lock -L rust/ct/Cargo.lock -L requirements.txt:reference/python/requirements.lock -L package-lock.json
```

```bash
pip-audit --disable-pip -r reference/python/requirements.lock
```

```bash
npm audit --omit=dev
```

```bash
actionlint .github/workflows/*.yml
```

```bash
shellcheck rust/ct/run.sh wasm/build.sh
```

```bash
zizmor --offline .github/workflows/verify.yml
```

```bash
semgrep scan --metrics=off --config p/rust --config p/python --config p/javascript --config p/github-actions --config p/secrets
```

```bash
gitleaks git .
```

```bash
bandit -q -r reference/python tests challenge
```

```bash
ruff check --select S,B,PL,RUF --statistics reference/python tests challenge
```

```bash
cargo clippy --release --locked --manifest-path rust/Cargo.toml -- -W clippy::pedantic -W clippy::indexing_slicing -W clippy::arithmetic_side_effects -W clippy::unwrap_used -W clippy::expect_used -W clippy::panic -W clippy::as_conversions -W clippy::integer_division -W clippy::string_slice
```

Coverage of the Rust tests together with the end-to-end and interop runs (cargo-llvm-cov
0.9.4, which needs `rustup component add llvm-tools-preview`):

```bash
cd rust && eval "$(cargo llvm-cov show-env --sh --release)" && cargo llvm-cov clean --workspace && cargo test --release --locked && cargo build --release --locked && python3 ../tests/e2e.py "$CARGO_LLVM_COV_TARGET_DIR/release/qle" && python3 ../reference/python/interop_test.py "$CARGO_LLVM_COV_TARGET_DIR/release/qle" && cargo llvm-cov report --release --summary-only
```

Mutation testing. cargo-mutants copies `rust/` into a temporary folder, and the tests read
`../vectors`, so the folder needs a link to the vectors beside the copy:

```bash
mkdir -p /tmp/mutants && ln -sfn "$PWD/vectors" /tmp/mutants/vectors
```

```bash
cd rust && TMPDIR=/tmp/mutants cargo mutants --file src/sign.rs --file src/wrap.rs --file src/lib.rs --re '^src/(sign|wrap)\.rs|decrypt_streaming' -j 2 --profile release -- --lib --test vectors --test robustness
```

The interrupt race (section 2.7), on Linux with a C compiler. Without
`QLE_SLOW_EXIT`, or with `QLE_SLOW_OPEN_TMP=20` instead, it tests the other conditions:

```bash
cc -shared -fPIC -O2 -o /tmp/qle-shim.so tests/interrupt_race/shim.c -ldl
```

```bash
QLE_SLOW_EXIT=50 python3 tests/interrupt_race/stress.py rust/target/release/qle /tmp/qle-shim.so 200
```

Miri, with a nightly toolchain that has the `miri` component:

```bash
cd rust && cargo +nightly miri test --no-default-features --lib -- util::tests payload::tests
```

## Sources

Tools and methods:

- [Project Wycheproof](https://github.com/C2SP/wycheproof);
  [NIST ACVP server and vectors](https://github.com/usnistgov/ACVP-Server);
  [FrodoKEM](https://frodokem.org/)
- [ctgrind](https://github.com/agl/ctgrind) and
  [its introduction](https://www.imperialviolet.org/2010/04/01/ctgrind.html);
  [Valgrind](https://valgrind.org/);
  [TIMECOP](https://www.post-apocalyptic-crypto.org/timecop/);
  [dudect-bencher](https://github.com/rozbb/dudect-bencher);
  [cargo-checkct](https://github.com/Ledger-Donjon/cargo-checkct);
  [a survey of constant-time tools](https://crocs-muni.github.io/ct-tools/);
  [Trail of Bits on constant-time testing](https://trailofbits.com/skills/constant-time-testing/)
- [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz);
  [OSS-Fuzz](https://google.github.io/oss-fuzz/);
  [ClusterFuzzLite](https://google.github.io/clusterfuzzlite/)
- [Miri](https://github.com/rust-lang/miri);
  [cargo-mutants](https://mutants.rs/);
  [cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov);
  [Trail of Bits' testing handbook chapter on Rust](https://blog.trailofbits.com/2026/07/13/rust-proof-your-code-with-our-new-testing-handbook-chapter/)
- [Kani](https://model-checking.github.io/kani/);
  [Cryspen on verifying ML-KEM](https://cryspen.com/post/ml-kem-verification/);
  [Tamarin](https://github.com/tamarin-prover/tamarin-prover);
  [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/);
  [CryptoVerif](https://bblanche.gitlabpages.inria.fr/CryptoVerif/);
  [EasyCrypt](https://github.com/EasyCrypt/easycrypt)
- [RustSec and cargo-audit](https://github.com/rustsec/rustsec);
  [cargo-deny](https://github.com/EmbarkStudios/cargo-deny);
  [osv-scanner](https://google.github.io/osv-scanner/);
  [pip-audit](https://github.com/pypa/pip-audit);
  [cargo-vet](https://mozilla.github.io/cargo-vet/)
- [zizmor](https://docs.zizmor.sh/); [actionlint](https://github.com/rhysd/actionlint);
  [OpenSSF Scorecard](https://github.com/ossf/scorecard);
  [ShellCheck](https://www.shellcheck.net/); [semgrep](https://semgrep.dev/);
  [CodeQL](https://codeql.github.com/),
  [its Rust support](https://github.blog/changelog/2025-10-14-codeql-scanning-rust-and-c-c-without-builds-is-now-generally-available/)
  and [its default setup](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/configure-code-scanning/configure-code-scanning);
  [gitleaks](https://github.com/gitleaks/gitleaks);
  [bandit](https://bandit.readthedocs.io/); [ruff](https://docs.astral.sh/ruff/)

What verified code has still got wrong:

- [An audit of libcrux](https://eprint.iacr.org/2026/192): 13 vulnerabilities, 4 of them in
  verified specifications or proofs
- [A verified HPKE library that reused AES-GCM nonces](https://symbolic.software/blog/2026-02-05-cryspen/)
