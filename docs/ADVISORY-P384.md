# Advisory: P-384 [broken | weakened] (DRAFT, NOT ISSUED)

> **Status: DRAFT, NOT ISSUED. Prepared on 6 December 2026, in advance.** This advisory
> is written for one case: a public result that breaks or seriously weakens P-384, in
> key exchange (ECDH), in signatures (ECDSA) or both. The project knows of no such
> result. On 6 December 2026 the [threat review](THREAT-REVIEW-2026-12.md) found that
> "No primary source names the cryptosystem behind the December disclosures", and that
> the only primary statement on P-384, Mozilla's, says it is "not believed to be at
> immediate risk from the latest advance". Its "Watch" recommendation asks the project
> to "Pre-write an advisory for the case where P-384 is implicated". Text in square
> brackets, such as [DATE], is filled in when the advisory is issued; "Before issuing",
> at the end, lists what to check first. Until then, nothing here calls for action.

## Summary

On [DATE], [SOURCE] published [DESCRIPTION: what was found; whether it affects ECDH,
ECDSA or both; whether an attack is practical, and what it costs].

A break of P-384 alone opens no QLE file, because P-384 is never QLE's only protection
(R-01). As the threat review put it, since no QLE component relies on classical
public-key cryptography alone, "even a P-384 break would not by itself open a QLE file".

Against an attacker who can break P-384:

| | Version 1 (`QLE1`) | Version 2 (`QLE2`) |
|---|---|---|
| Files encrypted to keys | Confidential while ML-KEM-1024 holds | Confidential while ML-KEM-1024 or FrodoKEM-1344 holds |
| Files encrypted with a password | Not affected: no P-384 in password mode | Not affected: no P-384 in password mode |
| Signatures | Not affected: ML-DSA-87 only | Forging still needs ML-DSA-87 broken, which then carries the signature alone |
| Your key file | Keep it | Keep it |

In both versions, a file with a pre-shared key also stays confidential while that key
stays secret. If only ECDH is affected, nothing changes for signatures; if only ECDSA is
affected, nothing changes for confidentiality. [KEEP WHAT APPLIES.]

In short: stop writing version 1 files to keys without a pre-shared key, find the
version 1 files you keep, and re-encrypt the long-lived ones to version 2 with a
pre-shared key. The steps are under "What to do".

## Version 1

### Confidentiality

A version 1 file encrypted to keys derives each recipient's wrap key from two shared
secrets, one from P-384 ECDH and one from ML-KEM-1024 ([`SPEC-V1.md`](SPEC-V1.md)
section 5.1). Against an attacker who can break P-384 ECDH, the ML-KEM-1024 secret is
the only one left: the file stays confidential as long as ML-KEM-1024 holds, or a
pre-shared key was used and stays secret (SPEC-V1.md section 5.4, R-38). This is the
case the threat review describes: "confidentiality would then rest on ML-KEM-1024 alone,
and the pre-shared key becomes the recommended extra layer."

Breaking the ECDH part needs only a copy of the file and the recipient's public key, so
the loss reaches copies recorded before [DATE] as well as new ones.

Against a quantum computer nothing changes. Such a computer would break P-384 anyway,
so version 1 files already rested on ML-KEM-1024 alone against one
([`KNOWN-ISSUES.md`](KNOWN-ISSUES.md) 3.5). A classical break gives attackers without a
quantum computer the same position.

### Signatures

Version 1 signs with ML-DSA-87 alone (SPEC-V1.md section 9). P-384 plays no part, so
version 1 signatures are not affected: forging one still needs ML-DSA-87 broken.

### Password mode

A version 1 password file derives its wrap key from the password with
PBKDF2-HMAC-SHA-512 and HKDF (SPEC-V1.md section 5.2; `password_wrap_key_v1` in
`rust/src/wrap.rs`). No P-384 is involved, so it is not affected. Its known weakness,
fast guessing on graphics cards, is unrelated (KNOWN-ISSUES 6.1). A signed password
file has an ML-DSA-87 signature, as above.

## Version 2

### Confidentiality

A version 2 file encrypted to keys derives each recipient's wrap key from three shared
secrets: P-384 ECDH, ML-KEM-1024 and FrodoKEM-1344 ([`SPEC.md`](SPEC.md) section 5.1).
The combiner hashes all three and binds every ciphertext and the recipient's whole
public key, so that the wrap key stays secure if any one of the three does (R-13). Against an
attacker who can break P-384 ECDH, the file stays confidential as long as ML-KEM-1024
or FrodoKEM-1344 holds, or a pre-shared key was used and stays secret (SPEC.md
section 5.4, R-38).

The two that remain rest on different lattice problems: ML-KEM-1024 on structured
(module) lattices, FrodoKEM-1344 on unstructured ones, which the November 2026 quantum
result against structured lattices does not reach (KNOWN-ISSUES 2.11, R-46). That any
one component suffices is argued, not proven: the combiner has no published proof and
has not been reviewed independently (KNOWN-ISSUES 3.2, R-14). Without P-384, more rests
on that argument.

The threat review was written before version 2, so its "ML-KEM-1024 alone" describes
version 1 only.

### Signatures

A version 2 signature is an ML-DSA-87 signature and an ECDSA P-384 signature over one
message, which names the composite and contains a hash of the whole signing public key
(SPEC.md section 9). A reader accepts it only if both halves verify: ML-DSA-87 with the
context `QLE2`, and ECDSA with a valid public key, `r` and `s` in range and `s` in its
low form. A failure of either is the same error as any other decryption failure. Both
implementations check both halves: `verify` in `rust/src/sign.rs` and
`verify_signature2` in `reference/python/qle.py`.

An attacker who can break ECDSA P-384, and nothing else, can:

- make a valid ECDSA half for any message and any P-384 key. That is not a forgery: the
  ML-DSA-87 half still needs the signer's ML-DSA-87 key, so forging a version 2
  signature still needs ML-DSA-87 broken (R-47, KNOWN-ISSUES 1.9);
- replace the ECDSA half of a genuine signature with another valid one, if they can
  decrypt the file. The content, the signer and the ML-DSA-87 half stay the same, but
  the signed file no longer has exactly one valid form, which the low-`s` rule otherwise
  ensures (KNOWN-ISSUES 8a.15). This matters only to someone who identifies a signed
  file by its exact bytes, for example by its hash.

They cannot pair a genuine ML-DSA-87 half with an ECDSA key of their own, because the
signed message contains the hash of the whole signing public key (KNOWN-ISSUES 8a.14).
The version 2 test vectors include these cases, and a reader must reject each:
`sig-bad-ecdsa-bit` and `sig-bad-mldsa-bit` have one valid half, and
`sig-bad-ecdsa-half-replaced` pairs a genuine ML-DSA-87 half with another key's valid
ECDSA half.

A version 2 signature then rests on ML-DSA-87 alone, like a version 1 signature. That
is what SPEC.md section 9 already says happens once a quantum computer breaks ECDSA:
"After that, signatures rest on ML-DSA-87 alone". The threat review's statement that
"Signatures do not use P-384 at all" predates version 2 and holds for version 1 only.

As before, name the sender with `--from` when you decrypt: without it, a file signed
by any key is accepted (R-45).

### Password mode

A version 2 password file derives its wrap key with Argon2id and HKDF (SPEC.md
section 5.2; `password_wrap_key_v2` in `rust/src/wrap.rs`). No P-384 is involved, so it
is not affected. A signed password file has a version 2 signature, as above.

## Keys

Nobody needs a new key because of this. A key file holds a 32-byte seed, and every
private key is derived from it with HKDF-SHA-384 (section 3 of both specifications;
`SecretKey::from_seed` in `rust/src/keys.rs`). Recovering a P-384 private key from your
public key or signing public key reveals neither the seed nor your ML-KEM-1024,
FrodoKEM-1344 or ML-DSA-87 keys, as long as HKDF-SHA-384 holds. A new key would have
P-384 parts just as exposed, so replacing keys gains nothing against this break.
Replace a key, as before, if the key file itself may have been exposed.

## If P-384 is weakened but not broken

[KEEP THIS SECTION ONLY IF NO PRACTICAL ATTACK IS KNOWN.] The result lowers the cost of
[ATTACK] to [ESTIMATE], which is still out of reach. No file is open to it today. Treat
the steps below as planned work rather than urgent work, beginning with long-lived
version 1 files: a recorded file can be attacked later if the result improves.

## What to do

In order of urgency. The commands use the example names of
[`MIGRATION.md`](MIGRATION.md) section 4, and assume `qle` is on your `PATH`.

### Now

**1. Stop writing version 1 files to keys without a pre-shared key.** `qle encrypt`
writes version 2 unless you give `--format 1`. Where version 1 is required, give every
file a pre-shared key (step 4).

**2. Find your version 1 files.** For one file, this prints `QLE1` or `QLE2`:

```bash
head -c 4 archive.qle && echo
```

For every `.qle` file in the current directory, this prints the version, the mode and
the flags:

```bash
for f in *.qle; do echo "$(head -c 4 "$f")$(od -An -tx1 -j4 -N2 "$f") $f"; done
```

A line such as `QLE1 01 00 archive.qle` is a version 1 file encrypted to keys (mode
`01`; `02` is a password), with neither a pre-shared key nor a signature (flags `00`;
`01` is a pre-shared key, `02` a signature, `03` both). Version 1 files with mode `01`
and flags `00` or `02` depend on ML-KEM-1024 alone against this attack: deal with them
first, the most valuable first.

### Next

**3. Re-encrypt long-lived version 1 files to version 2, with a pre-shared key.** This
writes a new pre-shared key, 32 random bytes, to a file only you can read:

```bash
(umask 077; head -c 32 /dev/urandom > archive.psk)
```

```bash
qle reencrypt -k me.key -R me.pub --new-psk-file archive.psk archive.qle archive-v2.qle
```

The new file stays confidential as long as any one of ML-KEM-1024, FrodoKEM-1344 and the
pre-shared key holds, on the argument in `docs/COMBINER.md`, which has not been proven. Without `archive.psk` it cannot be opened: keep the key as
carefully as your key file, back it up, and store it apart from the encrypted files. One
pre-shared key can serve many files.

If a file already has a pre-shared key, also give it with `--psk-file`; if it is signed,
name the sender with `--from` (MIGRATION.md section 5.4). A signature cannot be carried
over to the new file (MIGRATION.md section 7): if the original signature matters as
evidence, keep the original too.

Check each new file before deleting the original, as MIGRATION.md section 6 describes,
giving the pre-shared key when you decrypt the new file:

```bash
qle decrypt -k me.key --psk-file archive.psk archive-v2.qle check/new
```

**4. Give new long-lived files a pre-shared key.** Make one as above:

```bash
(umask 077; head -c 32 /dev/urandom > shared.psk)
```

```bash
qle encrypt -R alice.pub --psk-file shared.psk report.pdf report.pdf.qle
```

Give the key to each recipient in person, for example on a USB stick, never inside a QLE
file or by email or chat: its value is that it does not depend on public-key
cryptography. Alice decrypts with her own key and the pre-shared key:

```bash
qle decrypt -k alice.key --psk-file shared.psk report.pdf.qle report.pdf
```

Where version 1 is required, add it the same way:

```bash
qle encrypt --format 1 -R carol-v1.pub --psk-file shared.psk report.pdf report.pdf.qle
```

The website demo cannot add a pre-shared key; use the `qle` tool.

**5. Consider the same for your most valuable version 2 files.** They need no action for
confidentiality while ML-KEM-1024 or FrodoKEM-1344 holds. A pre-shared key, added as in
step 3, also protects them if both fail: `qle reencrypt` reads version 2 files too.

### Later, or as before

**6. Password files:** nothing to do because of this break. Version 1 password files
should still move to version 2, for Argon2id, as MIGRATION.md section 1 recommends.

**7. Signed files:** nothing to do for existing signatures. Keep naming the sender when
you decrypt, with their signing key of the file's version:

```bash
qle decrypt -k me.key --from alice.sig report-signed.qle report.pdf
```

**8. Install [VERSION]** once it is released, if one is (see "What the project will do").

### Copies you cannot re-encrypt

Re-encryption protects only the new file. Copies of the old one in backups, in mail, in
cloud version history, with other recipients, or recorded by someone who collects
encrypted files to attack later, stay as they were: a version 1 copy of a file
encrypted to keys depends on ML-KEM-1024, and on its pre-shared key if it had one.
Delete the copies you control once the new files are in place, and ask other
recipients to re-encrypt theirs.

### What not to do

- Do not make new keys because of this break alone (see "Keys").
- Do not move to passwords to avoid P-384. A password file is only as strong as its
  password; a file encrypted to keys keeps ML-KEM-1024, and in version 2 FrodoKEM-1344.
- Do not send a pre-shared key inside a QLE file or over the internet. Its protection
  would then rest on public-key cryptography again, which is what it is meant to avoid.

## What would make this worse

- **A weakness in ML-KEM-1024 as well.** Version 1 files encrypted to keys would then
  be protected only by a pre-shared key, where one was used. Version 2 files would rest
  on FrodoKEM-1344. The results to watch are those against structured lattices: the
  November 2026 quantum algorithm, which needs a large quantum computer (KNOWN-ISSUES
  2.11), and the "classical subexponential attacks on structured lattices" that the
  threat review's "Watch" recommendation asks the project to track.
- **A weakness in FrodoKEM-1344 as well as in ML-KEM-1024.** Version 2 files would then
  rest on a pre-shared key alone.
- **A weakness in ML-DSA-87.** Version 1 signatures could then be forged, and so could
  version 2 signatures if ECDSA P-384 is broken too. Content stays confidential either
  way.
- **A large quantum computer.** It breaks P-384 by itself. Against it, version 1 rests on
  ML-KEM-1024, version 2 on ML-KEM-1024 and FrodoKEM-1344, and signatures in both
  versions on ML-DSA-87 (KNOWN-ISSUES 3.5).
- **A weakness in AES-256, SHA-384, HMAC or HKDF.** QLE has no second algorithm for
  these, and the pre-shared key is mixed in with HKDF too. In the threat review's words,
  "A finding in AES or SHA-2 would be worse, because QLE has no hedge there, but
  nothing points that way."
- **A flaw in QLE's code or its libraries**, in particular in ML-KEM-1024,
  FrodoKEM-1344 or the combiner (KNOWN-ISSUES 2.9, 3a.4, 3.2). Without P-384 there is
  one component fewer to catch it.
- **A pre-shared key that was exposed**, for example sent over a connection that this
  break opens.

## What the project will do

1. Issue this advisory, filled in, in place of this draft; record it in
   [`CHANGELOG.md`](../CHANGELOG.md), and update its line in the README.
2. Update the statements that assume P-384 holds: in KNOWN-ISSUES, entries 1.5 (the
   "about 192-bit classical" level, which comes from P-384 and is repeated in the README
   and in SPEC-V1.md section 10), 1.7, 1.9, 2.1, 8a.14 and 8a.15, section 10 (item 1)
   and section 11; in [`THREAT-MODEL.md`](THREAT-MODEL.md), the "Hedged key exchange"
   goal, the "A break of ML-DSA-87" row and assumptions 2 and 3; and SPEC.md
   section 10.
3. Release [VERSION], which [CHANGES]; or state that no release is needed, because no
   QLE code relies on P-384 alone. Decide whether the `qle` tool should warn when it
   writes a version 1 file to keys without a pre-shared key: [DECISION].
4. Leave versions 1 and 2 as they are. Each has one fixed suite, and nothing is
   negotiated (R-22), so P-384 cannot be dropped from them; a suite without it would be
   a new format version, with its own magic value, specification, two implementations
   and test vectors. KNOWN-ISSUES section 10 says "A broken algorithm is retired by a
   new format version". [DECISION, AND WHEN.] The `qle` tool keeps reading both
   versions: [no end date has been set | END DATE].
5. [ONLY IF THE PROBLEM IS IN AN IMPLEMENTATION OF P-384, NOT IN P-384 ITSELF.] Update
   the affected library (`p384` and `ecdsa` in Rust, OpenSSL through `cryptography` in
   the Python reference; [`DEPENDENCIES.md`](DEPENDENCIES.md)), release [VERSION], and
   say which releases were affected.
6. Update this advisory as [SOURCE] and others publish more.

## Before issuing

For the maintainers:

- [ ] Confirm from the primary source what is affected: ECDH, ECDSA or both; P-384
      itself or an implementation; and whether an attack is practical. Fill in
      [SOURCE], [DATE] and [DESCRIPTION].
- [ ] Fill in or delete every other text in square brackets, and delete what does not
      apply: the signature parts if ECDSA is not affected, the confidentiality parts if
      ECDH is not, and "If P-384 is weakened but not broken" if it is broken.
- [ ] Check that the analysis still matches the code and the specifications as they
      are then: no P-384 in password mode (section 5.2 of both), both halves required
      in version 2 signatures (SPEC.md section 9), and every key derived from the seed
      separately (section 3 of both). Review what has changed since 6 December 2026.
- [ ] Run every command in this advisory against the release it names.
- [ ] Replace the status note with the date of issue, and remove "DRAFT, NOT ISSUED"
      from the title.
- [ ] Make the changes listed under "What the project will do".

## References

- [`SPEC.md`](SPEC.md) sections 3, 5.1, 5.2, 5.4, 9 and 10; [`SPEC-V1.md`](SPEC-V1.md)
  sections 3, 5.1, 5.2, 5.4, 9 and 10.
- [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md): 1.7, 1.9, 2.11, 3.2, 3.5, 8a.14, 8a.15, and
  rules R-01, R-13, R-14, R-38, R-46 and R-47.
- [`THREAT-REVIEW-2026-12.md`](THREAT-REVIEW-2026-12.md): the summary, the assessment of
  P-384, and the "Watch" recommendation.
- [`MIGRATION.md`](MIGRATION.md): re-encryption (section 5.4), checking a new file
  (section 6), and what `qle reencrypt` does (section 7).
- Code: `verify` in `rust/src/sign.rs`; `recipient_wrap_key`, `password_wrap_key_v1`
  and `password_wrap_key_v2` in `rust/src/wrap.rs`; `SecretKey::from_seed` in
  `rust/src/keys.rs`; `verify_signature2` in `reference/python/qle.py`.
