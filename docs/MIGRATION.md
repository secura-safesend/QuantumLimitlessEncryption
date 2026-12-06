# Migrating from QLE version 1 to version 2

> **Status: migration plan, as of 6 December 2026.** The `qle` tool in this repository
> (version 0.2.0) reads format versions 1 and 2, writes version 2 by default, and writes
> version 1 only when asked. Nothing in version 1 is known to be broken: this plan is
> published before it is needed, as the [threat review](THREAT-REVIEW-2026-12.md)
> recommends. Both versions are experimental and unaudited. Do not use QLE to protect
> real data yet.

## In short

- Your secret key file serves both versions. Keep it: there is nothing to regenerate.
- Give people your version 2 public key and signing public key (`qle pub`,
  `qle sigpub`). They are new values, with new fingerprints.
- New files are version 2 by default. The tool refuses a version 1 public key unless
  you ask for a version 1 file with `--format 1`.
- `qle reencrypt` turns an existing file into a version 2 file without writing the
  plaintext to disk. It cannot keep the original sender's signature.
- Version 1 files stay readable. No end date has been set.
- Deployments that must use only NIST-approved algorithms may keep writing version 1.

## 1. Who should migrate

Version 2 changes three components, each to remove a dependence on a single
assumption ([`SPEC.md`](SPEC.md), "What changed from version 1"):

| Component | Version 1 | Version 2 |
|---|---|---|
| Key exchange | ECDH P-384 and ML-KEM-1024 | ECDH P-384, ML-KEM-1024 and FrodoKEM-1344 |
| Password stretching | PBKDF2-HMAC-SHA-512 | Argon2id, at least 256 MiB |
| Sender signature | ML-DSA-87 | ML-DSA-87 and ECDSA P-384, both required |

The rest is unchanged: AES-256-GCM in 64 KiB chunks, HKDF and HMAC with SHA-384, a
header MAC that commits to the file key, the optional pre-shared key, and the
encrypted signature block.

Migrate these first:

- **Files that must stay secret for years**, such as archives and backups. A quantum
  computer that breaks ML-KEM-1024 would break P-384 too, so against it a version 1
  file rests on ML-KEM-1024 alone. Version 2 adds FrodoKEM-1344, which rests on
  unstructured lattices; the 2026 results against structured lattices do not reach
  them ([`KNOWN-ISSUES.md`](KNOWN-ISSUES.md) 2.11 and 3.5).
- **Password files.** PBKDF2 is not memory-hard: at version 1's default of 1,000,000
  iterations, one RTX 5090 graphics card tries about 4,250 passwords a second
  (KNOWN-ISSUES 6.1). Argon2id makes every guess use at least 256 MiB of memory, and
  1024 MiB at the tool's default.
- **Signed files whose signature matters.** Anyone who breaks ML-DSA-87 can forge a
  version 1 signature. A version 2 signature also needs ECDSA P-384 to be broken
  (R-47). Against a quantum computer the two are equal, because ECDSA falls with P-384.

There is no emergency. None of version 1's algorithms is known to be broken at its
parameters. The reason to move now is that QLE has one suite per version and
negotiates nothing, so its only answer to a future break is a newer version; migrating
while nothing is broken is easier than migrating after.

Short-lived files that will soon be deleted need no re-encryption: send new files as
version 2 and let the old ones expire.

### Who may stay on version 1

`qle encrypt --format 1` still writes version 1, for deployments that must use only
NIST-approved algorithms. FrodoKEM-1344 (ISO/IEC 18033-2 Amd 2) and Argon2id (RFC 9106)
are not NIST standards, so version 2 cannot serve them. Neither version is FIPS
validated, and neither claims compliance.

Version 1 keeps its whole suite, its format and its limits; its specification,
[`SPEC-V1.md`](SPEC-V1.md), is frozen. What it lacks are the three additions in the
table above: a key exchange that survives a break of structured lattices, a
memory-hard password hash, and a second signature algorithm.

If you stay on version 1, use a pre-shared key for files that must stay secret for
years. It is version 1's only protection against a break of ML-KEM-1024 (R-38). It must
be 32 random bytes:

```bash
(umask 077; head -c 32 /dev/urandom > shared.psk)
```

```bash
qle encrypt --format 1 -R carol-v1.pub --psk-file shared.psk report.pdf report.pdf.qle
```

Give `shared.psk` to every recipient through a channel you trust, separately from the
file; they decrypt with `--psk-file shared.psk`. Whoever loses it loses the file.

Prefer keys to passwords in version 1. `qle reencrypt` writes only version 2, so
re-encrypting within version 1, for example to move files to a new key, means
`qle decrypt` followed by `qle encrypt --format 1`, which leaves a plaintext copy on
disk.

## 2. What changes for keys

### One secret key file serves both versions

A secret key is a 32-byte seed, written `QLE1SEC_…`. Both versions' key pairs are
derived from it under separate labels, so the two versions share no key (SPEC.md
section 3; `SecretKey::from_seed` in `rust/src/keys.rs`). In practice:

- Keep your existing key file. `qle decrypt -k me.key` opens files of both versions.
- `qle pub` and `qle sigpub` print your version 2 keys; with `--format 1` they print
  your version 1 keys. These are the same version 1 keys that earlier releases
  printed: the tool derives the keys listed in the version 1 test vectors.
- `qle keygen` prints the version 2 public key of the new key.
- One file protects both versions. Whoever steals it can open every file sent to you
  in either version, and sign as you in both.
- Moving to version 2 does not change your key. If your key may have been exposed,
  make a new one and re-encrypt your files to it (section 5.4).

### Public keys come in two versions

| Key | Version 1 | Version 2 | Printed by |
|---|---|---|---|
| Public key, for encrypting to you | `QLE1PUB_…`, 2,228 characters | `QLE2PUB_…`, 30,922 characters | `qle pub` |
| Signing public key, for checking what you sign | `QLE1SIG_…`, 3,464 characters | `QLE2SIG_…`, 3,594 characters | `qle sigpub` |

A version 1 key and a version 2 key from the same seed have different fingerprints,
and nothing in them shows that they belong together. Your correspondents must obtain
your version 2 keys as they would any new key, through a channel they trust; section
5.1 shows a way that uses the trust they already have.

The tool keeps the versions apart:

- It refuses a version 1 public key unless the file is written with `--format 1`, and
  all recipients of one file must have keys of the same version.
- `--from` must name a signing key of the file's version. A version 1 signing key never
  matches a version 2 file, or the reverse (SPEC.md section 8), and the tool says so:
  ``qle: decryption failed (the file is format version 2, but --from names a version 1
  signing key; ask the sender for `qle sigpub --format 2`)``.

## 3. Sizes that change

From [`SPEC.md`](SPEC.md) and [`SPEC-V1.md`](SPEC-V1.md):

| | Version 1 | Version 2 |
|---|---|---|
| Public key | 1,665 bytes (97 + 1,568) | 23,185 bytes (97 + 1,568 + 21,520) |
| Recipient stanza, per recipient | 1,713 bytes | 23,409 bytes |
| Header with n recipients, MAC included | 56 + 1,713 × n bytes | 56 + 23,409 × n bytes |
| Header in password mode, MAC included | 122 bytes | 126 bytes |
| Signing public key | 2,592 bytes | 2,689 bytes (2,592 + 97) |
| Signature | 4,627 bytes | 4,723 bytes (4,627 + 96) |
| Signature block of a signed file | 7,235 bytes | 7,428 bytes |
| Payload | 16 bytes per 64 KiB chunk | unchanged |

What this means in practice:

- A version 2 public key is about 31,000 characters: too long to paste comfortably.
  Keep it in a file and pass it with `-R FILE`.
- Each recipient adds 23,409 bytes to a file. With the maximum of 1024 recipients the
  header is about 24 MB.
- Opening a file costs one FrodoKEM decapsulation, a few milliseconds, for every
  recipient stanza in it, so a file with many recipients takes noticeably longer to
  open (SPEC.md section 10).
- Opening a version 2 password file needs the memory it was made with: 1024 MiB at the
  default, at most 2048 MiB. A machine that cannot provide it reports
  `qle: not enough memory`. For files that a small device must open, choose
  `--memory` (256 to 2048 MiB) when encrypting.

## 4. Before you start

Build the tool and check that it reads both versions:

```bash
cargo build --release --locked --manifest-path rust/Cargo.toml
```

```bash
rust/target/release/qle --version
```

It prints `qle 0.2.0 (reads format versions 1 and 2, writes version 2 unless asked)`.
A tool that reads only version 1 cannot open version 2 files, so everyone who must read
your files needs a tool like this one before you send them version 2 files.

The commands below call the tool `qle`. From the repository root, this puts it on your
`PATH` for the current shell:

```bash
export PATH="$PWD/rust/target/release:$PATH"
```

They use these example names:

| Name | What it is |
|---|---|
| `me.key` | Your secret key file |
| `me.pub`, `me.sig` | Your version 2 public key and signing public key |
| `me-v1.sig` | Your version 1 signing public key |
| `alice.pub`, `alice.sig` | Alice's version 2 public key and signing public key |
| `alice-v1.pub`, `alice-v1.sig` | Alice's version 1 keys |
| `bob.pub` | Bob's version 2 public key |
| `carol-v1.pub` | The version 1 public key of Carol, who stays on version 1 |
| `report.pdf` | A file to send |
| `archive.qle` | An existing version 1 file |

## 5. Step by step

### 5.1 Recipients: publish your version 2 keys

```bash
qle pub me.key > me.pub
```

```bash
qle sigpub me.key > me.sig
```

Each command also prints the key's fingerprint. Give `me.pub` to the people who encrypt
to you, and `me.sig` to the people who check what you sign. Each of them can run
`qle fingerprint me.pub` or `qle fingerprint me.sig` on what they received and compare
the result with yours, in person or by phone.

If a correspondent already holds your version 1 signing key, obtained through a channel
they trusted, you can send them the new keys in a version 1 file that you sign. The
signature is checked with the key they already trust:

```bash
qle encrypt --format 1 -R alice-v1.pub --sign me.key me.pub me.pub.qle
```

Alice runs this with her own key file and the version 1 signing key she holds for you,
and keeps the output as your version 2 public key:

```bash
qle decrypt -k alice.key --from me-v1.sig me.pub.qle me.pub
```

Do the same for `me.sig`. Your version 1 keys stay valid: files sent to your version 1
public key still open with `me.key`, and the files you signed in version 1 still verify
with `me-v1.sig`. QLE has no way to withdraw a public key, so tell your correspondents
to use the version 2 keys from now on.

### 5.2 Senders: encrypt to version 2 keys

```bash
qle encrypt -R alice.pub report.pdf report.pdf.qle
```

`-R` reads public keys from a file, one per line; `#` starts a comment. For several
recipients, put their keys in one file:

```bash
cat alice.pub bob.pub > team.txt
```

```bash
qle encrypt -R team.txt report.pdf report.pdf.qle
```

To sign, add `--sign me.key`. The file then carries a version 2 signature, made with
ML-DSA-87 and ECDSA P-384, which readers check with `me.sig`:

```bash
qle encrypt -R alice.pub --sign me.key report.pdf report-signed.qle
```

If the tool answers ``public key … is a version 1 key; ask its owner for their version 2
key (`qle pub KEYFILE`), or write a version 1 file with --format 1``, ask for the
version 2 key. Write version 1 only for someone who must stay on it (section 1).

To use a password instead of keys:

```bash
qle encrypt -p report.pdf report.pdf.qle
```

The password is stretched with Argon2id, using 1024 MiB and 3 passes by default;
`--memory` (256 to 2048 MiB) and `--passes` (1 to 4) change that, and whoever
decrypts needs that much memory. A new password must have at least 12 characters and
need at least 10^12 guesses by the zxcvbn estimate, in both versions. This command
prints a passphrase of six words drawn at random from a list of 7,776:

```bash
qle passphrase
```

### 5.3 Readers: the same commands

`qle decrypt` reads both versions with the same key file. To require a sender, give
`--from` the sender's signing key of the file's version: for a version 2 file from
Alice, her version 2 signing key.

```bash
qle decrypt -k me.key --from alice.sig report-signed.qle report.pdf
```

### 5.4 Archives: re-encrypt with `qle reencrypt`

`qle reencrypt` opens INPUT as `qle decrypt` would and writes OUTPUT as a new version 2
file, as `qle encrypt` would, in one pass. The plaintext moves between the two in
memory and is never written to a file. OUTPUT appears only if INPUT decrypted and
verified completely and OUTPUT was written in full.

| To open INPUT | To lock OUTPUT |
|---|---|
| `-k KEYFILE`, or `-p` or `--password-file FILE` | `-r KEY` or `-R FILE` (version 2 public keys), or `--new-password` or `--new-password-file FILE` |
| `--psk-file FILE` if it has a pre-shared key | `--new-psk-file FILE` to give it a pre-shared key |
| `--from SIGNING_KEY` to require a sender | `--sign KEYFILE` to sign it; `--memory`, `--passes` for a new password |

**A file encrypted to your key:**

```bash
qle reencrypt -k me.key -R me.pub archive.qle archive-v2.qle
```

The tool reports `qle: read a version 1 file; wrote a version 2 file`, after the usual
line about the signature. To move the file to a new key at the same time, make the key
and encrypt to it instead:

```bash
qle keygen new.key > new.pub
```

```bash
qle reencrypt -k me.key -R new.pub archive.qle archive-v2.qle
```

**A password file.** The tool asks for the old password, then for the new one twice:

```bash
qle reencrypt -p --new-password archive.qle archive-v2.qle
```

Or read both from files, each holding a password on its first line:

```bash
qle reencrypt --password-file old.pw --new-password-file new.pw archive.qle archive-v2.qle
```

The new password must pass the same test as any new password, even if it is the old
one, so an older password may be refused. This writes a new passphrase to a file that
only you can read:

```bash
(umask 077; qle passphrase > new.pw)
```

A password file is as secret as the password: delete it when you are done. To move a
password file to keys, give `-R` instead of a new password.

**A file with a pre-shared key.** Give the key to open the file, and again to keep it on
the new one:

```bash
qle reencrypt -k me.key --psk-file archive.psk --new-psk-file archive.psk -R me.pub archive.qle archive-v2.qle
```

Without `--new-psk-file` the new file has no pre-shared key, and the tool says
`qle: the input used a pre-shared key and the output does not (use --new-psk-file to
keep one)`. `--new-psk-file` also adds a pre-shared key to a file that had none.

**A signed file.** Name the sender, so that the file is accepted only if that key signed
it. For a version 1 file this is the sender's version 1 signing key:

```bash
qle reencrypt -k me.key --from alice-v1.sig -R me.pub archive.qle archive-v2.qle
```

The new file is not signed, and the tool says `qle: the input was signed, but a
signature cannot be carried over to a new file: the output is not signed (use --sign
to sign it yourself)`. To sign it with your own key:

```bash
qle reencrypt -k me.key --from alice-v1.sig -R me.pub --sign me.key archive.qle archive-v2.qle
```

It is then checked with `--from me.sig`, and it says that you signed it, not Alice
(section 7).

**Many files.** This re-encrypts every `.qle` file in the current directory into `v2/`
and stops at the first one that fails, for example one that needs a password or a
pre-shared key:

```bash
mkdir v2
```

```bash
for f in *.qle; do qle reencrypt -k me.key -R me.pub "$f" "v2/$f" || break; done
```

## 6. Check the new file before deleting the original

First check that the new file is version 2. This prints `QLE2`:

```bash
head -c 4 archive-v2.qle && echo
```

Then decrypt the new file with exactly the credentials you will use from now on (the
new key, password or pre-shared key, and `--from me.sig` if you signed it), and compare
it with the original. This writes two plaintext copies, so do it where you would be
willing to decrypt the file anyway, in a directory only you can read. On Linux, a
directory under `/dev/shm` is held in memory rather than on disk.

```bash
mkdir -m 700 check
```

```bash
qle decrypt -k me.key archive.qle check/old
```

```bash
qle decrypt -k me.key archive-v2.qle check/new
```

```bash
cmp check/old check/new && echo identical
```

If the original has a pre-shared key, add `--psk-file` to the first `qle decrypt`; if
the new one has one, to the second. Then remove the plaintext copies. `rm` does not
overwrite the data on the disk.

```bash
rm -r check
```

Delete the original only once the new file is in your backups, and once everyone who
must read it has a tool that reads version 2 and the new password or pre-shared key:

```bash
rm archive.qle
```

## 7. What `qle reencrypt` does and does not do

It does:

- read version 1 or version 2, and always write version 2;
- check everything that `qle decrypt` checks, including the signature of a signed file
  and the sender given with `--from`, before the new file appears;
- encrypt under a new random file key, so the new file shares no key with the old one;
- leave the input untouched, and never replace an existing file;
- say which versions it read and wrote, and warn when a signature or a pre-shared key
  is not carried over, or when `--sign` replaces the original signer.

It does not:

- **keep the original signature.** A signature covers the header MAC of the file it was
  made for (SPEC.md section 9, R-41), so it cannot be moved to a new file. The tool
  verifies the signature, prints the signer's fingerprint (or checks the key given
  with `--from`), and writes an unsigned file. With `--sign KEYFILE` it signs the new
  file with that key instead, and says that the original signer's signature was
  replaced. Such a signature shows that you vouched for the content when you re-encrypted it, not that
  the original sender wrote it. If the original signature matters as evidence, keep
  the original file: it is the only place where that signature exists.
- **check who signed unless asked.** Without `--from` it accepts a file signed by any
  key, and an unsigned file, as `qle decrypt` does. Give `--from` before you vouch for a
  file with `--sign`.
- **keep a pre-shared key** unless you give `--new-psk-file`.
- **reuse the old password.** You give the new password separately, and it must pass
  the test for new passwords.
- **write version 1.** It refuses `--format` and `--iterations`.
- **change other copies of the old file.** Copies in backups, mail, cloud version
  history, with other recipients, or recorded by someone who collects encrypted files
  to decrypt later, remain version 1 files, exactly as strong as before.
- **change who can read the file.** The people who could open the old file keep their
  copies; the new file opens for the keys, password and pre-shared key you give it.

## 8. How long version 1 files remain readable

No end date has been set. The `qle` tool reads both versions. The version 2
specification says that a reader that supports version 2 SHOULD also read version 1
(SPEC.md section 12), and version 1 is kept so that existing files can still be opened
(SPEC-V1.md, status note). The known-issues register records the same: version 1 files
remain readable, with no end date (KNOWN-ISSUES section 11).

That is not a promise. QLE is a draft, and the changelog's stability policy says that
until a version is declared stable, files written by one draft may not be readable by
the next. Keep a copy of a tool that reads your files, or the commit it was built from,
for as long as you keep version 1 files, or re-encrypt them.

## 9. Checklist

- [ ] Build the tool; `qle --version` says it reads versions 1 and 2.
- [ ] Make sure everyone who must read your files has such a tool.
- [ ] Publish your version 2 public key and signing public key (`qle pub`,
      `qle sigpub`), through channels your correspondents trust.
- [ ] Obtain your correspondents' version 2 keys the same way.
- [ ] Encrypt new files to version 2 keys, the default. Use `--format 1` only where only
      NIST-approved algorithms are allowed, and then use a pre-shared key for
      long-lived files.
- [ ] List your existing files by version: `head -c 4 FILE` prints `QLE1` or `QLE2`.
- [ ] Re-encrypt long-lived version 1 files with `qle reencrypt`. Keep pre-shared keys
      with `--new-psk-file`; name senders with `--from`; sign with `--sign` only if you
      vouch for the content.
- [ ] Check that each new file opens with the new credentials and matches the original.
- [ ] Delete an original only once the new file is backed up. Copies elsewhere remain
      version 1.
- [ ] Delete password files and plaintext copies made for checking.
