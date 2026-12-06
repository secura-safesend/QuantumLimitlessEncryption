# QLE key combiner: the security argument

> **Status, 6 December 2026.** This is an AI-assisted analysis, not an independent expert
> review or a formal proof. It is an argument written for an external cryptographer to
> check. It is not machine-checked, and no cryptographer has checked it yet.
>
> It covers how QLE turns the component shared secrets into the key that wraps the file
> key, in both versions:
>
> - version 1 ([`SPEC-V1.md`](SPEC-V1.md) section 5.1): P-384 ECDH and ML-KEM-1024;
> - version 2 ([`SPEC.md`](SPEC.md) section 5.1): the same, plus FrodoKEM-1344-SHAKE.
>
> It also covers how the combiner relates to the pre-shared key and to the password mode
> (sections 5.2 and 5.4 of both specifications). It checks whether the Rust library and the
> Python reference compute what the specifications say.
>
> It does not cover the security of the components themselves, the payload encryption,
> the header MAC as a MAC, signatures or side channels.
>
> Steps marked *(own reasoning)* are this document's own and are not taken from a
> published result. They are the first things to check. Section 10 lists the sources and
> says which ones were actually read.

## Summary

- **No published proof covers QLE's combiner as it stands.** Two published proofs come
  close:
  - the analysis of the CFRG "UG" construction in StarFortress, for the case in which only
    P-384 holds;
  - the KEM-combiner theorem of Giacon, Heuer and Poettering (GHP18), for the cases in
    which only a lattice KEM holds.

  Each needs adaptations, listed in section 3. This document argues them but does not
  prove them.
- **If only P-384 ECDH holds**, the argument is StarFortress's. It needs the strong
  Diffie–Hellman (SDH) problem to be hard in P-384, with HKDF-SHA-384 modelled as a random
  oracle. It is a result about classical attackers only.
- **If only ML-KEM-1024 holds (or, in version 2, only FrodoKEM-1344)**, the argument is
  GHP18's. It needs the lattice KEM to be IND-CCA and HKDF-SHA-384 to be a *split-key
  pseudorandom function*.
  - That property holds if HKDF-SHA-384 is modelled as a random oracle.
  - Without that idealisation, it needs HMAC-SHA-384 to stay pseudorandom when keyed
    through a 32-byte part of its message. No source we read establishes this.

  Against quantum attackers, this is the weakest point of the argument.
- **Binding.** The wrap key binds every ciphertext, the whole recipient public key and the
  version. This follows from collision resistance of HKDF-SHA-384 and SHA-384, at about the
  2^128 level that a 32-byte output allows. QLE therefore relies neither on ML-KEM's own
  binding properties nor on C2PRI.
- **CFRG's length condition for HKDF holds for the combiner.** The input keying material is
  80 bytes, against 68 and 116, in version 1. It is 112 bytes, against 106 and 154, in
  version 2. The one HKDF call in QLE that fails the condition derives a key from the
  seed, where the condition is not needed.
- **The pre-shared key is not part of the combiner.** It keys the step after the file key.
  - Under the standard assumption that HMAC-SHA-384 is a PRF, it protects the content even
    if every public-key component fails.
  - It does not protect the file key or a password.
- **The implementations match the specifications** in every step examined, in both
  versions (section 2.5).

## 1. Scope, notation and goal

For one recipient, sections 5.1 and 5.3 of each specification define a key-encapsulation
mechanism. This document calls it the **recipient KEM**.

| Part | Version 1 | Version 2 |
|---|---|---|
| Public key | 1665 bytes: `ec_public ‖ kem_public` | 23185 bytes: `ec_public ‖ kem_public ‖ frodo_public` |
| Secret key | the 32-byte seed (section 3 of the specification) | the same seed |
| Ciphertext | a stanza without its wrapped key: 1665 bytes | the same: 23361 bytes |
| Shared secret | `wrap_key`, 32 bytes | `wrap_key`, 32 bytes |

The wrapped key is then a one-time encryption of the file key under `wrap_key`
(section 3.6).

**Notation.**

- `‖` is concatenation.
- HKDF means HKDF-SHA-384, and SHA-384 is written H where that is shorter.
- `Adv` is an attacker's advantage.
- In the tables, "v1" and "v2" are the two format versions.

**Goal.** The goal is IND-CCA security of the recipient KEM, as defined in SP 800-227
section 2.3, Fig. 3. An attacker sees the public key and a challenge ciphertext, together
with either its shared secret or a random string. It may ask for the decapsulation of any
other ciphertext. It must not be able to tell which string it was given.

This target is stronger than QLE strictly needs. A QLE reader never reveals a wrap key: it
reports either success or one generic failure for a whole file (R-06).

**Attackers.** Attackers may be classical or quantum. Even a quantum attacker gets
classical answers from a decrypting system.

**What "holds" means.**

- For ML-KEM-1024 and FrodoKEM-1344, a component holds if it is IND-CCA.
- For P-384, it means that SDH is hard. ECDH whose shared secret is the x-coordinate is not
  itself IND-CCA (section 3.1).

## 2. The construction

### 2.1 HKDF-SHA-384 as QLE uses it

Both versions compute `HKDF(ikm, salt = empty, info, L = 32)` from RFC 5869:

```
PRK      = HMAC-SHA-384(salt, ikm)                                # HKDF-Extract
wrap_key = first 32 bytes of HMAC-SHA-384(PRK, info || 0x01)     # HKDF-Expand: T(1) only
```

**Output.** With L = 32, HKDF-Expand computes only `T(1) = HMAC-Hash(PRK, T(0) | info | 0x01)`
(RFC 5869 section 2.3).

**Salt.** RFC 5869 section 2.2 says an absent salt "is set to a string of HashLen zeros",
which here is 48 zero bytes. HMAC first appends zeros to a short key to fill a block
(RFC 2104 section 2, step 1).

The following therefore all give the same HMAC key:

- the empty string;
- 48 zero bytes;
- SP 800-56C's default salt for HMAC: "an all-zero byte string whose length is equal to
  that of a single input block for the hash function". This is SP 800-56C Rev. 2
  section 5.1, and the block is 128 bytes for SHA-384.

We checked this numerically. QLE's extraction step is therefore SP 800-56C's, with its
default salt.

**Cost of having no salt.** RFC 5869 section 3.1 says that "the use of salt adds
significantly to the strength of HKDF". QLE uses no salt. Section 3.4 discusses what that
costs.

**Block size.** SHA-384 processes 128-byte blocks. In both versions, the whole `ikm` fits
in a single message block after HMAC's key block. Section 3.4.2 relies on this.

### 2.2 Version 1

```
ss_ecdh          = x-coordinate of (eph_secret · recipient ec_public)             # 48 bytes
(ss_kem, kem_ct) = ML-KEM-1024.Encaps(recipient kem_public)                       # 32, 1568 bytes
binding          = SHA-384(eph_public || kem_ct || recipient public_key)          # hashes 3330 bytes
wrap_key         = HKDF(ikm  = ss_ecdh || ss_kem,                                 # 80 bytes
                        salt = empty,
                        info = "QLE1 recipient wrap" || binding,                  # 19 + 48 = 67 bytes
                        L    = 32)
```

| Value | Bytes |
|---|---|
| `eph_public` (uncompressed P-384 point, `0x04 ‖ X ‖ Y`) | 97 |
| `kem_ct` | 1568 |
| Recipient public key (`ec_public ‖ kem_public`) | 97 + 1568 = 1665 |
| Input to `binding` | 97 + 1568 + 1665 = 3330 |
| `ikm` | 48 + 32 = 80 |
| Label `QLE1 recipient wrap` | 19 |
| `info` | 19 + 48 = 67 |
| Stanza (`eph_public ‖ kem_ct ‖ wrapped_key`) | 1713 |

### 2.3 Version 2

```
ss_ecdh              = x-coordinate of (eph_secret · recipient ec_public)         # 48 bytes
(ss_kem, kem_ct)     = ML-KEM-1024.Encaps(recipient kem_public)                   # 32, 1568 bytes
(ss_frodo, frodo_ct) = FrodoKEM-1344-SHAKE.Encaps(recipient frodo_public)         # 32, 21696 bytes
transcript           = SHA-384(eph_public || kem_ct || frodo_ct || recipient public_key)   # hashes 46546 bytes
wrap_key             = HKDF(ikm  = ss_ecdh || ss_kem || ss_frodo,                 # 112 bytes
                            salt = empty,
                            info = "QLE2 recipient wrap P-384 ML-KEM-1024 FrodoKEM-1344-SHAKE"
                                   || transcript,                                 # 57 + 48 = 105 bytes
                            L    = 32)
```

| Value | Bytes |
|---|---|
| `frodo_ct` (`c1 ‖ c2 ‖ salt`, the salt being the last 64 bytes) | 21696 |
| Recipient public key (`ec_public ‖ kem_public ‖ frodo_public`) | 97 + 1568 + 21520 = 23185 |
| Input to `transcript` | 97 + 1568 + 21696 + 23185 = 46546 |
| `ikm` | 48 + 32 + 32 = 112 |
| Label | 57 |
| `info` | 57 + 48 = 105 |
| Stanza | 97 + 1568 + 21696 + 48 = 23409 |

### 2.4 Properties the argument relies on

1. **Fixed lengths.** Within a version, every field has a fixed length. So `ikm` splits
   into its secrets, and `info` into label and hash, without length prefixes.
2. **Secret and public inputs are separated.**
   - Secret values go into `ikm`, and so into the Extract step.
   - Public values go into `info`, and so into the Expand step. They pass through one
     SHA-384 hash, after a label that names the version. In version 2, the label also
     names the components, in order.
3. **The versions are separated three ways.**
   - Their labels differ from the fourth byte on.
   - Their `ikm` lengths differ: 80 and 112 bytes.
   - Their key pairs are derived from the seed under different labels (section 3 of each
     specification).
4. **Fresh randomness for every stanza.**
   - Each stanza gets a new ephemeral scalar. In version 2 this is `Scalar` of 56 random
     bytes, whose bias is below 2^-64 (SPEC section 2). Version 1 says only "fresh".
   - ML-KEM gets 32 random bytes as its message `m`.
   - In version 2, FrodoKEM gets 32 random bytes as `mu` and 64 as its salt (SPEC 5.1,
     R-11).
5. **Decapsulation.**
   - A reader rejects an ephemeral key that is not a valid uncompressed P-384 point. CFRG
     section 4.2 accepts such an explicit rejection: "This operates only on public data
     (the ciphertext), so failing explicitly rather than substituting a pseudorandom shared
     secret is safe."
   - ML-KEM and FrodoKEM reject implicitly.
   - A stanza that fails in any way is skipped. A file that fails gives one generic error
     (SPEC section 8, R-06).
6. **The reader hashes its own public key**, recomputed from its seed. A file never says
   which key a stanza is for, and no public key is read from the file.
7. **Each valid public key has exactly one encoding** *(own reasoning)*:
   - a P-384 point only in uncompressed form, with coordinates below p (R-02, R-02a);
   - an ML-KEM key only if it passes the FIPS 203 check (R-08);
   - every byte string of the right length is a valid FrodoKEM public key (SPEC
     section 3).

   A writer that validates the key, as both specifications require, therefore hashes the
   same bytes that the reader recomputes.

### 2.5 The implementations match the specifications

We compared each step of the combiner, the password wrap and the file-key schedule with
both implementations. **We found no difference.**

| Step | Rust | Python reference | Agrees |
|---|---|---|---|
| HKDF with an empty salt | `hkdf` in [`rust/src/util.rs`](../rust/src/util.rs): `Hkdf::<Sha384>::new(None, ikm)`. The `hkdf` crate (0.13.0 in `rust/Cargo.lock`) uses 48 zero bytes when no salt is given | `hkdf_extract`, `hkdf_expand` and `hkdf` in [`reference/python/qle.py`](../reference/python/qle.py), with 48 zero bytes | yes |
| Combiner, both versions | `recipient_wrap_key` in [`rust/src/wrap.rs`](../rust/src/wrap.rs): secrets in order, SHA-384 of the ciphertexts then the recipient key, the label for the version | `recipient_wrap_key` (v1), `recipient_wrap_key2` (v2) | yes |
| Writer | `make_stanza`: validates the key (`parse_point`, `parse_kem_key`), then hashes the stanza so far and the key bytes it was given | `make_stanza`, `make_stanza2`: hash the key they were given | yes |
| Reader | `open_stanza`: the point must be 97 bytes and start with `0x04`, the library checks the curve, and it hashes `keys.public`, recomputed from the seed | the decryption functions recompute `my_pub` from the seed | yes |
| Ephemeral scalar | `scalar_from_wide` of 56 random bytes, in both versions | v2: `scalar(os.urandom(56))`. v1: the library's own key generation, which SPEC-V1 permits | yes |
| Encapsulation randomness | ML-KEM: 32 bytes from the operating system (`ml_kem_encapsulate`). FrodoKEM: 32-byte `mu` and 64-byte salt | ML-KEM: drawn by the library, as SPEC 5.1 allows ("or from a cryptographic library's generator seeded from it"). FrodoKEM: `os.urandom` | yes |
| Password wrap | `password_wrap_key_v1`, `password_wrap_key_v2` | `password_wrap_key`, `password_wrap_key2` | yes |
| File-key schedule | `file_keys`, `signature_key` in [`rust/src/lib.rs`](../rust/src/lib.rs): `Hkdf::<Sha384>::new(psk, file_key)` | `file_keys`, `file_keys2`, `signature_key` | yes |
| PSK check | `check_psk` (32 bytes, not all zero) | `_check_psk` | yes |

**Test vectors.** The vectors check whole files: 69 cases in
[`vectors/manifest.json`](../vectors/manifest.json) and 97 in
[`vectors/v2/manifest.json`](../vectors/v2/manifest.json). A combiner mistake in an
implementation would make the valid files fail to decrypt.

They do not include:

- known-answer values for the transcript or the wrap key;
- a stanza whose ephemeral point has been negated.

Section 8 suggests both.

## 3. IND-CCA security: which assumption covers which case

### 3.1 The three cases

| Case | Components | Needed of HKDF-SHA-384 | Also needed | Closest published proof | Attackers covered |
|---|---|---|---|---|---|
| A: only P-384 holds (v1, v2) | SDH hard in P-384. The KEMs may be completely broken | that it behaves as a random oracle (it is indifferentiable from one) | SHA-384 collision resistance | StarFortress Theorem 1 | classical only |
| B: only ML-KEM-1024 holds (v1, v2) | ML-KEM-1024 IND-CCA. P-384 and FrodoKEM may be broken | split-key pseudorandomness at the ML-KEM position. The random-oracle model gives it | SHA-384 collision resistance | GHP18 Theorem 1, as followed in StarFortress Theorem 2 and X-Wing Theorem 2 | classical and quantum, if the HKDF property holds against them (section 3.4) |
| C: only FrodoKEM-1344 holds (v2) | FrodoKEM-1344 IND-CCA. The others may be broken | the same, at the FrodoKEM position | SHA-384 collision resistance | as B | as B |

**Case A rests on SDH, not on IND-CCA.** With the x-coordinate as the shared secret, the
points P and −P give the same secret, so ECDH used this way is not IND-CCA.

- CFRG section 6.1.1: "'raw' ephemeral-static Diffie-Hellman, interpreting the ephemeral
  public key as the ciphertext, is not IND-CCA secure".
- SP 800-227 section 5.1.1, of its ECDH-based KEM: "This KEM is not claimed to be
  IND-CCA-secure."
- StarFortress section 4 makes the same point about "x-coordinate truncation".

GHP18's theorem needs an IND-CCA ingredient, so it does not cover case A. StarFortress's
SDH argument does.

**SDH**, as CFRG section 6.1.3 states it: an attacker cannot compute g^xy from g^x and
g^y, even with "an oracle DH(Y, Z) that answers whether Y^x = Z". CFRG cites ABH_21 for its
hardness in P-384, "in the context of classical attackers, without access to quantum
computers".

### 3.2 Case A: only P-384 holds

**The result being adapted.** StarFortress Theorem 1 models H as a random oracle. For the
UG construction it gives:

    Adv^IND-CCA(UG) ≤ 4∆N + 2·Adv^SDH(B)

Here B "performs at most 2qh queries to its own DH oracle". ∆N is the statistical distance
between honestly generated and uniform exponents.

UG computes `H(k1 ‖ k2 ‖ c1 ‖ c2 ‖ pk1 ‖ pk2 ‖ label)`, where k1 is the KEM's key and k2 is
the Diffie–Hellman group element. The proof needs nothing from the KEM.

**Mapping QLE onto UG.**

- Treat ML-KEM as the KEM. In version 2, treat the pair ML-KEM and FrodoKEM as one KEM.
- Treat `HKDF(ikm, info)` as a random oracle on the pair `(ikm, info)`.

**Four adaptations are needed** *(own reasoning)*:

1. **The x-coordinate.** StarFortress's proof uses the group element. QLE uses its
   x-coordinate.
   - At some point the reduction must decide whether a random-oracle query contains the
     right x-coordinate X for a ciphertext point P.
   - To decide, it recovers the at most two points ±Q with x-coordinate X and asks the DH
     oracle about both.
   - This at most doubles the DH-oracle queries.
   - P-384 has cofactor 1, so every valid point is in the prime-order group.
2. **Public values are hashed.** UG puts the ciphertexts and keys into the oracle input in
   the clear. QLE puts their SHA-384 hash into `info`.
   - The reduction computes `info` for every ciphertext it handles: the challenge and each
     decapsulation query.
   - It indexes its tables by `info`, so it can still match oracle queries to ciphertexts.
   - Two different (ciphertext, public key) pairs with the same `info` would be a SHA-384
     collision, so the bound gains a collision term.
3. **Order and number of secrets.** In the random-oracle model, the position of `ss_ecdh`
   in `ikm` does not matter. In version 2, the two KEMs act as one KEM with key
   `ss_kem ‖ ss_frodo`, because case A assumes nothing about it.
4. **The ∆N term.** QLE's scalars are `Scalar` of 56 uniform bytes:
   - the ephemeral scalar in version 2, and also in version 1 in the Rust library;
   - the long-term scalars in both versions, through HKDF from the seed, treating the HKDF
     output as uniform (section 3.5).

   Their distance from uniform on [1, n − 1] is below 2^-64, so 4∆N < 2^-62.
   StarFortress section 5 notes that rejection sampling gives ∆N = 0, and CFRG's concrete
   draft uses rejection sampling for P-384. The term limits what the bound can show. We
   know of no way to exploit it.

**Expected bound.** The resulting bound should have the shape:

    Adv ≤ 4∆N + 2·Adv^SDH(B) + Adv^CR(SHA-384) + (cost of treating HKDF-SHA-384 as a random oracle)

with B making at most about 4qh DH-oracle queries. This has not been written out as a
proof.

**C2PRI is not needed.** X-Wing's Theorem 1 needs the PQ KEM to be C2PRI, because X-Wing
does not hash the ML-KEM ciphertext. QLE hashes it, as UG does. CFRG section 6.4.1: "since
the PQ KEM key and ciphertext are hashed, the C2PRI security of the PQ KEM does not appear
in the bound."

**Classical attackers only.** A quantum computer running Shor's algorithm solves SDH
(CFRG section 6.1.3). Case A is therefore a statement about classical attackers only.

### 3.3 Cases B and C: only a lattice KEM holds

**The result being adapted.** GHP18 Theorem 1: "If the core function used in the parallel
composition is split-key pseudorandom, the parallel combiner yields a CCA-secure KEM if at
least one of the ingredient KEMs is CCA secure."

It holds for any number n of ingredient KEMs. For each index i, the bound is:

    Adv^kind(K) ≤ 2·(Adv^kind(K_i) + Adv^pr(W, i))

GHP18 Fig. 4 defines the **parallel combiner**:

- it runs every ingredient KEM;
- it rejects if any of them rejects;
- otherwise it outputs `W(k1, …, kn, c1 ‖ … ‖ cn)`.

GHP18 section 3 defines **split-key pseudorandomness**. A function of several keys and an
input has the property "if it behaves like a random function if at least one component of
its key is picked uniformly at random (while the other components may be known or even
chosen by the adversary)". In the game of their Fig. 5, the attacker supplies the other key
components on every query and may not repeat an input.

**QLE's core function.**

    W(k_ec, k_kem [, k_frodo], c) = HKDF(k_ec ‖ k_kem [‖ k_frodo], label ‖ SHA-384(c ‖ pk))

Here c is the stanza without its wrapped key.

The ingredients:

- x-only ECDH. It is perfectly correct and rejects invalid points explicitly. It is not
  IND-CCA, but GHP18's argument needs no security property of any ingredient other than
  the one assumed secure.
- ML-KEM-1024 and FrodoKEM-1344, both with implicit rejection.

**Differences from GHP18:**

1. **The recipient public key is part of W's input.** CFRG section 6.4.1 argues that the
   proof "goes through with trivial modifications if the public encapsulation keys are
   included in the KDF", because the reduction chooses those keys itself.
2. **Correctness.** GHP18's proof notes "that the KEMs we consider are perfectly correct".
   ML-KEM and FrodoKEM are not.
   - StarFortress Theorem 2 and X-Wing Theorem 2 follow GHP18's proof and carry a term 2δ,
     where δ is the correctness bound of the KEM assumed secure.
   - QLE needs the same term for ML-KEM-1024 in case B and for FrodoKEM-1344 in case C.
   - We have not taken values of δ from a source read for this analysis.
3. **The ciphertexts enter through SHA-384.** Distinct ciphertexts give distinct HKDF inputs
   unless SHA-384 collides, which adds a collision term.
4. **n = 3 in version 2.** GHP18 covers any n.

**Expected bound.** For i = ML-KEM (case B) or i = FrodoKEM (case C), the expected shape
is:

    Adv ≤ 2·(Adv^IND-CCA(KEM_i) + Adv^skPRF(W, i)) + O(δ_i) + Adv^CR(SHA-384)

**StarFortress and X-Wing.** Their Theorem 2 words the requirement on H as "a secure PRF
… when keyed on k1", with the rest of the input free. For QLE this is the same property as
split-key pseudorandomness at position i.

### 3.4 What is needed of HKDF-SHA-384

#### 3.4.1 In the random-oracle model

CFRG section 6.1.5 requires that "The KDF used with a hybrid KEM MUST be indifferentiable
from a random oracle (RO) [MRH03], even to a quantum attacker".

For HKDF, CFRG cites LBB20 for indifferentiability "under specific constraints":

- HMAC must itself be indifferentiable from a random oracle. For HMAC-SHA-256, CFRG says
  this "has been shown in [DRS_13] when the compression function underlying SHA-256 is a
  random oracle".
- HKDF's internal HMAC calls must have disjoint input domains. QLE meets this (section 5).

What this leaves open for QLE:

- **SHA-384.** No source we read states the HMAC result for SHA-384. In QLE's combiner,
  every HMAC key has a fixed length shorter than a block: 48 bytes for both the zero salt
  and the PRK. That avoids the known weak-key pairs of HMAC (BBGS23 section 1.2). We expect
  the SHA-256 argument to carry over to SHA-384, but have not checked it *(own reasoning)*.
- **Quantum distinguishers.** CFRG cites a quantum indifferentiability result for sponge
  constructions (ACM_25). We found none for HMAC or HKDF over SHA-2.

**Split-key pseudorandomness in the random-oracle model.** GHP18 Lemma 6 shows that
`H(g(k1, …, kn), x)` is split-key pseudorandom, with advantage at most qH·ε, when H is a
random oracle and g is ε-almost uniform. Their Example 3 covers concatenation. For a
uniform 32-byte component, ε ≤ 2^-256 *(own computation)*.

So, in the random-oracle model, cases B and C need nothing more of HKDF.

#### 3.4.2 In the standard model

**Pseudorandomness alone is not enough.** GHP18 Lemma 7 shows that, in the standard model,
`F(g(k), x)` need not be split-key pseudorandom even if F is a PRF. Their counterexample
mixes the keys with XOR. So the argument needs something about how HKDF mixes its keys.

From here on this section is *own reasoning*.

**Decomposition.** Write W as HMAC-SHA-384 under a derived key, truncated to 32 bytes:

    W = HMAC-SHA-384(PRK, info ‖ 0x01)    with    PRK = HMAC-SHA-384(0^48, a ‖ K ‖ b)

where:

- K is the honest 32-byte secret;
- in case B, a = `ss_ecdh` and b = `ss_frodo` (version 2) or empty (version 1);
- in case C, a = `ss_ecdh ‖ ss_kem` and b is empty.

W is split-key pseudorandom at K's position if both of the following hold:

1. **HMAC-SHA-384 with a 48-byte key is a PRF.** BBGS23 Theorem 10 proves PRF security of
   HMAC for keys of any length, from assumptions on the compression function.
2. **The map (a, b) ↦ HMAC-SHA-384(0^48, a ‖ K ‖ b) is a PRF keyed by K.** That is, HMAC
   stays pseudorandom when keyed through a 32-byte part of its message, with the rest
   chosen by the attacker.

**Why these suffice.**

- Replace the PRK step by a random function.
- Use the PRF property of HMAC once for each distinct (a, b).
- In the split-key game the inputs never repeat, so neither do the `info` values, short of
  a SHA-384 collision.

The loss is a factor of at most the number of queries.

**Property 2 is the gap.**

- BBGS23 prove "swap-PRF" security of HMAC, meaning security when keyed through the
  message. Their Theorem 11 covers messages that are uniformly random keys from a
  "feasible" set. QLE's message holds the key together with attacker-chosen bytes, which
  that theorem does not cover.
- On HKDF's extraction mode, BBGS23 write: "Our results do not cover such usage; in
  dual-PRF security, keys are assumed to be uniformly distributed."
- They also say that the salted extraction analysis "does not justify key-combiner usage of
  HMAC in protocols, because here the first input to HMAC may be adversarially
  influenced."

**A plausible route.**

- In both versions, all of `ikm` fits into one message block of SHA-384's compression
  function, after HMAC's key block. In version 1, 80 + 17 ≤ 128. In version 2 the 112 bytes
  fit, and only the padding moves into a further, constant block.
- Property 2 then reduces to a related-key PRF property of the compression function, keyed
  through its message input.
- SHA-384's compression function has the Davies–Meyer form, in which the message is the key
  of a block cipher.
- BBGS23 Proposition 12 shows that a related-key PRP property of that block cipher gives a
  related-key PRF property of the compression function. Their section 7.2 validates their
  own related-key functions in the ideal-cipher model.
- QLE would need the same for the related-key function K ↦ a ‖ K ‖ b ‖ padding. We expect
  the ideal-cipher argument to go through, but we have not proved it.

**Position does not matter.** The whole `ikm` lies in one block, so the honest secret's
position (in the middle in case B, at the end in case C) does not change the kind of
assumption needed.

**A remark in StarFortress.** StarFortress section 5.1 says that HKDF-SHA256 "provides PRF
security under the assumption that HMAC-SHA256 is a secure PRF when keyed with a
high-entropy key". It also says that "Krawczyk's analysis [Kra10] establishes that
HKDF-Expand is a PRF when the input key material has sufficient min-entropy". As we read
it, this concerns one evaluation on high-entropy input. It does not cover the split-key
game, in which the attacker chooses the other parts of `ikm` afresh for each query.

**Constructions with standard-model proofs exist but differ from QLE's.**

- GHP18 section 5's "PRF-then-XOR" construction makes one PRF call per component
  (Lemma 8).
- MSS25 presents a split-key PRF built from t-resilient extractors, "Secure in the standard
  model".

Adopting either would change the format.

#### 3.4.3 Consequences

**Case A** rests on treating HKDF-SHA-384 as a random oracle. Every SDH-based analysis we
read does the same. CFRG section 6.1.5 notes that "the SDH-based IND-CCA analysis of CG in
[XWING], and the corresponding analysis for UG [CG26] relies on the KDF being a RO."

**Cases B and C, classical attackers.** These rest on either that idealisation or
property 2.

**Cases B and C, quantum attackers.** These are the cases that "harvest now, decrypt later"
depends on. Neither route is established:

- the random-oracle route would need a quantum-random-oracle version of GHP18 Lemma 6,
  and quantum indifferentiability of HKDF-SHA-384;
- the standard-model route needs property 2 to hold against quantum attackers that have
  classical access to the decrypting system.

**This is the weakest point of the argument.**

**Passive attackers need less** *(own reasoning)*. Consider an attacker that only records
files and never uses a decrypting system.

- The challenge wrap key is then HKDF evaluated once, at `ikm = a ‖ K ‖ b`.
- K is uniform, and a and b are produced honestly and independently of K.
- A single-point form of property 2 suffices, and it is weaker than the adaptive form
  above.

It is still an assumption about HMAC keyed through part of its message.

### 3.5 Keys derived from one seed

GHP18, StarFortress and X-Wing all assume that the component key pairs are generated
independently. QLE derives them all from one 32-byte seed (section 3 of each
specification).

CFRG's drafts do the same, and section 6.4.1 resolves it by "a standard hybrid argument: by
the PRG security required in Section 6.1.6, the joint distribution of component key pairs
derived from a single seed is computationally indistinguishable from the joint distribution
of independently generated component key pairs."

**HKDF as QLE's PRG.** In QLE the PRG is HKDF.

- Its Extract step is `HMAC(0^48, seed)`: HMAC keyed through a message that is itself a
  uniform 32-byte key.
- BBGS23 Appendix A says that TLS 1.3's `HKDF.Extract(0, PSK)`, with a uniform PSK, is
  covered by their Theorem 11. QLE's Extract step has the same form.
- Expand under the resulting PRK is a PRF (Theorem 10).

The hybrid argument therefore holds for QLE under BBGS23's assumptions *(own reasoning,
applying their results)*.

Two further points:

- **One key-generation call fails the CFRG length condition.** For the label
  `QLE2 keygen FrodoKEM-1344-SHAKE` (31 bytes), `info ‖ 0x01` is 32 bytes, the same length
  as the seed. The condition matters only where HKDF must behave like a random oracle. Key
  generation needs only the PRF properties above. We see no consequence *(own reasoning)*.
- **No component key is shared.** One seed yields the version 1 keys, the version 2 keys and
  the signing keys, each under its own label. No component key is shared between versions
  or used outside QLE's combined KEM. MSS25's extended hybrid notion "captures the case
  where users use the same key pair both standalone and in the combined KEM". QLE does not
  need it.

### 3.6 From one stanza to a file

**The file key is transported with a KEM-DEM construction.** QLE encrypts a random file key
under each wrap key (section 5.3 of each specification). This is the key-transport use of
the KEM-DEM construction in SP 800-227 section 5.2.1: "This same procedure can also be used
to perform key transport by choosing m uniformly at random as the key to be transported."

The data part is:

- AES-256-GCM under a key used exactly once, which is why the zero nonce is safe;
- then the header MAC and the payload, both keyed from the file key.

An IND-CCA KEM combined with such a data part should give an IND-CCA file format. This is
the standard composition argument, but we have not written it out for QLE *(own
reasoning)*.

**Many stanzas.** One file key is wrapped for up to 1024 recipients, each with its own
encapsulation.

- A hybrid argument over the stanzas loses up to a factor of their number.
- Many files and users add the usual multi-user loss.
- StarFortress says that by including all public key material "we mitigate
  multi-target/multi-user attacks [GHS25]". QLE includes the whole public key, but we have
  not derived a bound.

**What the reader reveals.** A reader tries every stanza and reports one generic error
(SPEC section 8, R-06). That gives an attacker at most one bit per file it submits, far
less than a KEM decapsulation oracle gives.

**Wrong-key unwraps.** AES-GCM is not key-committing. A writer can therefore craft a wrapped
key that opens under several wrap keys, each time to a different file key. The header MAC
then accepts at most one of them (R-20; KNOWN-ISSUES 4.2). This lies outside the combiner
and is not analysed here.

## 4. Binding

### 4.1 What the wrap key depends on

`wrap_key` is a function of:

- the shared secrets;
- every ciphertext component, in full;
- the recipient's whole public key;
- the version, and in version 2 the suite, through the label.

Suppose two decapsulations give the same wrap key, but their (ciphertext, public key) pairs
differ. Then one of these must have happened *(own reasoning, following CFRG
section 6.4.2)*:

- HKDF-SHA-384, with its 32-byte output, collided on two different `(ikm, info)` pairs; or
- SHA-384 collided on two different transcripts.

### 4.2 Binding notions

CFRG section 6.1.4 uses the framework of CDM23. Its notions are written X-BIND-P-Q, where:

- "P-Q means that given the value P, it is hard to produce another Q that causes Decaps to
  succeed";
- X is the attacker model:
  - HON: the attacker never sees the decapsulation key;
  - LEAK: the attacker "has access to the honestly-generated decapsulation key";
  - MAL: the attacker "can choose or manipulate the keys used by the victim".

CFRG section 6.2.2 targets LEAK-BIND-K-CT and LEAK-BIND-K-PK. Section 6.4.2 justifies them
for its UK construction by collision resistance alone. For example, section 6.4.2.2.1:
"Claim: If KDF is collision-resistant, then UK is LEAK-BIND-K-CT."

What follows for QLE:

- **LEAK-BIND-K-CT and LEAK-BIND-K-PK.** QLE meets both by the same argument, with SHA-384's
  collision resistance added for the hash in `info`.
- **MAL-BIND-K-CT and MAL-BIND-K-PK** *(own reasoning)*. The argument extends to these.
  - It uses only how a reader computes the wrap key.
  - A QLE secret key is just a seed, from which the reader recomputes its public key.
  - A maliciously chosen seed still determines exactly one public key, and that is the key
    the reader hashes.

  Whether CDM23's MAL games need adapting to keys that are only seeds should be checked.
- **Component binding is not relied on.** ML-KEM alone does not bind at MAL level. CFRG
  says that "ML-KEM provides only LEAK-level binding [SCHMIEG2024]", and SCHMIEG2024 is
  titled "Unbindable Kemmy Schmidt: ML-KEM is neither MAL-BIND-K-CT nor MAL-BIND-K-PK".
  QLE does not rely on ML-KEM's binding, nor on FrodoKEM's, because every ciphertext and
  the public key enter the derivation directly.
- **Strength.** A generic collision search costs about 2^128 work on a 32-byte output and
  about 2^192 on SHA-384. Binding is therefore at the 128-bit level, below the
  confidentiality targets. The same holds for any combiner with a 32-byte output,
  including CFRG's (Nss = 32) and X-Wing's.

### 4.3 What binding buys, and what it does not

**It buys:**

1. **Protection against the "pedestrian combiner" attack** (X-Wing section 3). That attack
   uses a second ciphertext that gives the same component secret, and for P-384 one always
   exists: −P has the same x-coordinate as P. Without the transcript, a stanza with −P in
   place of P would give the same wrap key.
2. **No need for C2PRI.** StarFortress section 1 says: "because UG hashes the KEM
   ciphertext we need not reduce to ciphertext preimage resistance (C2PRI)". The same
   holds for QLE. CFRG's concrete MLKEM1024-P384 and X-Wing leave the ML-KEM ciphertext
   out and rely on C2PRI instead.
3. **The protocol-level attacks CFRG names**: "key confusion attacks [FG24] or KEM
   re-encapsulation attacks [BJKS24]". CFRG says that "The LEAK-BIND-K-PK and
   LEAK-BIND-K-CT properties prevent these attacks at the level of the hybrid KEM". In
   QLE, a wrap key belongs to one stanza and one recipient key. The same stanza gives
   unrelated wrap keys under different recipient keys.
4. **Separation of the versions.** A version 1 stanza cannot yield a version 2 wrap key, or
   the reverse, short of a collision.

**It does not buy:**

1. **Key commitment of the file-key wrap.** AES-GCM can still open one wrapped key under
   several wrap keys. The header MAC is what commits to the file key (R-20).
2. **Authentication.** Anyone with a public key can make a valid stanza (R-32). Only a
   signature says who wrote a file.
3. **Anything once a recipient's seed is known.**

## 5. The CFRG condition for HKDF

CFRG section 6.1.5 asks that the inputs of HKDF's internal HMAC calls be disjoint. By
length alone, "it suffices that len(IKM) differs from len(info) + 1 and from len(info) + 1
+ len(HMAC output)". It adds: "This MUST be enforced by the concrete instantiations that
use HKDF as a KDF."

For SHA-384, the HMAC output is 48 bytes.

| HKDF call | len(IKM) | len(info) | len(info) + 1 | len(info) + 1 + 48 | Condition |
|---|---|---|---|---|---|
| **v1 recipient wrap** | **80** | 19 + 48 = 67 | **68** | **116** | holds |
| **v2 recipient wrap** | **112** | 57 + 48 = 105 | **106** | **154** | holds |
| v1 password wrap | 64 | 18 | 19 | 67 | holds |
| v2 password wrap | 64 | 27 | 28 | 76 | holds |
| header MAC key (v1, v2) | 32 | 15 | 16 | 64 | holds |
| payload key (v1, v2) | 32 | 12 + 48 = 60 | 61 | 109 | holds |
| signature key (v1, v2) | 32 | 18 + 48 = 66 | 67 | 115 | holds |
| v1 keygen, v1 signing keygen | 32 | 11; 19 | 12; 20 | 60; 68 | holds |
| v2 keygen: P-384, ML-KEM-1024, ML-DSA-87, ECDSA P-384 | 32 | 17, 23, 21, 23 | 18, 24, 22, 24 | 66, 72, 70, 72 | holds |
| v2 keygen: FrodoKEM-1344-SHAKE | 32 | 31 | **32** | 80 | **fails** (harmless, section 3.5) |

Notes:

- **Only the recipient wrap needs the condition.** That is the only call in which HKDF acts
  as a combiner that the argument treats as a random oracle. The file-key schedule uses the
  pre-shared key as salt and needs only the PRF properties of section 7.
- **The third domain never arises in the wrap.** With L = 32, the wrap computes only T(1),
  so the domain `m ‖ info ‖ i` for i ≥ 2 does not occur. Its length condition holds
  anyway.
- **The mapping is injective, up to SHA-384 collisions.** CFRG also asks that the mapping
  to HKDF's inputs be defined "in such a way that no input value will ever map to colliding
  IKM and info values". In QLE every field has a fixed length, and the public values enter
  through SHA-384. So two different inputs share `(ikm, info)` only if SHA-384 collides.
- **QLE uses both a label and fixed lengths.** CFRG section 6.5.1 calls length-based
  separation "brittle and prone to misuse" and favours explicit labels. QLE uses both: a
  label at the front of every `info`, and fixed lengths. We checked that no QLE label is a
  prefix of another.

## 6. Comparison with standards and drafts

### 6.1 Overview

| Design | KDF | Secrets, in order | Ciphertexts in the KDF | Public keys in the KDF | Label | Components | Security argument |
|---|---|---|---|---|---|---|---|
| QLE v1 | HKDF-SHA-384, empty salt | ECDH (48), ML-KEM (32) | all, through SHA-384 in `info` | the whole key, through SHA-384 in `info` | prefix of `info` | 2 | this document; none published |
| QLE v2 | the same | ECDH, ML-KEM, FrodoKEM | all, through SHA-384 | the whole key, through SHA-384 | prefix naming the suite | 3 | this document; none published |
| CFRG UG (draft -12) | KDF that must be indifferentiable from a random oracle | PQ, then traditional | both, in the clear | both, in the clear | suffix | 2 | StarFortress Theorems 1 and 2 |
| CFRG concrete MLKEM1024-P384 (draft -04; CG framework) | SHA3-256 | ML-KEM, then the P-384 x-coordinate | the P-384 one only | the P-384 one only | suffix `MLKEM1024-P384` | 2 | X-Wing Theorems 1 and 2 (needs C2PRI) |
| X-Wing | SHA3-256 | ML-KEM, X25519 | the X25519 one only | the X25519 one only | 6-byte prefix | 2 | X-Wing Theorems 1 and 2 |
| ETSI CatKDF, `HKDFwSHA384_P384_ML-KEM-1024` | HKDF with salt = label, info = context | `psk ‖ k1 ‖ k2`, P-384 first | in the context (MB), hashed with 4-byte length prefixes | in the context (MA) | as the salt | 2 | stated in informative Annex B (random-oracle model) |
| SP 800-227 example (15), `KeyCombineCCA_H` | one-step KDF with a SHA-3 hash | K1, K2 | both | both | `domain_sep` | 2, extendable | GHP18, cited by NIST, random-oracle model |
| SP 800-56C hybrid secret | approved one-step or two-step KDF | approved Z first, then T | optional, via FixedInfo | optional, via FixedInfo | via FixedInfo | 2 or more | an approval, not a proof |
| RFC 10024 `SecP384r1MLKEM1024` | TLS 1.3 key schedule | ECDH x-coordinate (48), ML-KEM (32) | through the TLS transcript | through the TLS transcript | TLS labels | 2 | relies on the TLS transcript |

### 6.2 Differences that matter

- **Input set.** QLE version 1 hashes the same inputs as UG: both secrets, both ciphertexts,
  both public keys and a label. Version 2 extends this to three components.
  - CFRG section 8 excludes that: "this document restricts the scope to two components".
  - SP 800-227 section 4.6.1 says the construction "can be extended in the obvious way" to
    more than two component KEMs.
- **Against UG.** QLE hashes the public values with SHA-384 and puts them in `info`. It uses
  HKDF-SHA-384 rather than SHA3-256; KNOWN-ISSUES 3.2 gives the reason, the CNSA 2.0 hash
  list.
- **Against CatKDF.** Besides QLE's empty salt and the lack of length prefixes, there are
  further differences:
  - CatKDF uses the label as salt.
  - It hashes `info`, then the public keys (MA), then the responses (MB), each with a 4-byte
    length. QLE hashes the ciphertexts before the public key.
  - It puts the pre-shared key into the KDF secret.
  - It combines a pair of schemes.
- **Order.**
  - QLE puts ECDH first. This matches SP 800-56C's `Z′ = Z ‖ T` and RFC 10024. RFC 10024
    section 5 says SP 800-56C approves HKDF with two secrets "with the condition that the
    first one is computed by a FIPS-approved key-establishment scheme".
  - SP 800-227 section 4.6.2 (September 2025) approves the combiner "if at least one shared
    secret (i.e., S_j for some j)" comes from an approved scheme, and adds that
    "extraction is performed with all shared secrets as the input". QLE does extract from
    all of them.
  - In version 2, the two NIST-approved secrets come first. QLE makes no compliance claim.
- **Label.** SP 800-227 section 4.6.3 says that `domain_sep` "should be used to uniquely
  identify the composite scheme in use (e.g., Π1, Π2, order of composition, choice of
  parameter set, key combiner, KDF)".
  - QLE's version 2 label names the components in order.
  - The KDF and the combiner are fixed only by the version prefix, which suffices because
    each version has exactly one suite.
  - The version 1 label names no component, but `QLE1` fixes the suite in the same way.
- **ETSI's claim.** ETSI's Annex B states: "The CatKDF schemes are IND-CCA secure in the
  random oracle model as long as at least one of the underlying schemes is One Way under
  Chosen-Ciphertext Attacks (OW-CCA)." *(own reasoning)* If the ECDH secret is the
  x-coordinate, as in QLE, the ECDH scheme is not OW-CCA in the usual sense: decapsulating
  −P returns the challenge secret. So in the case where only P-384 holds, that statement as
  worded would not apply. Case A needs SDH (section 3.2).

### 6.3 Does any proof carry over?

**No proof carries over verbatim.**

| Source | What carries over to QLE | What does not |
|---|---|---|
| GHP18 Theorem 1 | the structure of the argument for cases B and C | QLE's version differs in four ways (section 3.3). The split-key property is known for HKDF-SHA-384 only in the random-oracle model |
| StarFortress Theorem 1 | the structure of the argument for case A | QLE's version differs in four ways (section 3.2): an x-only secret, hashed public values, HKDF in place of the oracle, and a third component |
| StarFortress Theorem 2, X-Wing Theorem 2 | as GHP18 | they assume a PRF keyed on k1, which comes before every attacker-influenced input. QLE's honest key comes after `ss_ecdh`. This makes no difference in the random-oracle model; for the standard model, see section 3.4.2 |
| X-Wing Theorem 1 | nothing directly | it needs C2PRI because X-Wing does not hash the ML-KEM ciphertext |
| CFRG binding claims | collision resistance gives LEAK binding (section 4) | none |
| ETSI Annex B | nothing | a statement with no proof given; a different construction; its OW-CCA premise fails for x-only ECDH |
| SP 800-227, SP 800-56C | an approval pattern that QLE version 1 fits in form | an approval is not a proof. SP 800-227 cites GHP18 for SHA-3 in the random-oracle model, and QLE makes no compliance claim |
| RFC 10024 | nothing | its section 6: "The security analysis relies crucially on the TLS 1.3 message transcript, and one cannot assume a similar hybridization is secure in other protocols." |

## 7. The pre-shared key and the password mode

### 7.1 Where the pre-shared key enters

Section 5.4 of each specification, written as HMAC:

```
prk         = HMAC-SHA-384(psk, file_key)    # HKDF-Extract; with no PSK, the key is 48 zero bytes
mac_key     = HKDF-Expand(prk, "QLEn header mac", 48)
payload_key = HKDF-Expand(prk, "QLEn payload" || header_mac, 32)
sig_key     = HKDF-Expand(prk, "QLEn signature key" || header_mac, 32)
```

**The pre-shared key is not an input to the combiner.** The wrap key, and so the file key,
are protected only by the recipient KEM or by the password.

What the pre-shared key protects is everything keyed from `prk`: the header MAC, the
payload and the signature block.

### 7.2 Which secret carries the security

This is the "dual" use that BBGS23 describe: "(1) if K1 is good (uniformly random and
unknown to the attacker) then so is K regardless of K2 and (2) vice versa."

**The pre-shared key is secret, and the file key is known.** This would happen, for
example, after every public-key component is broken.

- `prk` is then HMAC keyed in the usual way by a uniform 32-byte key, on inputs the
  attacker may choose by crafting files.
- That is the ordinary PRF property, which BBGS23 Theorem 10 proves for keys of any length
  from assumptions on the compression function. The expansions under `prk` are then PRFs
  too.
- So the content stays confidential, and the header and payload unforgeable, as long as
  HMAC-SHA-384 is a PRF and AES-256-GCM is secure.

This is the best-supported assumption in this document.

**The file key is secret, and the pre-shared key is known or absent.**

- `prk` is then HMAC keyed through its message, which is a uniform 32-byte key.
- That is BBGS23's swap-PRF case, covered by Theorem 11 for keys of a fixed length.
- The theorem allows the attacker to choose the first input.

### 7.3 The all-zero pre-shared key

BBGS23 section 1.2 points out that HMAC has weak key pairs: two keys shorter than a block,
one equal to the other followed by zero bytes, give the same HMAC.

A 32-byte all-zero pre-shared key and the 48-byte zero salt used when there is none form
such a pair. An all-zero key would therefore act exactly like no key.

Both versions reject it (SPEC 5.4; `check_psk` in Rust, `_check_psk` in Python).

All other pre-shared keys have the same 32-byte length, so no other such pair exists among
them, nor with the zero salt *(own reasoning)*.

### 7.4 Contrast with CatKDF

CatKDF puts the pre-shared key into the KDF secret (`psk ‖ k1 ‖ k2`), so the key protects
the derived key directly.

QLE instead keeps the combiner a function of the public-key components alone, and brings in
the pre-shared key one step later. As a result:

- with a pre-shared key, breaking every public-key component reveals the file key but not
  the content;
- the pre-shared key does not make the wrap key harder to find;
- a guessable pre-shared key gives no protection (SPEC 5.4).

### 7.5 The password mode

There is no combiner in password mode:

    wrap_key = HKDF(stretched, empty, label, 32)

Here `stretched` is the 64-byte output of PBKDF2-HMAC-SHA-512 in version 1, or of Argon2id
in version 2. HKDF only derives a key from that single secret.

Security rests on the password's entropy and on the cost of each guess.

A guess can be checked against the AES-GCM tag of the wrapped key without the pre-shared
key. As SPEC 5.4 says, "in password mode a guessed password can be confirmed from the
wrapped file key alone, without the pre-shared key."

With a pre-shared key, a password found this way yields the file key but not the content.

## 8. Open questions for an external reviewer

1. **HKDF-SHA-384 as a random oracle.**
   - Does LBB20's result cover QLE's HKDF calls with the lengths in section 5, combined
     with an indifferentiability result for HMAC-SHA-384 with fixed-length keys? (CFRG cites
     DRS_13 only for SHA-256.)
   - Is anything known for quantum distinguishers?
2. **Property 2 of section 3.4.2.**
   - Is (a, b) ↦ HMAC-SHA-384(0^48, a ‖ K ‖ b) a PRF keyed by the 32-byte K, under a stated
     related-key assumption on SHA-384's compression function or its block cipher? This
     would follow the approach of BBGS23 Proposition 12 and section 7.2.
   - Does it hold against quantum attackers with classical access to the oracle?
   - Is the decomposition in section 3.4.2 correct?
3. **Quantum random oracles.** Does GHP18 Lemma 6 hold in the quantum random-oracle model,
   with a comparable bound?
4. **Case A.** Is the adaptation of StarFortress Theorem 1 in section 3.2 correct and
   complete? It must handle:
   - x-coordinate secrets;
   - public values hashed into `info`;
   - HKDF in place of the random oracle;
   - three components;
   - ∆N below 2^-64.
5. **Cases B and C.** Is the adaptation of GHP18 Theorem 1 in section 3.3 correct and
   complete? It must handle:
   - the public key in the input;
   - hashed ciphertexts;
   - imperfect correctness;
   - implicit rejection in the lattice KEMs and explicit rejection in ECDH.
6. **Binding.** Do MAL-BIND-K-CT and MAL-BIND-K-PK hold as argued in section 4.2, given
   that secret keys are seeds and readers recompute their public keys?
7. **One seed.** Is the hybrid argument of section 3.5 sound for QLE's derivations?
   - In version 1, one 120-byte output is split.
   - In version 2, each key has its own label.
   - The same seed serves both versions and the signing keys.

   Is the length coincidence of the FrodoKEM key-generation label harmless?
8. **Many recipients and files.**
   - What are the losses for up to 1024 stanzas per file, and for many files and users?
   - Does binding the whole public key give the multi-target protection StarFortress
     describes for UG?
   - Does a reader that tries every stanza and reports one error give an attacker anything
     beyond the IND-CCA model?

**Two practical additions to the test vectors**, in both versions' manifests:

- known-answer values for the transcript and the wrap key of each stanza;
- a file whose ephemeral point has been negated, with the header MAC recomputed. It must
  fail to open, because it exercises exactly the property the transcript provides.

## 9. What would have to fail for a file to be opened

"Breaking" a component for a stanza means computing its shared secret for that stanza.
That can be done by recovering the recipient's key for that component, or by solving the
underlying problem for that ciphertext.

| File | To read the content, an attacker must… |
|---|---|
| Version 1, to public keys, no pre-shared key | break **both** P-384 ECDH **and** ML-KEM-1024 for one stanza |
| Version 2, to public keys, no pre-shared key | break **all three**: P-384 ECDH, ML-KEM-1024 **and** FrodoKEM-1344, for one stanza |
| Either version, to public keys, with a pre-shared key | do the above to learn the file key, **and** learn the pre-shared key (or break HMAC-SHA-384 as a PRF keyed by it) |
| Password, no pre-shared key | guess the password. Each guess costs one PBKDF2 (version 1) or Argon2id (version 2) run, then an AES-GCM check |
| Password, with a pre-shared key | guess the password **and** learn the pre-shared key |

In every mode, any one of the following would also be enough:

- a break of AES-256-GCM, in the key wrap or the payload;
- a failure of HKDF-SHA-384, HMAC-SHA-384 or SHA-384 of the kind that sections 3 and 7
  assume does not happen;
- a flaw in an implementation or in its random generator, such as a predictable ephemeral
  key, encapsulation randomness or file key;
- a recipient's seed being obtained (THREAT-MODEL, R-33).

Notes:

- **One stanza is enough.** A file is only as strong as its weakest recipient key.
- **Quantum attackers.** A large quantum computer breaks P-384 ECDH. Against such an
  attacker:
  - a version 1 file rests on ML-KEM-1024 alone;
  - a version 2 file rests on ML-KEM-1024 or FrodoKEM-1344.

  Both rest on cases B and C, whose assumption on HKDF-SHA-384 is open for quantum
  attackers (section 3.4.3).
- **All components share one seed.** All of a recipient's component keys come from one
  seed, so a seed from a weak generator defeats every component at once.
- **Scope.** This section is about confidentiality. Integrity and authenticity are outside
  this document's scope.

## 10. Sources

### 10.1 Read for this analysis

Only these were read. Statements attributed to them above are quoted or paraphrased from
these copies.

- **[RFC5869]** H. Krawczyk, P. Eronen, "HMAC-based Extract-and-Expand Key Derivation
  Function (HKDF)", RFC 5869, May 2010. <https://www.rfc-editor.org/rfc/rfc5869.txt>.
  Used for: the definition, the default salt (2.2), the output blocks (2.3) and the salt
  remark (3.1).
- **[RFC2104]** H. Krawczyk, M. Bellare, R. Canetti, "HMAC: Keyed-Hashing for Message
  Authentication", RFC 2104, February 1997. <https://www.rfc-editor.org/rfc/rfc2104.txt>.
  Used for: zero-padding of short keys (section 2).
- **[CFRG]** D. Connolly, R. Barnes, P. Grubbs, "Hybrid PQ/T Key Encapsulation Mechanisms",
  draft-irtf-cfrg-hybrid-kems-12, 6 July 2026.
  <https://www.ietf.org/archive/id/draft-irtf-cfrg-hybrid-kems-12.txt>. Used for:
  - the combiners (5.1.3);
  - nominal groups (4.2);
  - security notions (6.1.1 to 6.1.5);
  - goals (6.2);
  - analyses (6.4);
  - domain separation (6.5.1);
  - scope (8).
- **[CFRG-C]** D. Connolly, R. Barnes, "Concrete Hybrid PQ/T Key Encapsulation
  Mechanisms", draft-irtf-cfrg-concrete-hybrid-kems-04, 6 July 2026.
  <https://www.ietf.org/archive/id/draft-irtf-cfrg-concrete-hybrid-kems-04.txt>. Used for:
  the P-384 nominal group (x-coordinate secret, rejection sampling) and MLKEM1024-P384.
  The current version was confirmed at
  <https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/>.
- **[GHP18]** F. Giacon, F. Heuer, B. Poettering, "KEM Combiners", PKC 2018, the authors'
  copy. <https://pure.royalholloway.ac.uk/ws/portalfiles/portal/29298086/kemcom.pdf>.
  Used for:
  - the parallel combiner (Fig. 4);
  - split-key pseudorandomness (Fig. 5);
  - Theorem 1, Lemmas 6 to 8 and Example 3;
  - the standard-model construction (section 5).
- **[XWING]** M. Barbosa, D. Connolly, J. D. Duarte, A. Kaiser, P. Schwabe, K. Varner,
  B. Westerbaan, "X-Wing: The Hybrid KEM You've Been Looking For", IACR Communications in
  Cryptology 1(1), <https://doi.org/10.62056/a3qj89n4e>, read at
  <https://cic.iacr.org/p/1/1/21/pdf>. Used for: the pedestrian combiner (section 3),
  Theorems 1 to 3 and the combiner (Definition 8).
- **[SF]** D. Connolly, P. Grubbs, "StarFortress: Hybrid KEMs with Diffie-Hellman
  Inlining", IACR Communications in Cryptology 3(1), <https://doi.org/10.62056/ahmp-49p1>,
  read at <https://cic.iacr.org/p/3/1/25/pdf>. Used for:
  - the UG construction;
  - Theorems 1 and 2;
  - x-coordinate truncation (section 4);
  - binding (4.3);
  - instantiation remarks (section 5).
- **[BBGS23]** M. Backendal, M. Bellare, F. Günther, M. Scarlata, "When Messages Are Keys:
  Is HMAC a Dual-PRF?", CRYPTO 2023; full version dated 3 March 2024, read at
  <https://par.nsf.gov/servlets/purl/10493803>. Used for:
  - the usage and HKDF remarks (section 1);
  - weak key pairs (1.2);
  - Theorems 10 and 11;
  - Proposition 12 and section 7.2;
  - Appendix A.
- **[MSS25]** L. Millerjord, D. Stebila, C. Steckel, "Split-key PRFs and a new notion for
  hybrid KEM security", slides, NIST, 2025.
  <https://csrc.nist.gov/presentations/2025/split-key-prfs>, PDF at
  <https://csrc.nist.gov/csrc/media/Presentations/2025/split-key-prfs/images-media/split-key-prfs.pdf>.
  Used for: the standard-model split-key PRF and the extended hybrid notion. Only the
  slides were read, not a paper.
- **[SP800-227]** NIST SP 800-227, "Recommendations for Key-Encapsulation Mechanisms",
  September 2025.
  <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf>. Used for:
  - IND-CCA (2.3);
  - composite KEMs (4.6.1 to 4.6.3);
  - ECDH-KEM (5.1.1);
  - KEM-DEM (5.2.1).
- **[SP800-56C]** NIST SP 800-56C Rev. 2, "Recommendation for Key-Derivation Methods in
  Key-Establishment Schemes", August 2020.
  <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Cr2.pdf>. Used for:
  the hybrid secret `Z′ = Z ‖ T` (section 2) and the default salt (5.1).
- **[ETSI]** ETSI TS 103 744 V1.2.2 (2026-02), "CYBER; Quantum-Safe Cryptography (QSC);
  Quantum-safe Hybrid Key Establishment".
  <https://www.etsi.org/deliver/etsi_ts/103700_103799/103744/01.02.02_60/ts_103744v010202p.pdf>.
  Used for:
  - context formatting (7.2.3);
  - the HKDF mapping (7.4.2);
  - parameter sets (7.7.2);
  - CatKDF (8.2.2, 8.2.3);
  - Annex B.

  V1.2.1 (<https://www.etsi.org/deliver/etsi_ts/103700_103799/103744/01.02.01_60/ts_103744v010201p.pdf>)
  was also read for comparison.
- **[RFC10024]** K. Kwiatkowski, P. Kampanakis, B. E. Westerbaan, D. Stebila,
  "Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3", RFC 10024,
  August 2026. <https://www.rfc-editor.org/rfc/rfc10024.txt>. Used for: the shared secret
  (4.3), the regulatory notes (5) and the security considerations (6).

### 10.2 Cited only through the sources above

The following were **not read**. Copies on the IACR ePrint server could not be retrieved
(access was refused), and the others were not fetched. What this document says about them
is what CFRG, StarFortress or BBGS23 say:

- CDM23 (binding notions), SCHMIEG2024 (ML-KEM's binding), BJKS24 and FG24 (protocol
  attacks), LBB20 (HKDF indifferentiability), DRS_13 (HMAC indifferentiability), ABH_21
  (SDH in NIST curves) and ACM_25 (quantum indifferentiability of sponges): through
  [CFRG].
- Kra10 (HKDF) and GHS25 (multi-target attacks): through [SF].
