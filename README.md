# QLE — Quantum Limitless Encryption

> **Status: design phase. Experimental and unaudited. Do not use to protect real data yet.**

QLE is an open encryption method (a protocol and file format) for developers and users.
It does not invent new ciphers. It composes publicly vetted primitives into one
hard-to-misuse design with post-quantum protection by default:

| Layer | Choice | Standard |
|---|---|---|
| Key exchange | ML-KEM-1024 + ECDH P-384 hybrid | FIPS 203, SP 800-56A |
| Bulk cipher | AES-256-GCM | FIPS 197, SP 800-38D |
| Key derivation and header MAC | HKDF / HMAC with SHA-384 | SP 800-56C, FIPS 198-1 |
| Password mode | PBKDF2-HMAC-SHA-512 | SP 800-132 |
| Optional | Pre-shared key mixed into key derivation | — |
| Format | Chunked streaming, authenticated header, key commitment, parallel chunks | — |

There is one suite. Every algorithm is NIST-approved. The core set (ML-KEM-1024,
AES-256, SHA-384/512) is the NSA's CNSA 2.0 list; the P-384 hybrid partner and PBKDF2
are NIST-approved additions that are not on that list. QLE is **not** FIPS validated
and **not** endorsed by the NSA or any government body.

## Documents

- [`docs/KNOWN-ISSUES.md`](docs/KNOWN-ISSUES.md) — every known weakness of each
  building block, and the rule in QLE that rules it out.

Planned next: `docs/THREAT-MODEL.md`, `docs/SPEC.md`, Rust reference implementation,
independent TypeScript implementation, CLI, and the demo/challenge website.
