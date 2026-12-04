# QLE — Quantum Limitless Encryption

> **Status: design phase. Experimental and unaudited. Do not use to protect real data yet.**

QLE is an open encryption method (a protocol and file format) for developers and users.
It does not invent new ciphers. It composes publicly vetted primitives into one
hard-to-misuse design with post-quantum protection by default:

| Layer | Choice |
|---|---|
| Key exchange | X-Wing (X25519 + ML-KEM-768 hybrid) |
| Bulk cipher, universal suite | ChaCha20-Poly1305 |
| Bulk cipher, native fast suite | AEGIS-256 (hardware AES only) |
| Key derivation | HKDF-SHA-256 |
| Password mode | Argon2id |
| Format | Chunked streaming, authenticated header, key commitment |

## Documents

- [`docs/KNOWN-ISSUES.md`](docs/KNOWN-ISSUES.md) — every known weakness of each
  building block, and the rule in QLE that rules it out.

Planned next: `docs/THREAT-MODEL.md`, `docs/SPEC.md`, Rust reference implementation,
independent TypeScript implementation, CLI, and the demo/challenge website.
