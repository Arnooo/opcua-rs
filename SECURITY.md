# Security policy

opcua-rs is meant to run on industrial networks, so security issues are treated as a priority.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's
[private vulnerability reporting](https://github.com/Arnooo/opcua-rs/security/advisories/new)
with a description, the affected version and, if possible, a reproducer.
You will get an answer within 7 days.

## Design rules

- No `unsafe` code (`#![forbid(unsafe_code)]` in every crate).
- Every decoder is bounded: string / byte string / array lengths, nesting depth, message and
  chunk sizes are limited and checked *before* allocating.
- Cryptography uses [aws-lc-rs](https://github.com/aws/aws-lc-rs) (constant-time RSA); the
  `rsa` crate (RUSTSEC-2023-0071) and OpenSSL are banned in `deny.toml`.
- Secrets (keys, passwords, session tokens) are zeroized after use; passwords are stored as
  Argon2 hashes; session authentication tokens and nonces come from a CSPRNG.
- Security policy `None` and anonymous access must be enabled explicitly.
- Decoders, the chunk assembler and the secure channel are fuzzed (`fuzz/`).
- `cargo deny` and `cargo audit` run in CI.

## Supported versions

Only the latest release receives fixes while the project is in 0.x.
