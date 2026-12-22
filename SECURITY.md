# Security policy

opcua-rs is meant to run on industrial networks, so security issues are treated as a priority.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's
[private vulnerability reporting](https://github.com/Arnooo/opcua-rs/security/advisories/new)
with a description, the affected version and, if possible, a reproducer.
You will get an answer within 7 days.

## Design rules

- No `unsafe` code (`unsafe_code = "forbid"` for the whole workspace).
- Every decoder is bounded: string / byte string / array lengths, nesting depth, message and
  chunk sizes and the estimated decoded memory of a message are limited and checked *before*
  allocating. Encoding is not depth-limited: it only sees values that were decoded under
  these limits or built by the application.
- Cryptography uses [aws-lc-rs](https://github.com/aws/aws-lc-rs) (constant-time RSA); the
  `rsa` crate (RUSTSEC-2023-0071), OpenSSL and `ring` are banned in `deny.toml`.
- Private keys, derived channel keys and decrypted user passwords are held in zeroizing
  buffers; passwords are stored as Argon2id hashes; session authentication tokens and nonces
  come from a CSPRNG. Some short-lived copies are not zeroized (decrypted OpenSecureChannel
  bodies, a clear-text password inside the decoded request when clear-text passwords are
  allowed); see `docs/SECURITY-REVIEW.md`.
- Security policy `None` and anonymous access must be enabled explicitly. On a `None`
  channel nothing is confidential or authenticated: use it for discovery or isolated networks.
- Decoders, the chunk assembler, the secure channel, the text parsers, the NodeSet2 loader
  and server request dispatch are fuzzed (`fuzz/`, weekly CI job).
- `cargo deny` (RustSec advisories, licences, bans, sources) runs in CI; `cargo audit` was
  clean at the last review.

The last security review, its threat model, findings and remaining risks are in
[`docs/SECURITY-REVIEW.md`](docs/SECURITY-REVIEW.md).

## Supported versions

Only the latest release receives fixes while the project is in 0.x.
