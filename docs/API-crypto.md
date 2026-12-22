# `opcua-rs-crypto` API

Security policies, X.509 certificates, PKI trust store, user token encryption and password
hashing. Port of node-opcua-crypto, node-opcua-certificate-manager and the crypto parts of
node-opcua-secure-channel. Full rustdoc: `cargo doc -p opcua-rs-crypto --open`.

All primitives come from **aws-lc-rs** (RSA, AES, HMAC, SHA, CSPRNG). Certificates are parsed
with `x509-parser` and generated with `rcgen` (aws-lc-rs backend). `ring`, `rsa` and `openssl`
are not in the dependency tree.

## Supported security policies

| `SecurityPolicy` | URI suffix | Asym. signature | Asym. encryption | Sym. sign | Sym. encrypt | Derived keys (sign/enc/IV) | RSA keys |
|---|---|---|---|---|---|---|---|
| `None` | `#None` | – | – | – | – | – | – |
| `Basic256Sha256` | `#Basic256Sha256` | RSA-PKCS1-v1_5-SHA256 | RSA-OAEP (SHA-1) | HMAC-SHA256 | AES-256-CBC | 32 / 32 / 16 | 2048–4096 |
| `Aes128Sha256RsaOaep` | `#Aes128_Sha256_RsaOaep` | RSA-PKCS1-v1_5-SHA256 | RSA-OAEP (SHA-1) | HMAC-SHA256 | AES-128-CBC | 32 / 16 / 16 | 2048–4096 |
| `Aes256Sha256RsaPss` | `#Aes256_Sha256_RsaPss` | RSA-PSS-SHA256 (salt 32) | RSA-OAEP-SHA256 | HMAC-SHA256 | AES-256-CBC | 32 / 32 / 16 | 2048–4096 |

URIs are `http://opcfoundation.org/UA/SecurityPolicy#<suffix>`. Nonces are 32 bytes (0 for `None`).
Key derivation is P_SHA256 (OPC 10000-6 §6.7.5). Plain block sizes: OAEP-SHA1 `n - 42`,
OAEP-SHA256 `n - 66` (PKCS#1 v1.5 `n - 11`, size computation only), `n` = key size in bytes.

## Symmetric (secure channel messages)

```rust
use opcua_rs_crypto::{SecurityPolicy, random_nonce};

let policy = SecurityPolicy::Basic256Sha256;
let (client_nonce, server_nonce) = (random_nonce(policy), random_nonce(policy));
let client_keys = policy.derive_keys(&server_nonce, &client_nonce); // secures client -> server
let server_keys = policy.derive_keys(&client_nonce, &server_nonce); // secures server -> client

let mut chunk = vec![0u8; 1024];                                     // multiple of symmetric_block_size()
let sig = policy.symmetric_sign(&client_keys, &chunk);               // 32 bytes
policy.symmetric_verify(&client_keys, &chunk, &sig)?;                // constant time
policy.symmetric_encrypt(&client_keys, &mut chunk)?;                 // AES-CBC in place, no padding
policy.symmetric_decrypt(&client_keys, &mut chunk)?;
```

`SymmetricKeys` holds the signing key, encrypting key and IV (zeroized on drop, `Debug`
redacted); it refuses to be used with another policy than the one it was derived for. For
`None`: `symmetric_sign` returns an empty signature, `symmetric_verify` accepts only an empty
one, encryption returns `BadSecurityPolicyRejected`.

## Asymmetric (OpenSecureChannel, CreateSession / ActivateSession signatures)

```rust
let sig = policy.asymmetric_sign(&own_key, &data)?;                  // len = asymmetric_signature_size(bits)
policy.asymmetric_verify(&peer_cert, &data, &sig)?;
let enc = policy.asymmetric_encrypt(&peer_cert, &plain)?;            // split into plain blocks
let plain = policy.asymmetric_decrypt(&own_key, &enc)?;              // len must be a multiple of n
```

Keys and certificates outside `min_max_key_bits()` fail with `BadCertificatePolicyCheckFailed`.

## Keys and certificates

```rust
use opcua_rs_crypto::{Certificate, PrivateKey};

let key = PrivateKey::from_pem(&std::fs::read("key.pem")?)?;         // PKCS#8 or PKCS#1 (also from_der)
let cert = Certificate::from_der(&der)?;                             // or from_pem / chain_from_pem / chain_from_der
cert.thumbprint();          // [u8; 20], SHA-1 of the DER
cert.application_uri();     // SAN URI
cert.dns_names(); cert.ip_addresses(); cert.subject_common_name();
cert.not_before(); cert.not_after(); cert.key_bits(); cert.is_self_signed();
cert.subject(); cert.issuer(); cert.key_usage(); cert.extended_key_usage();
key.matches_certificate(&cert);
key.to_pem();               // Zeroizing<String>, PKCS#8 (to_pkcs1_pem for PKCS#1)
```

## PKI (`CertificateManager`)

Folder layout (same as node-opcua-certificate-manager):

```text
<root>/own/certs/certificate.der     own application instance certificate
<root>/own/private/private_key.pem   own private key (folder 0700, file 0600)
<root>/trusted/certs                 trusted certificates (self-signed or CA)
<root>/trusted/crl                   CRLs of trusted CAs
<root>/issuers/certs                 CA certificates used only to build chains
<root>/issuers/crl                   CRLs of issuer CAs
<root>/rejected                      rejected certificates, named <thumbprint>.der
```

```rust
use opcua_rs_crypto::*;

let pki = CertificateManager::new("./pki", PkiOptions::default())?;
let mut params = OwnCertificateParams::new("urn:myhost:MyServer", "MyServer");
params.dns_names = vec!["myhost".into()];
let (own_cert, own_key) = pki.ensure_own_certificate(&params)?;      // load or create (RSA 2048, 365 days)

let ctx = VerifyContext {
    security_policy: Some(SecurityPolicy::Basic256Sha256),
    application_uri: Some("urn:client".into()),
    host_name: None,
    usage: Some(CertificateUsage::Client),
    ..Default::default()
};
match pki.verify(&peer_cert, &ctx) {
    Ok(()) => {}
    Err(e) => return Err(e.status_code_name()),                      // e.g. "BadCertificateUntrusted"
}
pki.trust(&peer_cert)?;   // rejected/ -> trusted/certs
pki.reject(&peer_cert)?;  // trusted/certs -> rejected/
pki.reload()?;            // after manual edits of the folders
```

Verification order (OPC 10000-4 §6.1.3): structure → chain building (peer-supplied
intermediates, trusted, issuers; max 8) → signatures → security policy (RSA, key size, SHA-256+
signature algorithms) → trust list (leaf or any CA of the chain in `trusted/certs`) → validity
periods → host name → application URI → key usage (leaf `digitalSignature`,
`keyEncipherment|dataEncipherment` for secure policies, extKeyUsage vs `usage`; issuers must be
CAs with `keyCertSign`) → revocation (CRL of every CA, signature-checked).

| Failure | Status code |
|---|---|
| unknown / not trusted (copied to `rejected/`) | `BadCertificateUntrusted` |
| issuer not found | `BadCertificateChainIncomplete` |
| bad signature, malformed | `BadCertificateInvalid` |
| key size, SHA-1 or unsupported signature | `BadCertificatePolicyCheckFailed` |
| expired / not yet valid (issuer) | `BadCertificateTimeInvalid` (`BadCertificateIssuerTimeInvalid`) |
| host name / URI mismatch | `BadCertificateHostNameInvalid` / `BadCertificateUriInvalid` |
| key usage | `BadCertificateUseNotAllowed` / `BadCertificateIssuerUseNotAllowed` |
| revoked (issuer) | `BadCertificateRevoked` (`BadCertificateIssuerRevoked`) |
| no CRL for a CA | `BadCertificateRevocationUnknown` (`...IssuerRevocationUnknown`) |

`PkiOptions`: `auto_accept_unknown` (default `false`, development only),
`ignore_missing_crl` (default `false`), `max_chain_length` (default 8),
`max_rejected_certificates` (default 1 000: beyond it unknown certificates are refused without
being written to `rejected/`). The manager is
`Send + Sync`; the trust store is cached in memory behind a `RwLock`.

## User identity tokens and passwords

```rust
// client: encrypt a password for the server (OPC 10000-4 §7.41.2.2 legacy format)
let blob = encrypt_user_secret(policy, &server_cert, b"password", &server_nonce)?;
// server: decrypt, check the length prefix and the nonce suffix (constant time)
let password = decrypt_user_secret(policy, &server_key, &blob, &server_nonce)?; // Zeroizing<Vec<u8>>

// server password store: Argon2id (m=19 MiB, t=2, p=1), PHC string
let phc = hash_password("secret")?;
assert!(verify_password("secret", &phc));
```

## Errors

`CryptoError` (thiserror, `#[non_exhaustive]`); `status_code_name()` gives the OPC UA status
code name to map to (the numeric codes live in `opcua-rs-types`). Messages never contain key
material or decrypted data.

## Security notes

- RSA, AES and HMAC run in aws-lc (constant-time RSA, no `rsa` crate — RUSTSEC-2023-0071).
  RSA PKCS#1 v1.5 *encryption* (Basic128Rsa15) is deliberately not implemented.
- Symmetric signatures, nonces and password hashes are compared in constant time.
- Secret material (private keys, derived keys, decrypted user secrets, PEM buffers) is held
  in `zeroize` buffers or aws-lc structures that are cleansed on free; `Debug` never prints it.
- Inputs are bounded: certificates ≤ 64 KiB, CRLs ≤ 4 MiB, PEM ≤ 1 MiB, chains ≤ 8,
  user secrets ≤ 64 KiB, Argon2 parameters accepted by `verify_password` are capped
  (m ≤ 256 MiB, t ≤ 16, p ≤ 8).
- Private keys are written atomically with mode 0600 in a 0700 folder; an existing key or
  certificate is never overwritten.
- SHA-1 signed certificates are refused; `None` must be selected explicitly by the caller.
- The CSPRNG is aws-lc `RAND_bytes`; `random_bytes` aborts the process if it ever fails
  (`try_random_bytes` returns an error instead).

## Limitations (0.1)

- RSA only (ECC policies later); RSA-PSS *certificate* signatures are not accepted for chain
  validation (PSS message signatures are).
- No CRL distribution point download, no OCSP; CRL `nextUpdate` is not enforced.
- Encrypted (password protected) PEM private keys are not supported.
- Name comparison for chain building uses the raw DER of the distinguished names.
