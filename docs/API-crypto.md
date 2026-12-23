# `opcua-rs-crypto` API

Security policies, X.509 certificates, PKI trust store, user token encryption and password
hashing. Port of node-opcua-crypto, node-opcua-certificate-manager and the crypto parts of
node-opcua-secure-channel. Full rustdoc: `cargo doc -p opcua-rs-crypto --open`.

All primitives come from **aws-lc-rs** (RSA, ECDSA / ECDH on NIST P-256 and P-384, AES, HMAC,
HKDF, SHA, CSPRNG). Certificates are parsed
with `x509-parser` and generated with `rcgen` (aws-lc-rs backend). `ring`, `rsa` and `openssl`
are not in the dependency tree.

## Supported security policies

| `SecurityPolicy` | URI suffix | Asym. signature | Asym. encryption | Sym. sign | Sym. encrypt | Derived keys (sign/enc/IV) | RSA keys |
|---|---|---|---|---|---|---|---|
| `None` | `#None` | – | – | – | – | – | – |
| `Basic256Sha256` | `#Basic256Sha256` | RSA-PKCS1-v1_5-SHA256 | RSA-OAEP (SHA-1) | HMAC-SHA256 | AES-256-CBC | 32 / 32 / 16 | 2048–4096 |
| `Aes128Sha256RsaOaep` | `#Aes128_Sha256_RsaOaep` | RSA-PKCS1-v1_5-SHA256 | RSA-OAEP (SHA-1) | HMAC-SHA256 | AES-128-CBC | 32 / 16 / 16 | 2048–4096 |
| `Aes256Sha256RsaPss` | `#Aes256_Sha256_RsaPss` | RSA-PSS-SHA256 (salt 32) | RSA-OAEP-SHA256 | HMAC-SHA256 | AES-256-CBC | 32 / 32 / 16 | 2048–4096 |
| `EccNistP256` | `#ECC_nistP256` | ECDSA-SHA256 (`r‖s`, 64 B) | – (ECDH P-256) | HMAC-SHA256 | AES-128-CBC | 32 / 16 / 16 (HKDF-SHA256) | P-256 |
| `EccNistP384` | `#ECC_nistP384` | ECDSA-SHA384 (`r‖s`, 96 B) | – (ECDH P-384) | HMAC-SHA384 | AES-256-CBC | 48 / 32 / 16 (HKDF-SHA384) | P-384 |

URIs are `http://opcfoundation.org/UA/SecurityPolicy#<suffix>`. Nonces are 32 bytes for the RSA
policies (0 for `None`); for the ECC policies a nonce is an ephemeral public key `X‖Y`
(64 / 96 bytes). Key derivation is P_SHA256 (OPC 10000-6 §6.7.5) for RSA and HKDF for ECC
(see below). Plain block sizes: OAEP-SHA1 `n - 42`, OAEP-SHA256 `n - 66` (PKCS#1 v1.5 `n - 11`,
size computation only), `n` = key size in bytes. Brainpool and Curve25519/448 policies, and the
`*_AesGcm` / `*_ChaChaPoly` variants of node-opcua, are not implemented (aws-lc-rs has no
Brainpool ECDH).

Per-policy properties (additive): `ecc_curve()`, `is_ecc()`, `key_type() -> Option<KeyType>`,
`has_asymmetric_encryption()` (RSA only), `uses_key_agreement()` (ECC), `legacy_sequence_numbers()`
(false for ECC: sequence numbers start at 0 and wrap from `UInt32::MAX` to 0),
`check_certificate(&cert)` / `check_private_key(&key)` (RSA of an allowed size, or a key on the
policy curve; `BadCertificatePolicyCheckFailed`). `SecurityPolicy::ALL` now has 6 entries.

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
one, encryption returns `BadSecurityPolicyRejected`. `can_encrypt()` (additive) is false for
`None` and for sign-only ECC keys.

## ECC: ephemeral keys and key derivation (OPC 10000-6 §6.8.1)

```rust
use opcua_rs_crypto::{EccCurve, EphemeralKey, MessageSecurityMode, SecurityPolicy};

let policy = SecurityPolicy::EccNistP256;
let client = EphemeralKey::generate(EccCurve::NistP256)?;    // client nonce = client.public_key() (X‖Y)
let server = EphemeralKey::generate(EccCurve::NistP256)?;    // server nonce
let secret = server.shared_secret(client.public_key())?;     // X of the ECDH point, Zeroizing; BadNonceInvalid off-curve
let (client_keys, server_keys) =
    policy.derive_ecc_keys(MessageSecurityMode::SignAndEncrypt, &secret, client.public_key(), server.public_key())?;
```

```text
L          = key data length (UInt16 LE): signing + encrypting + 16 (SignAndEncrypt), signing only (Sign)
ClientSalt = L | "opcua-client" | ClientNonce | ServerNonce      -> client keys (client -> server)
ServerSalt = L | "opcua-server" | ServerNonce | ClientNonce      -> server keys (server -> client)
key data   = HKDF-SHA256/384(salt = Salt, IKM = shared secret, info = Salt, L) = signing | encrypting | IV
```

Mode `Sign` derives only the signing keys (as node-opcua 2.197); keys built that way cannot
encrypt. `EphemeralKey::from_private_scalar` exists for known-answer tests. `derive_keys` (P_SHA)
still accepts the ECC policies and returns keys of the right lengths (tests, benchmarks): channels
use `derive_ecc_keys`. Known answers: `tests/fixtures/ecc/node_opcua_kat.txt`, computed by
node-opcua 2.197.1 (`node_opcua_kat.mjs`), are checked by `tests/ecc.rs`.

## Asymmetric (OpenSecureChannel, CreateSession / ActivateSession signatures)

```rust
let sig = policy.asymmetric_sign(&own_key, &data)?;                  // len = asymmetric_signature_size(bits)
policy.asymmetric_verify(&peer_cert, &data, &sig)?;
let enc = policy.asymmetric_encrypt(&peer_cert, &plain)?;            // split into plain blocks
let plain = policy.asymmetric_decrypt(&own_key, &enc)?;              // len must be a multiple of n
```

Keys and certificates outside `min_max_key_bits()` fail with `BadCertificatePolicyCheckFailed`.
ECC policies: `asymmetric_sign` gives the fixed-size `r‖s` ECDSA signature
(`asymmetric_signature_size()` = 64 / 96), `asymmetric_verify` accepts only that form, and
`asymmetric_encrypt` / `asymmetric_decrypt` fail with `BadSecurityPolicyRejected` (OPN messages
are signed only, user secrets use the `EccEncryptedSecret`).

`signature_data_algorithm()` is the `algorithm` to put in a `SignatureData` (empty for ECC, OPC
10000-4 §7.36) and `accepts_signature_algorithm(uri)` checks a received one.

## Keys and certificates

```rust
use opcua_rs_crypto::{Certificate, PrivateKey};

let key = PrivateKey::from_pem(&std::fs::read("key.pem")?)?;         // PKCS#8 (RSA / EC), PKCS#1, SEC1 "EC PRIVATE KEY" (also from_der)
let ecc = PrivateKey::generate_ecc(EccCurve::NistP256)?;              // or generate_for(KeyType, rsa_bits)
key.key_type(); key.ecc_curve(); key.is_rsa();                        // key_bits(): modulus or curve size
let cert = Certificate::from_der(&der)?;                             // or from_pem / chain_from_pem / chain_from_der
cert.thumbprint();          // [u8; 20], SHA-1 of the DER
cert.application_uri();     // SAN URI
cert.dns_names(); cert.ip_addresses(); cert.subject_common_name();
cert.not_before(); cert.not_after(); cert.key_bits(); cert.is_self_signed();
cert.subject(); cert.issuer(); cert.key_usage(); cert.extended_key_usage();
cert.key_type(); cert.ecc_curve(); cert.ec_point();                   // Some(KeyType::Ecc(NistP256)), 04‖X‖Y
key.matches_certificate(&cert);
key.to_pem();               // Zeroizing<String>, PKCS#8 (to_pkcs1_pem for PKCS#1)
```

## PKI (`CertificateManager`)

Folder layout (same as node-opcua-certificate-manager):

```text
<root>/own/certs/certificate.der     own application instance certificate (RSA)
<root>/own/private/private_key.pem   own private key (folder 0700, file 0600)
<root>/own/ecc-nistP256/certs/certificate.der     own ECC P-256 certificate (ECC_nistP256)
<root>/own/ecc-nistP256/private/private_key.pem   (folder names of node-opcua-pki; same for ecc-nistP384)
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
// one own certificate per key type needed by the policies (RSA, ECC P-256, ECC P-384):
let all = pki.ensure_own_certificates(&params, &[SecurityPolicy::Basic256Sha256, SecurityPolicy::EccNistP256])?;
let (ecc_cert, ecc_key) = pki.ensure_own_certificate_for(&params, KeyType::Ecc(EccCurve::NistP256))?;
// pki.own_certificate_path_for(kt), pki.own_private_key_path_for(kt)
// create_self_signed_certificate_for(&params, KeyType::Ecc(EccCurve::NistP384)) without a PKI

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
intermediates, trusted, issuers; max 8) → signatures (RSA PKCS#1 v1.5 or ECDSA with SHA-256/384/512,
any mix of RSA / P-256 / P-384 issuers) → security policy (RSA policies: RSA key of 2048–4096 bits;
ECC policies: key on the policy curve) → trust list (leaf or any CA of the chain in
`trusted/certs`) → validity periods → host name → application URI → key usage (leaf
`digitalSignature`, `keyEncipherment|dataEncipherment` for the RSA policies only, extKeyUsage vs
`usage`; issuers must be CAs with `keyCertSign`, within their
`pathLenConstraint`, and not self-signed application certificates) → revocation (CRL of every CA,
signature-checked). Created ECC certificates (`create_self_signed_certificate_for`) are signed
with ECDSA-SHA256 (P-256) / ECDSA-SHA384 (P-384) and carry digitalSignature, nonRepudiation,
keyAgreement and keyCertSign, as node-opcua's. `KeyUsage::key_agreement` is new.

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

### Replacing the trust list and the own certificate

For push certificate management ([API-files](API-files.md)):

* `trust_list()` reads the certificates and CRLs of the PKI folders in a `TrustListContent`;
  `check_trust_list(&content)`, `verify_with(&content, cert, ctx)` and `trust_list_without(..)` evaluate
  another one without side effect; `replace_trust_list(&content)` writes it, additions first, and undoes what
  it did on error.
* `install_own_certificate(&cert, &key)` replaces both files (written completely, then renamed);
  `ensure_own_certificate_for` finishes an interrupted replacement.
* `create_certificate_request(&params, &key)`: PKCS #10. `store_pending_key`, `pending_key`,
  `clear_pending_key`: key waiting for its certificate, in `own/private/pending_private_key.pem`.
* `latest_rejected(max_bytes)`: the last certificates of `rejected/`.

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

### ECC user tokens: `EccEncryptedSecret` (OPC 10000-4 §7.41.2.5)

ECC policies cannot encrypt with a certificate. The server announces an ephemeral key signed with
its application key (`EphemeralKeyType` in the `ECDHKey` additional header of
CreateSession / ActivateSession responses, requested by the client with `ECDHPolicyUri`); the
client encrypts the password with a key derived from ECDH:

```rust
// server: announce a key (keep `eph` until ActivateSession)
let eph = EphemeralKey::generate(EccCurve::NistP256)?;
let signature = sign_ephemeral_key(policy, &server_key, &eph)?;          // EphemeralKeyType { publicKey, signature }
// client
verify_ephemeral_key(policy, &server_cert, &public_key, &signature)?;
let blob = encrypt_ecc_user_secret(policy, &client_key, None, &public_key, b"password", &server_nonce)?;
// server: signature checked first, then receiver key, ECDH, AES-CBC, padding, nonce (constant time)
let password = decrypt_ecc_user_secret(policy, &eph, &client_cert, &blob, &server_nonce)?;   // Zeroizing<Vec<u8>>
```

Layout: TypeId `i=17546` (`ECC_ENCRYPTED_SECRET_TYPE_ID`, 4-byte NodeId), EncodingMask 1, Length,
SecurityPolicyUri, SignerCertificate (null when the receiver knows it), SigningTime, KeyDataLength,
SenderPublicKey, ReceiverPublicKey, AES-CBC(Nonce, Secret, padding, PaddingSize), ECDSA signature;
salt `L | "opcua-secret" | SenderPublicKey | ReceiverPublicKey`. Byte-identical to node-opcua
(apart from the randomized ECDSA signature) and decryptable by it (checked with node-opcua 2.197.1).
`encrypt_ecc_user_secret_with` + `EccSecretOptions` fix the sender key and signing time for
known-answer tests. The session plumbing (additional headers) belongs to the server and client
crates.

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
  certificate is only overwritten by `install_own_certificate`.
- SHA-1 signed certificates are refused; `None` must be selected explicitly by the caller.
- The CSPRNG is aws-lc `RAND_bytes`; `random_bytes` aborts the process if it ever fails
  (`try_random_bytes` returns an error instead).

## Limitations (0.1)

- ECC: NIST P-256 / P-384 only (no Brainpool, Curve25519/448, no AES-GCM / ChaCha20-Poly1305
  variants). RSA-PSS *certificate* signatures are not accepted for chain validation (PSS message
  signatures are).
- `SecurityPolicy` gained two variants: exhaustive `match`es outside the crate must handle them.
- No CRL distribution point download, no OCSP; CRL `nextUpdate` is not enforced.
- Encrypted (password protected) PEM private keys are not supported.
- Name comparison for chain building uses the raw DER of the distinguished names.
