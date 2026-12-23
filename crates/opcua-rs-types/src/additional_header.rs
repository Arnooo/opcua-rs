//! The additional headers of CreateSession / ActivateSession used by the ECC security
//! policies (OPC 10000-6 §6.8.2, table 70): the client names the policy of its next user
//! identity token with `ECDHPolicyUri`, the server answers with `ECDHKey`, an ephemeral public
//! key signed with its application key (or a status when it cannot give one).
//!
//! Both travel in `RequestHeader.additionalHeader` / `ResponseHeader.additionalHeader` as an
//! `AdditionalParametersType` (list of key / value pairs). The content comes from the peer:
//! everything unexpected (other type, undecodable, other data type) reads as "absent".

use crate::{
    AdditionalParametersType, ByteString, DecodingOptions, EphemeralKeyType, ExtensionObject, KeyValuePair,
    QualifiedName, StatusCode, UaString, Variant,
};

/// Name of the request parameter: the security policy URI of the next user identity token.
pub const ECDH_POLICY_URI: &str = "ECDHPolicyUri";
/// Name of the response parameter: the signed ephemeral key, or a StatusCode.
pub const ECDH_KEY: &str = "ECDHKey";
/// Parameters looked at in an additional header (the others are ignored).
pub const MAX_ADDITIONAL_PARAMETERS: usize = 32;

/// The `ECDHKey` parameter of a response.
#[derive(Debug, Clone, PartialEq)]
pub enum EcdhKey {
    /// The ephemeral public key of the server and its signature (not verified here).
    Key {
        /// Public key (`X ‖ Y`).
        public_key: ByteString,
        /// Signature of `public_key` with the server application key.
        signature: ByteString,
    },
    /// The server gives no key, for this reason.
    Refused(StatusCode),
}

fn header(name: &str, value: Variant) -> ExtensionObject {
    ExtensionObject::from_value(AdditionalParametersType {
        parameters: Some(vec![KeyValuePair {
            key: QualifiedName::new(0, name),
            value,
        }]),
    })
}

fn parameter(header: &ExtensionObject, name: &str, options: &DecodingOptions) -> Option<Variant> {
    if header.is_null() {
        return None;
    }
    let find = |p: &AdditionalParametersType| {
        p.parameters
            .iter()
            .flatten()
            .take(MAX_ADDITIONAL_PARAMETERS)
            .find(|kv| kv.key.name.as_str() == name)
            .map(|kv| kv.value.clone())
    };
    match header.inner_as::<AdditionalParametersType>() {
        Some(p) => find(p),
        None => header
            .decode_inner::<AdditionalParametersType>(options)
            .ok()
            .as_ref()
            .and_then(find),
    }
}

/// The additional header of a request asking for an ephemeral key for `policy_uri`.
pub fn ecdh_policy_uri_header(policy_uri: &str) -> ExtensionObject {
    header(ECDH_POLICY_URI, Variant::String(UaString::from(policy_uri)))
}

/// The `ECDHPolicyUri` of a request header, if any.
pub fn read_ecdh_policy_uri(header: &ExtensionObject, options: &DecodingOptions) -> Option<UaString> {
    match parameter(header, ECDH_POLICY_URI, options)? {
        Variant::String(s) if !s.is_null() => Some(s),
        _ => None,
    }
}

/// The additional header of a response carrying `key`.
pub fn ecdh_key_header(key: EcdhKey) -> ExtensionObject {
    header(
        ECDH_KEY,
        match key {
            EcdhKey::Key {
                public_key,
                signature,
            } => Variant::from(ExtensionObject::from_value(EphemeralKeyType {
                public_key,
                signature,
            })),
            EcdhKey::Refused(status) => Variant::StatusCode(status),
        },
    )
}

/// The `ECDHKey` of a response header, if any.
pub fn read_ecdh_key(header: &ExtensionObject, options: &DecodingOptions) -> Option<EcdhKey> {
    match parameter(header, ECDH_KEY, options)? {
        Variant::StatusCode(s) => Some(EcdhKey::Refused(s)),
        Variant::ExtensionObject(eo) => {
            let k: EphemeralKeyType = eo.decode_inner(options).ok()?;
            (!k.public_key.as_bytes().is_empty() && !k.signature.as_bytes().is_empty()).then_some(
                EcdhKey::Key {
                    public_key: k.public_key,
                    signature: k.signature,
                },
            )
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::{decode_from_slice, encode_to_vec};

    fn wire(eo: &ExtensionObject) -> ExtensionObject {
        decode_from_slice(&encode_to_vec(eo).unwrap(), &DecodingOptions::default()).unwrap()
    }

    #[test]
    fn round_trip() {
        let o = DecodingOptions::default();
        let h = wire(&ecdh_policy_uri_header("urn:policy"));
        assert_eq!(read_ecdh_policy_uri(&h, &o).unwrap().as_str(), "urn:policy");
        assert_eq!(read_ecdh_key(&h, &o), None);
        for key in [
            EcdhKey::Key {
                public_key: ByteString::from(vec![1; 64]),
                signature: ByteString::from(vec![2; 64]),
            },
            EcdhKey::Refused(StatusCode::BAD_SECURITY_POLICY_REJECTED),
        ] {
            assert_eq!(read_ecdh_key(&wire(&ecdh_key_header(key.clone())), &o), Some(key));
        }
    }

    #[test]
    fn unexpected_content_is_absent() {
        let o = DecodingOptions::default();
        assert_eq!(read_ecdh_policy_uri(&ExtensionObject::null(), &o), None);
        // another structure
        let other = ExtensionObject::from_value(EphemeralKeyType::default());
        assert_eq!(read_ecdh_policy_uri(&other, &o), None);
        // wrong data types, empty key
        assert_eq!(
            read_ecdh_policy_uri(&header(ECDH_POLICY_URI, Variant::UInt32(1)), &o),
            None
        );
        assert_eq!(read_ecdh_key(&header(ECDH_KEY, Variant::Boolean(true)), &o), None);
        let empty = EcdhKey::Key {
            public_key: ByteString::null(),
            signature: ByteString::null(),
        };
        assert_eq!(read_ecdh_key(&ecdh_key_header(empty), &o), None);
        // beyond the parameters looked at
        let mut p = vec![KeyValuePair::default(); MAX_ADDITIONAL_PARAMETERS];
        p.push(KeyValuePair {
            key: QualifiedName::new(0, ECDH_POLICY_URI),
            value: Variant::String("x".into()),
        });
        let far = ExtensionObject::from_value(AdditionalParametersType { parameters: Some(p) });
        assert_eq!(read_ecdh_policy_uri(&far, &o), None);
    }
}
