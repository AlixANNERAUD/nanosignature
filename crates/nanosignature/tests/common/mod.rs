#![allow(dead_code)]

use nanosignature::{PublicKey, ed25519_dalek, p256};

pub const ECDSA_KEY_NAME: &str = "test-key-ecc-p256";
pub const ED25519_KEY_NAME: &str = "test-key-ed25519";

/// Private key of RFC 9421 appendix B.1.3, member `d` of the JWK.
pub fn ecdsa_key() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&base64_url("UpuF81l-kOxbjf7T4mNSv0r5tN67Gim7rnf6EFpcYDs"))
        .unwrap()
}

/// Private key of RFC 9421 appendix B.1.4, member `d` of the JWK.
pub fn ed25519_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&base64_url(
        "n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU",
    ))
}

/// Public keys of RFC 9421 appendix B.1, from the members `x` and `y` of the JWK.
pub fn find_key(keyid: &str) -> Option<PublicKey> {
    match keyid {
        ECDSA_KEY_NAME => {
            let mut point = [4; 65];
            point[1..33]
                .copy_from_slice(&base64_url("qIVYZVLCrPZHGHjP17CTW0_-D9Lfw0EkjqF7xB4FivA"));
            point[33..].copy_from_slice(&base64_url("Mc4nN9LTDOBhfoUeg8Ye9WedFRhnZXZJA12Qp0zZ6F0"));
            Some(PublicKey::EcdsaP256(
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).unwrap(),
            ))
        }
        ED25519_KEY_NAME => {
            let point = base64_url("JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs");
            Some(PublicKey::Ed25519(
                ed25519_dalek::VerifyingKey::from_bytes(&point).unwrap(),
            ))
        }
        _ => None,
    }
}

pub fn base64_url(text: &str) -> [u8; 32] {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let mut bytes = [0; 32];
    assert_eq!(
        Base64UrlUnpadded::decode(text, &mut bytes).unwrap().len(),
        32
    );
    bytes
}
