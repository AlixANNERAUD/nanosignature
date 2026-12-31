//! Tests that compile with each set of features, thus also with one algorithm or with none.

use nanosignature::{
    BodyDigest, Error, Policy, Request, SIGNATURE_LENGTH, SignatureParameters, SignedHeaders,
    Signer, Target, sign, verify,
};

const BODY: &[u8] = b"{}";

fn request<'a>(headers: &'a [(&'a str, &'a [u8])]) -> Request<'a> {
    Request {
        method: "POST",
        target: Target::from_uri("https://example.com/a").unwrap(),
        headers,
    }
}

fn sign_with<'b>(signer: &mut impl Signer, buffer: &'b mut [u8]) -> SignedHeaders<'b> {
    let parameters = SignatureParameters {
        label: "a",
        components: &["@method", "@target-uri", "content-digest"],
        created: 100,
        expires: None,
        keyid: "k",
        nonce: None,
        tag: None,
    };

    match sign(
        &request(&[]),
        Some(&BodyDigest::of(BODY)),
        &parameters,
        signer,
        buffer,
    ) {
        Ok(headers) => headers,
        Err(_) => panic!("the signer or the request failed"),
    }
}

/// Verifies the header fields for the method `method`.
fn check(
    signed: &SignedHeaders<'_>,
    method: &str,
    key: Option<nanosignature::PublicKey>,
) -> Result<(), Error> {
    let headers: [(&str, &[u8]); 3] = [
        ("Content-Digest", signed.content_digest.unwrap().as_bytes()),
        ("Signature-Input", signed.signature_input.as_bytes()),
        ("Signature", signed.signature.as_bytes()),
    ];
    let request = Request {
        method,
        ..request(&headers)
    };
    let policy = Policy {
        required_components: &["@method", "@target-uri"],
        maximum_age: 10,
        clock_difference: 0,
        tag: None,
    };
    let mut buffer = [0; 512];
    verify(&request, &policy, 101, |_| key, &mut buffer)?
        .check_body(BODY)
        .map(|_| ())
}

#[cfg(feature = "ecdsa-p256")]
#[test]
fn ecdsa_p256() {
    let mut key = nanosignature::p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let public_key = nanosignature::PublicKey::EcdsaP256(*key.verifying_key());
    let mut buffer = [0; 512];
    let signed = sign_with(&mut key, &mut buffer);

    assert_eq!(check(&signed, "POST", Some(public_key)), Ok(()));
    assert_eq!(
        check(&signed, "PUT", Some(public_key)),
        Err(Error::InvalidSignature)
    );
}

#[cfg(feature = "ed25519")]
#[test]
fn ed25519() {
    let mut key = nanosignature::ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let public_key = nanosignature::PublicKey::Ed25519(key.verifying_key());
    let mut buffer = [0; 512];
    let signed = sign_with(&mut key, &mut buffer);

    assert_eq!(check(&signed, "POST", Some(public_key)), Ok(()));
    assert_eq!(
        check(&signed, "PUT", Some(public_key)),
        Err(Error::InvalidSignature)
    );
}

/// The signer receives the signature base, and its bytes are in the `Signature` field.
#[test]
fn signer_of_the_application() {
    struct Chip;

    impl Signer for Chip {
        type Error = core::convert::Infallible;

        fn sign(&mut self, signature_base: &[u8]) -> Result<[u8; SIGNATURE_LENGTH], Self::Error> {
            assert!(signature_base.starts_with(
                b"\"@method\": POST\n\"@target-uri\": https://example.com/a\n\"content-digest\": sha-256=:"
            ));
            Ok([0; SIGNATURE_LENGTH])
        }
    }

    let mut buffer = [0; 512];
    let signed = sign_with(&mut Chip, &mut buffer);
    assert_eq!(signed.signature, format!("a=:{}==:", "A".repeat(86)));
    assert_eq!(check(&signed, "POST", None), Err(Error::UnknownKey));
}
