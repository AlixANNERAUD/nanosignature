//! Changes each part of a signed request and expects a refusal.

mod common;

use common::{ECDSA_KEY_NAME, ED25519_KEY_NAME, ecdsa_key, ed25519_key, find_key};
use nanosignature::{
    BodyDigest, Error, Policy, Request, Scheme, SignError, SignatureParameters, Signer, Target,
    prepare, sign, verify,
};

const NOW: u64 = 1_800_000_000;
const BODY: &[u8] = b"temperature=21.5";
const COMPONENTS: &[&str] = &[
    "@method",
    "@target-uri",
    "@authority",
    "@scheme",
    "@path",
    "@query",
    "content-type",
    "content-digest",
    "x-device",
];
const POLICY: Policy = Policy {
    required_components: COMPONENTS,
    maximum_age: 60,
    clock_difference: 5,
    tag: Some("t"),
};

/// Signed request that owns its parts, so that a test can change them.
#[derive(Clone)]
struct Message {
    method: String,
    scheme: Scheme,
    authority: String,
    target: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl Message {
    fn signed(keyid: &str, signer: &mut impl Signer<Error: core::fmt::Debug>) -> Self {
        let mut message = Self {
            method: "POST".into(),
            scheme: Scheme::Https,
            authority: "example.com".into(),
            target: "/measurements?unit=celsius".into(),
            headers: vec![
                ("Content-Type".into(), b"text/plain".to_vec()),
                ("X-Device".into(), b"a1".to_vec()),
                ("X-Device".into(), b"b2".to_vec()),
            ],
            body: BODY.to_vec(),
        };
        let parameters = SignatureParameters {
            label: "sig1",
            components: COMPONENTS,
            created: NOW,
            expires: Some(NOW + 30),
            keyid,
            nonce: Some("5f2c"),
            tag: Some("t"),
        };
        let mut buffer = [0; 2048];
        let digest = BodyDigest::of(BODY);
        let signed = message
            .with_request(|request| sign(request, Some(&digest), &parameters, signer, &mut buffer))
            .unwrap();
        message.headers.push((
            "Content-Digest".into(),
            signed.content_digest.unwrap().into(),
        ));
        message
            .headers
            .push(("Signature-Input".into(), signed.signature_input.into()));
        message
            .headers
            .push(("Signature".into(), signed.signature.into()));
        message
    }

    fn with_request<T>(&self, then: impl FnOnce(&Request<'_>) -> T) -> T {
        let headers: Vec<_> = self
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
            .collect();
        then(&Request {
            method: &self.method,
            target: Target::from_parts(self.scheme, &self.authority, &self.target).unwrap(),
            headers: &headers,
        })
    }

    fn verify(&self) -> Result<(), Error> {
        self.with_request(|request| {
            let verified =
                verify(request, &POLICY, NOW, find_key, &mut [0; 2048])?.check_body(&self.body)?;
            assert_eq!(verified.nonce(), Some("5f2c"));
            assert_eq!(verified.expires(), Some(NOW + 30));
            Ok(())
        })
    }

    fn header(&mut self, name: &str) -> &mut Vec<u8> {
        &mut self
            .headers
            .iter_mut()
            .find(|(candidate, _)| candidate == name)
            .unwrap()
            .1
    }
}

fn check_changes(message: &Message) {
    assert_eq!(message.verify(), Ok(()));

    let changed = |change: &dyn Fn(&mut Message)| {
        let mut message = message.clone();
        change(&mut message);
        message.verify()
    };
    let refused = Err(Error::InvalidSignature);

    assert_eq!(changed(&|message| message.method = "PUT".into()), refused);
    assert_eq!(changed(&|message| message.method = "post".into()), refused);
    assert_eq!(changed(&|message| message.scheme = Scheme::Http), refused);
    assert_eq!(
        changed(&|message| message.authority = "example.org".into()),
        refused
    );
    assert_eq!(
        changed(&|message| message.authority = "example.com:8443".into()),
        refused
    );
    assert_eq!(
        changed(&|message| message.target = "/measurement?unit=celsius".into()),
        refused
    );
    assert_eq!(
        changed(&|message| message.target = "/measurements?unit=kelvin".into()),
        refused
    );
    assert_eq!(
        changed(&|message| message.target = "/measurements".into()),
        refused
    );
    assert_eq!(
        changed(&|message| message.header("Content-Type").push(b'x')),
        refused
    );
    assert_eq!(changed(&|message| message.headers.swap(1, 2)), refused);
    assert_eq!(
        changed(&|message| message.headers.push(("x-device".into(), b"c3".to_vec()))),
        refused
    );
    assert_eq!(
        changed(&|message| message
            .headers
            .push(("content-digest".into(), b"md5=::".to_vec()))),
        refused
    );
    assert_eq!(changed(&|message| drop(message.headers.remove(1))), refused);
    assert_eq!(
        changed(&|message| drop(message.headers.remove(0))),
        Err(Error::MissingField)
    );
    assert_eq!(
        changed(&|message| message.body[0] ^= 1),
        Err(Error::BodyMismatch)
    );
    assert_eq!(
        changed(&|message| message.body.clear()),
        Err(Error::BodyMismatch)
    );
    let other = b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:";
    assert_eq!(
        changed(&|message| *message.header("Content-Digest") = other.to_vec()),
        refused
    );

    // Changes that do not change the meaning, or that are not signed.
    assert_eq!(
        changed(&|message| message.authority = "EXAMPLE.com:443".into()),
        Ok(())
    );
    assert_eq!(changed(&|message| message.headers.reverse()), refused);
    assert_eq!(changed(&|message| message.headers.rotate_left(3)), Ok(()));
    assert_eq!(
        changed(&|message| message.headers.push(("X-Other".into(), b"\xff\n".to_vec()))),
        Ok(())
    );
    assert_eq!(
        changed(&|message| message.header("Content-Type").extend(b" \t")),
        Ok(())
    );
}

#[test]
fn ecdsa_p256() {
    check_changes(&Message::signed(ECDSA_KEY_NAME, &mut ecdsa_key()));
}

#[test]
fn ed25519() {
    check_changes(&Message::signed(ED25519_KEY_NAME, &mut ed25519_key()));
}

/// Changes, removes and adds a character at each position of each signed field.
#[test]
fn each_character_of_each_field() {
    let message = Message::signed(ED25519_KEY_NAME, &mut ed25519_key());

    for index in 0..message.headers.len() {
        let length = message.headers[index].1.len();

        for position in 0..length {
            let original = message.headers[index].1[position];
            let mut changes = vec![
                vec![],
                vec![original, original],
                vec![b' ', original],
                vec![b'A', original],
            ];
            // `original ^ 1` is the smallest change. The other values have a meaning in Structured Fields.
            changes.extend(
                [
                    original ^ 1,
                    original ^ 0x20,
                    b'"',
                    b'\\',
                    b';',
                    b',',
                    b'=',
                    b')',
                    b'0',
                ]
                .map(|byte| vec![byte]),
            );

            for change in changes {
                let mut changed = message.clone();
                let value = &mut changed.headers[index].1;
                value.splice(position..=position, change.iter().copied());

                let start_is_a_space = position == 0 && change == [b' ', original];
                if *value == message.headers[index].1 || start_is_a_space {
                    continue;
                }

                assert!(
                    changed.verify().is_err(),
                    "{:?}",
                    String::from_utf8_lossy(&changed.headers[index].1)
                );
            }
        }
    }
}

#[test]
fn the_two_halves_of_sign_agree_with_sign() {
    let message = Message::signed(ED25519_KEY_NAME, &mut ed25519_key());
    let parameters = SignatureParameters {
        label: "*long-label.1",
        components: COMPONENTS,
        created: NOW,
        expires: None,
        keyid: ED25519_KEY_NAME,
        nonce: None,
        tag: None,
    };

    message.with_request(|request| {
        let request = Request {
            headers: &request.headers[..3],
            ..*request
        };
        let digest = BodyDigest::of(BODY);
        let (mut first, mut second) = ([0; 2048], [0; 2048]);
        let signed = sign(
            &request,
            Some(&digest),
            &parameters,
            &mut ed25519_key(),
            &mut first,
        )
        .unwrap();
        let prepared = prepare(&request, Some(&digest), &parameters, &mut second).unwrap();
        let signature = ed25519_key().sign(prepared.signature_base()).unwrap();
        assert_eq!(prepared.finish(&signature), signed);
    });
}

/// The smallest buffer that is large enough gives the same result as a large one. A smaller buffer gives an error.
#[test]
fn buffer_size() {
    // The signature base is longer than the signature in the second example only.
    for (label, components) in [
        (
            "a-label-that-is-longer-than-the-signature-base".repeat(3),
            &["@scheme"][..],
        ),
        ("a".into(), COMPONENTS),
    ] {
        let message = Message::signed(ED25519_KEY_NAME, &mut ed25519_key());
        let parameters = SignatureParameters {
            label: &label,
            components,
            created: 0,
            expires: None,
            keyid: "",
            nonce: None,
            tag: None,
        };

        message.with_request(|request| {
            let mut large = [0; 2048];
            let expected =
                sign(request, None, &parameters, &mut ed25519_key(), &mut large).unwrap();
            let mut accepted = 0;

            for size in 0..1024 {
                match sign(
                    request,
                    None,
                    &parameters,
                    &mut ed25519_key(),
                    &mut vec![0; size],
                ) {
                    Ok(signed) => {
                        assert_eq!(signed, expected);
                        accepted += 1;
                    }
                    Err(error) => {
                        assert!(matches!(error, SignError::Request(Error::BufferTooSmall)));
                        assert_eq!(accepted, 0);
                    }
                }
            }

            assert!(accepted > 0 && accepted < 1024);
        });
    }
}

#[test]
fn error_of_the_signer() {
    struct Chip;

    impl Signer for Chip {
        type Error = &'static str;

        fn sign(&mut self, _: &[u8]) -> Result<[u8; 64], Self::Error> {
            Err("no answer")
        }
    }

    let request = Request {
        method: "GET",
        target: Target::from_uri("https://example.com").unwrap(),
        headers: &[],
    };
    let parameters = SignatureParameters {
        label: "a",
        components: &["@method"],
        created: 0,
        expires: None,
        keyid: "",
        nonce: None,
        tag: None,
    };
    let error = sign(&request, None, &parameters, &mut Chip, &mut [0; 512]).unwrap_err();
    assert_eq!(error, SignError::Signer("no answer"));
    assert_eq!(error.to_string(), "the signer failed: no answer");
}
