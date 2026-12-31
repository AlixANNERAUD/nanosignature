//! Signs an arbitrary `Content-Digest` field, because the verifier reads this field only after a valid signature.
//!
//! The `sfv` parser is the reference: each accepted field must have the correct digest for it too.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use nanosignature::{
    BodyDigest, Error, Policy, PublicKey, Request, SignatureParameters, Target, ed25519_dalek,
    sign, verify,
};
use sfv::{Dictionary, ListEntry, Parser};

const BODY: &[u8] = b"body";
/// Digest of `BODY`, in Base64.
const DIGEST: &str = "sha-256=:Iw2DWNyOiJC0xY3utikS7i8gNXrpKlzIYbmOaP4xrLU=:";

#[derive(Arbitrary, Debug)]
enum Piece<'a> {
    Digest,
    Known(u8),
    Any(&'a [u8]),
}

const PIECES: [&str; 16] = [
    "sha-256=", "sha-512=", "md5=", ":AAAA:", "::", ":", ",", ", ", "\t", " ", "=", ";a", ";a=1",
    "sha-256", "?1", "()",
];

fn text(pieces: &[Piece<'_>]) -> Vec<u8> {
    let mut text = Vec::new();
    for piece in pieces {
        text.extend(match piece {
            Piece::Digest => DIGEST.as_bytes(),
            Piece::Known(index) => PIECES[usize::from(*index) % PIECES.len()].as_bytes(),
            Piece::Any(bytes) => bytes,
        });
    }
    text
}

/// Tells if `sfv` finds the digest of `BODY` in the lines of the field.
fn reference(lines: &[Vec<u8>]) -> bool {
    // `sfv` does not accept an empty member, but RFC 9110 section 5.6.1.2 lets a receiver ignore an empty line.
    let lines: Vec<&[u8]> = lines
        .iter()
        .map(Vec::as_slice)
        .filter(|line| !line.iter().all(|byte| matches!(byte, b' ' | b'\t')))
        .collect();
    let text = lines.join(&b","[..]);
    let text = text.trim_ascii();
    let dictionary: Dictionary = Parser::new(text).parse().expect("sfv refuses the text");
    let Some(ListEntry::Item(item)) = dictionary.get("sha-256") else {
        return false;
    };
    item.bare_item
        .as_byte_sequence()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .is_some_and(|bytes| BodyDigest::from_bytes(bytes) == BodyDigest::of(BODY))
}

fuzz_target!(|lines: Vec<Vec<Piece<'_>>>| {
    let lines: Vec<Vec<u8>> = lines.iter().map(|line| text(line)).collect();
    let mut headers: Vec<(&str, &[u8])> = lines
        .iter()
        .map(|line| ("Content-Digest", line.as_slice()))
        .collect();
    let target = Target::from_uri("https://example.com/").unwrap();
    let mut key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let public_key = PublicKey::Ed25519(key.verifying_key());
    let mut buffer = [0; 1 << 13];
    let signed = sign(
        &Request {
            method: "POST",
            target,
            headers: &headers,
        },
        None,
        &SignatureParameters {
            label: "a",
            components: &["content-digest"],
            created: 1,
            expires: None,
            keyid: "k",
            nonce: None,
            tag: None,
        },
        &mut key,
        &mut buffer,
    );
    // The field is absent, has a character that is not permitted, or is too long for the buffer.
    let Ok(signed) = signed else {
        return;
    };
    headers.push(("Signature-Input", signed.signature_input.as_bytes()));
    headers.push(("Signature", signed.signature.as_bytes()));

    let mut buffer = [0; 1 << 13];
    let head = verify(
        &Request {
            method: "POST",
            target,
            headers: &headers,
        },
        &Policy {
            required_components: &["content-digest"],
            maximum_age: 0,
            clock_difference: 0,
            tag: None,
        },
        1,
        |_| Some(public_key),
        &mut buffer,
    )
    .expect("the signature is valid");

    match head.check_body(BODY) {
        Ok(_) => assert!(reference(&lines)),
        Err(Error::BodyMismatch) => assert!(!reference(&lines)),
        Err(error) => assert!(matches!(
            error,
            Error::MissingBodyDigest | Error::MalformedBodyDigest
        )),
    }
});
