//! Gives hostile header fields to the verifier, and compares its parser with the `sfv` crate.
//!
//! A signature that the fuzzer cannot make is not a limit: `find_key` receives the key identifier after all the checks
//! of the text, thus the comparison occurs there.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use nanosignature::{Policy, PublicKey, Request, Target, ed25519_dalek, verify};
use sfv::{BareItem, Dictionary, FieldType, ListEntry, Parser};

/// Parts of correct fields. The fuzzer combines them with arbitrary bytes to go through the first checks.
const PIECES: [&str; 40] = [
    "a=",
    "b=",
    "a=(\"@method\")",
    "b=()",
    "(",
    ")",
    "\"@method\"",
    "\"@path\"",
    "\"@query\"",
    "\"@authority\"",
    "\"@target-uri\"",
    "\"content-digest\"",
    "\"x\"",
    "\"@status\"",
    " ",
    ",",
    ", ",
    "\t",
    ";created=1",
    ";created=10",
    ";expires=9",
    ";keyid=\"k\"",
    ";keyid=\"",
    ";nonce=\"n\"",
    ";alg=\"ed25519\"",
    ";tag=\"t\"",
    ";tag=\"u\"",
    ";sf",
    ";key=\"a b\"",
    ";req",
    ":AAAA:",
    ":",
    "sha-256=",
    "\"",
    "\\\"",
    ";",
    "=",
    "0",
    "-1.5",
    "?1",
];

#[derive(Arbitrary, Debug)]
enum Piece<'a> {
    Known(u8),
    Any(&'a [u8]),
}

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    signature_input: Vec<Piece<'a>>,
    second_signature_input: Option<Vec<Piece<'a>>>,
    signature: Vec<Piece<'a>>,
    /// Adds a correct `Signature` field, because the fuzzer rarely makes two fields that agree.
    labels: u8,
    content_digest: Vec<Piece<'a>>,
    other: &'a [u8],
    tag: Option<bool>,
    now: u8,
    maximum_age: u64,
    clock_difference: u64,
    buffer_size: u16,
}

fn text(pieces: &[Piece<'_>]) -> Vec<u8> {
    let mut text = Vec::new();
    for piece in pieces {
        text.extend(match piece {
            Piece::Known(index) => PIECES[usize::from(*index) % PIECES.len()].as_bytes(),
            Piece::Any(bytes) => bytes,
        });
    }
    text
}

/// The library accepted the text of the selected signature. Another parser must agree about its meaning.
fn compare(first: &[u8], second: Option<&[u8]>, tag: Option<&str>, keyid: &str) {
    let mut text = first.to_vec();
    if let Some(second) = second {
        // The library ignores the lines that contain only spaces.
        let blank = |line: &[u8]| line.iter().all(|byte| matches!(byte, b' ' | b'\t'));
        if !blank(&text) && !blank(second) {
            text.push(b',');
        }
        text.extend(second);
    }
    let first = text
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))
        .unwrap_or(text.len());
    let last = text
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(first, |last| last + 1);
    let text = &text[first..last];
    let dictionary: Dictionary = Parser::new(text).parse().expect("sfv refuses the text");

    let mut selected = dictionary.values().filter_map(|member| match member {
        ListEntry::InnerList(list) => {
            let found = list
                .params
                .get("tag")
                .and_then(BareItem::as_string)
                .map(|found| found.as_str());
            (found == tag).then_some(list)
        }
        ListEntry::Item(_) => panic!("a member is not a list"),
    });
    let list = selected.next().expect("sfv finds no signature");
    assert!(selected.next().is_none());
    assert_eq!(
        list.params
            .get("keyid")
            .and_then(BareItem::as_string)
            .map(|text| text.as_str()),
        Some(keyid)
    );

    // The text of the signature must be the canonical serialization.
    let canonical = vec![ListEntry::InnerList(list.clone())]
        .serialize()
        .unwrap();
    assert!(
        text.windows(canonical.len())
            .any(|window| window == canonical.as_bytes()),
        "{canonical}"
    );
}

fuzz_target!(|input: Input<'_>| {
    let signature_input = text(&input.signature_input);
    let second_signature_input = input.second_signature_input.as_deref().map(text);
    let mut signature = text(&input.signature);
    match input.labels % 4 {
        0 => {}
        1 => signature = b"a=:AAAA:".to_vec(),
        2 => signature = b"b=:AAAA:, a=:AAAA:".to_vec(),
        _ => signature.extend(b", a=:AAAA:"),
    }
    let content_digest = text(&input.content_digest);
    let tag = input.tag.map(|first| if first { "t" } else { "u" });

    let mut headers = vec![
        ("Signature-Input", signature_input.as_slice()),
        ("Signature", signature.as_slice()),
        ("Content-Digest", content_digest.as_slice()),
        ("x", input.other),
        ("X", b"2"),
    ];
    if let Some(second) = &second_signature_input {
        headers.push(("signature-input", second));
    }
    let request = Request {
        method: "GET",
        target: Target::from_uri("https://example.com/a?b").unwrap(),
        headers: &headers,
    };
    let policy = Policy {
        required_components: &[],
        maximum_age: input.maximum_age,
        clock_difference: input.clock_difference,
        tag,
    };
    let find_key = |keyid: &str| {
        compare(
            &signature_input,
            second_signature_input.as_deref(),
            tag,
            keyid,
        );
        // Point of small order. A strict verification refuses each signature of this key.
        let mut point = [0; 32];
        point[0] = 1;
        ed25519_dalek::VerifyingKey::from_bytes(&point)
            .ok()
            .map(PublicKey::Ed25519)
    };
    let mut buffer = vec![0; usize::from(input.buffer_size)];
    let result = verify(
        &request,
        &policy,
        u64::from(input.now),
        find_key,
        &mut buffer,
    );
    assert!(result.is_err(), "the fuzzer has no private key");
});
