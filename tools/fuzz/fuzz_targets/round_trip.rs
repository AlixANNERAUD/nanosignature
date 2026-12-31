//! Signs arbitrary requests. The verifier must accept each signed request and refuse it after a change of one byte.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use nanosignature::{
    BodyDigest, Policy, PublicKey, Request, Scheme, SignatureParameters, Target, ed25519_dalek,
    sign, verify,
};

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    method: &'a str,
    https: bool,
    authority: &'a str,
    path_and_query: &'a str,
    headers: Vec<(&'a str, &'a [u8])>,
    label: &'a str,
    components: Vec<Component<'a>>,
    created: u64,
    expires: Option<u64>,
    keyid: &'a str,
    nonce: Option<&'a str>,
    tag: Option<&'a str>,
    body: Option<&'a [u8]>,
    buffer_size: u16,
    changed_field: u8,
    changed_byte: u16,
    change: u8,
}

#[derive(Arbitrary, Debug)]
enum Component<'a> {
    Known(u8),
    Header(u8),
    Any(&'a str),
}

fuzz_target!(|input: Input<'_>| {
    let scheme = if input.https {
        Scheme::Https
    } else {
        Scheme::Http
    };
    let Ok(target) = Target::from_parts(scheme, input.authority, input.path_and_query) else {
        return;
    };
    let known = [
        "@method",
        "@target-uri",
        "@authority",
        "@scheme",
        "@path",
        "@query",
        "content-digest",
    ];
    let components: Vec<&str> = input
        .components
        .iter()
        .map(|component| match component {
            Component::Known(index) => known[usize::from(*index) % known.len()],
            Component::Header(index) if input.headers.is_empty() => {
                known[usize::from(*index) % known.len()]
            }
            Component::Header(index) => input.headers[usize::from(*index) % input.headers.len()].0,
            Component::Any(name) => name,
        })
        .collect();
    let parameters = SignatureParameters {
        label: input.label,
        components: &components,
        created: input.created,
        expires: input.expires,
        keyid: input.keyid,
        nonce: input.nonce,
        tag: input.tag,
    };
    let mut key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let public_key = PublicKey::Ed25519(key.verifying_key());
    let digest = input.body.map(BodyDigest::of);
    let mut buffer = vec![0; usize::from(input.buffer_size)];
    let request = Request {
        method: input.method,
        target,
        headers: &input.headers,
    };
    let Ok(signed) = sign(
        &request,
        digest.as_ref(),
        &parameters,
        &mut key,
        &mut buffer,
    ) else {
        return;
    };

    // The application adds the values to the request. A request that already has them is not a use of the library.
    let own = ["signature", "signature-input", "content-digest"];
    if input
        .headers
        .iter()
        .any(|(name, _)| own.iter().any(|own| name.eq_ignore_ascii_case(own)))
    {
        return;
    }
    let mut fields = vec![
        signed.signature_input.as_bytes().to_vec(),
        signed.signature.as_bytes().to_vec(),
    ];
    fields.extend(signed.content_digest.map(|value| value.as_bytes().to_vec()));

    let check = |fields: &[Vec<u8>]| {
        let mut headers = input.headers.clone();
        headers.extend(
            ["Signature-Input", "Signature", "Content-Digest"]
                .into_iter()
                .zip(fields.iter().map(Vec::as_slice)),
        );
        let request = Request {
            headers: &headers,
            ..request
        };
        let policy = Policy {
            required_components: &components,
            maximum_age: 0,
            clock_difference: 0,
            tag: input.tag,
        };
        let find_key = |keyid: &str| (keyid == input.keyid).then_some(public_key);
        let head = verify(
            &request,
            &policy,
            input.created,
            find_key,
            &mut [0; 1 << 16],
        )?;
        head.check_body(input.body.unwrap_or_default())
            .map(|verified| {
                assert_eq!(verified.nonce(), input.nonce);
                assert_eq!(verified.expires(), input.expires);
            })
    };

    assert_eq!(check(&fields), Ok(()));

    let field = usize::from(input.changed_field) % fields.len();
    let byte = usize::from(input.changed_byte) % fields[field].len();
    if input.change != 0 {
        fields[field][byte] ^= input.change;
        assert!(
            check(&fields).is_err(),
            "{:?}",
            String::from_utf8_lossy(&fields[field])
        );
    }
});
