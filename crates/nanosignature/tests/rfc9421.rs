//! Examples of RFC 9421. The values are copies of the text of the RFC, without its line wrapping.
//!
//! Examples that are not used as a complete signature:
//!
//! - B.2.1, B.2.2 and B.2.3 use `rsa-pss-sha512`. B.2.1 covers no component and B.2.2 uses `@query-param`: the library
//!   refuses both, and a test examines this. The signature base of B.2.3 is examined.
//! - B.2.4 signs a response. A test examines that the library refuses `@status`.
//! - B.2.5 uses `hmac-sha256`. Its signature base is examined.
//! - The second signature of section 4.3 uses `rsa-v1_5-sha256`. Its signature base is examined.

mod common;

use common::{ECDSA_KEY_NAME, ED25519_KEY_NAME, ed25519_key, find_key};
use nanosignature::{
    BodyDigest, Error, Policy, Request, Scheme, SignatureParameters, SignedHead, Target, Verified,
    prepare, sign, verify,
};

const BODY: &[u8] = br#"{"hello": "world"}"#;
const SHA_512: &str = "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:";
const CLIENT_CERT: &str = ":MIIBqDCCAU6gAwIBAgIBBzAKBggqhkjOPQQDAjA6MRswGQYDVQQKDBJMZXQncyBBdXRoZW50aWNhdGUxGzAZBgNVBAMMEkxBIEludGVybWVkaWF0ZSBDQTAeFw0yMDAxMTQyMjU1MzNaFw0yMTAxMjMyMjU1MzNaMA0xCzAJBgNVBAMMAkJDMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8YnXXfaUgmnMtOXU/IncWalRhebrXmckC8vdgJ1p5Be5F/3YC8OthxM4+k1M6aEAEFcGzkJiNy6J84y7uzo9M6NyMHAwCQYDVR0TBAIwADAfBgNVHSMEGDAWgBRm3WjLa38lbEYCuiCPct0ZaSED2DAOBgNVHQ8BAf8EBAMCBsAwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0RAQH/BBMwEYEPYmRjQGV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0gAMEUCIBHda/r1vaL6G3VliL4/Di6YK0Q6bMjeSkC3dFCOOB8TAiEAx/kHSB4urmiZ0NX5r5XarmPk0wmuydBVoU4hBVZ1yhk=:";

type Headers<'a> = Vec<(&'a str, &'a [u8])>;

/// Header fields of `test-request` in appendix B.2.
fn test_headers<'a>() -> Headers<'a> {
    vec![
        ("Host", b"example.com"),
        ("Date", b"Tue, 20 Apr 2021 02:07:55 GMT"),
        ("Content-Type", b"application/json"),
        ("Content-Digest", SHA_512.as_bytes()),
        ("Content-Length", b"18"),
    ]
}

fn test_request<'a>(host: &'a str, headers: &'a [(&'a str, &'a [u8])]) -> Request<'a> {
    Request {
        method: "POST",
        target: Target::from_parts(Scheme::Https, host, "/foo?param=Value&Pet=dog").unwrap(),
        headers,
    }
}

fn parameters<'a>(
    label: &'a str,
    components: &'a [&'a str],
    keyid: &'a str,
) -> SignatureParameters<'a> {
    SignatureParameters {
        label,
        components,
        created: 1618884473,
        expires: None,
        keyid,
        nonce: None,
        tag: None,
    }
}

fn base(request: &Request<'_>, parameters: &SignatureParameters<'_>) -> String {
    let mut buffer = [0; 2048];
    let prepared = prepare(request, None, parameters, &mut buffer).unwrap();
    String::from_utf8(prepared.signature_base().to_vec()).unwrap()
}

fn verify_at<'a>(
    request: &Request<'a>,
    now: u64,
    required_components: &[&str],
) -> Result<SignedHead<'a>, Error> {
    let policy = Policy {
        required_components,
        maximum_age: 60,
        clock_difference: 0,
        tag: None,
    };
    verify(request, &policy, now, find_key, &mut [0; 2048])
}

/// The examples have no SHA-256 digest of the body, thus these tests examine only the signature.
fn verify_example<'a>(
    request: &Request<'a>,
    required_components: &[&str],
) -> Result<Verified<'a>, Error> {
    verify_at(request, 1618884473, required_components).map(SignedHead::ignore_body)
}

#[test]
fn section_2_5_signature_base() {
    let components = [
        "@method",
        "@authority",
        "@path",
        "content-digest",
        "content-length",
        "content-type",
    ];
    assert_eq!(
        base(
            &test_request("example.com", &test_headers()),
            &parameters("sig1", &components, "test-key-rsa-pss")
        ),
        format!(
            r#""@method": POST
"@authority": example.com
"@path": /foo
"content-digest": {SHA_512}
"content-length": 18
"content-type": application/json
"@signature-params": ("@method" "@authority" "@path" "content-digest" "content-length" "content-type");created=1618884473;keyid="test-key-rsa-pss""#
        )
    );
}

#[test]
fn section_2_1_field_values() {
    let headers: Headers = vec![
        ("Host", b"www.example.com"),
        ("Date", b"Tue, 20 Apr 2021 02:07:56 GMT"),
        ("X-OWS-Header", b"   Leading and trailing whitespace.   "),
        ("Cache-Control", b"max-age=60"),
        ("Cache-Control", b"    must-revalidate"),
        ("Example-Dict", b"  a=1,    b=2;x=1;y=2,   c=(a   b   c)"),
        ("X-Empty-Header", b" "),
    ];
    let components = [
        "host",
        "date",
        "x-ows-header",
        "cache-control",
        "example-dict",
        "x-empty-header",
    ];
    let base = base(
        &test_request("www.example.com", &headers),
        &parameters("a", &components, "k"),
    );
    assert!(base.starts_with(
        "\"host\": www.example.com\n\
         \"date\": Tue, 20 Apr 2021 02:07:56 GMT\n\
         \"x-ows-header\": Leading and trailing whitespace.\n\
         \"cache-control\": max-age=60, must-revalidate\n\
         \"example-dict\": a=1,    b=2;x=1;y=2,   c=(a   b   c)\n\
         \"x-empty-header\": \n\
         \"@signature-params\": "
    ));
}

#[test]
fn section_2_1_obsolete_line_folding_is_refused() {
    let headers: Headers = vec![("X-Obs-Fold-Header", b"Obsolete\r\n    line folding.")];
    let request = test_request("www.example.com", &headers);
    let parameters = parameters("a", &["x-obs-fold-header"], "k");
    assert_eq!(
        prepare(&request, None, &parameters, &mut [0; 512]).unwrap_err(),
        Error::InvalidFieldValue
    );
}

#[test]
fn section_4_3_client_signature() {
    let components = [
        "@method",
        "@authority",
        "@path",
        "content-digest",
        "content-type",
        "content-length",
    ];
    let mut headers = test_headers();
    headers.push((
        "Signature-Input",
        br#"sig1=("@method" "@authority" "@path" "content-digest" "content-type" "content-length");created=1618884475;keyid="test-key-ecc-p256""#,
    ));
    headers.push((
        "Signature",
        b"sig1=:X5spyd6CFnAG5QnDyHfqoSNICd+BUP4LYMz2Q0JXlb//4Ijpzp+kve2w4NIyqeAuM7jTDX+sNalzA8ESSaHD3A==:",
    ));

    let head = verify_at(
        &test_request("example.com", &headers),
        1618884475,
        &components,
    )
    .unwrap();
    // The example has only a SHA-512 digest.
    assert_eq!(head.check_body(BODY).unwrap_err(), Error::MissingBodyDigest);
    let verified = head.ignore_body();
    assert_eq!(verified.keyid(), ECDSA_KEY_NAME);
    assert_eq!(verified.created(), 1618884475);
    assert!(
        components
            .iter()
            .all(|component| verified.covers(component))
    );
    assert!(!verified.covers("@query"));

    // The proxy changes the host.
    let request = test_request("origin.host.internal.example", &headers);
    assert_eq!(
        verify_at(&request, 1618884475, &components).unwrap_err(),
        Error::InvalidSignature
    );
}

#[test]
fn section_4_3_two_signatures() {
    let mut headers = test_headers();
    headers.push(("Forwarded", b"for=192.0.2.123;host=example.com;proto=https"));
    let request = test_request("origin.host.internal.example", &headers);
    let components = [
        "@method",
        "@authority",
        "@path",
        "content-digest",
        "content-type",
        "content-length",
        "forwarded",
    ];
    let parameters = SignatureParameters {
        created: 1618884480,
        ..parameters("proxy_sig", &components, "test-key-rsa")
    };
    let expected = format!(
        r#""@method": POST
"@authority": origin.host.internal.example
"@path": /foo
"content-digest": {SHA_512}
"content-type": application/json
"content-length": 18
"forwarded": for=192.0.2.123;host=example.com;proto=https
"@signature-params": ("@method" "@authority" "@path" "content-digest" "content-type" "content-length" "forwarded");created=1618884480;keyid="test-key-rsa""#
    );
    // The example also has the `alg` and `expires` parameters, which the library does not write in this order.
    assert_eq!(base(&request, &parameters), expected);

    // The two signatures have no `tag`, thus the library cannot select one of them.
    headers.push((
        "Signature-Input",
        br#"sig1=("@method" "@authority" "@path" "content-digest" "content-type" "content-length");created=1618884475;keyid="test-key-ecc-p256", proxy_sig=("@method" "@authority" "@path" "content-digest" "content-type" "content-length" "forwarded");created=1618884480;keyid="test-key-rsa";alg="rsa-v1_5-sha256";expires=1618884540"#,
    ));
    headers.push((
        "Signature",
        b"sig1=:X5spyd6CFnAG5QnDyHfqoSNICd+BUP4LYMz2Q0JXlb//4Ijpzp+kve2w4NIyqeAuM7jTDX+sNalzA8ESSaHD3A==:, proxy_sig=:S6ZzPQ==:",
    ));
    let request = test_request("origin.host.internal.example", &headers);
    assert_eq!(
        verify_at(&request, 1618884480, &[]).unwrap_err(),
        Error::AmbiguousSignature
    );
}

#[test]
fn section_7_2_8_body_digest() {
    let request = test_request("example.com", &[]);
    let parameters = parameters("sig1", &["content-digest"], "k");
    let mut buffer = [0; 512];
    let prepared = prepare(
        &request,
        Some(&BodyDigest::of(BODY)),
        &parameters,
        &mut buffer,
    )
    .unwrap();
    assert_eq!(
        prepared.finish(&[0; 64]).content_digest,
        Some("sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:")
    );
}

/// B.2.1 covers no component. B.2.2 covers a component that has a parameter. B.2.4 covers a part of a response.
#[test]
fn appendix_b_2_1_b_2_2_and_b_2_4_are_refused() {
    for (input, error) in [
        (
            r#"sig-b21=();created=1618884473;keyid="test-key-rsa-pss";nonce="b3k2pp5k7z-50gnwp.yemd""#,
            Error::NoComponent,
        ),
        (
            r#"sig-b22=("@authority" "content-digest" "@query-param";name="Pet");created=1618884473;keyid="test-key-rsa-pss""#,
            Error::UnsupportedComponent,
        ),
        (
            r#"sig-b24=("@status" "content-type" "content-digest" "content-length");created=1618884473;keyid="test-key-ecc-p256""#,
            Error::UnsupportedComponent,
        ),
    ] {
        let signature = format!("{}=:AAAA:", input.split_once('=').unwrap().0);
        let mut headers = test_headers();
        headers.push(("Signature-Input", input.as_bytes()));
        headers.push(("Signature", signature.as_bytes()));
        assert_eq!(
            verify_example(&test_request("example.com", &headers), &[]).unwrap_err(),
            error
        );
    }
}

#[test]
fn appendix_b_2_3_signature_base() {
    let components = [
        "date",
        "@method",
        "@path",
        "@query",
        "@authority",
        "content-type",
        "content-digest",
        "content-length",
    ];
    let headers = test_headers();
    assert_eq!(
        base(
            &test_request("example.com", &headers),
            &parameters("sig-b23", &components, "test-key-rsa-pss")
        ),
        format!(
            r#""date": Tue, 20 Apr 2021 02:07:55 GMT
"@method": POST
"@path": /foo
"@query": ?param=Value&Pet=dog
"@authority": example.com
"content-type": application/json
"content-digest": {SHA_512}
"content-length": 18
"@signature-params": ("date" "@method" "@path" "@query" "@authority" "content-type" "content-digest" "content-length");created=1618884473;keyid="test-key-rsa-pss""#
        )
    );
}

#[test]
fn appendix_b_2_5_signature_base() {
    let headers = test_headers();
    let parameters = parameters(
        "sig-b25",
        &["date", "@authority", "content-type"],
        "test-shared-secret",
    );
    assert_eq!(
        base(&test_request("example.com", &headers), &parameters),
        r#""date": Tue, 20 Apr 2021 02:07:55 GMT
"@authority": example.com
"content-type": application/json
"@signature-params": ("date" "@authority" "content-type");created=1618884473;keyid="test-shared-secret""#
    );
}

/// Ed25519 signatures are deterministic, thus the library must give the text of the RFC.
#[test]
fn appendix_b_2_6_ed25519() {
    const INPUT: &str = r#"sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519""#;
    const SIGNATURE: &str = "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:";
    let components = [
        "date",
        "@method",
        "@path",
        "@authority",
        "content-type",
        "content-length",
    ];
    let mut headers = test_headers();
    let mut buffer = [0; 1024];

    let signed = sign(
        &test_request("example.com", &headers),
        None,
        &parameters("sig-b26", &components, ED25519_KEY_NAME),
        &mut ed25519_key(),
        &mut buffer,
    )
    .unwrap();
    assert_eq!(signed.content_digest, None);
    assert_eq!(signed.signature_input, INPUT);
    assert_eq!(signed.signature, SIGNATURE);

    headers.push(("Signature-Input", INPUT.as_bytes()));
    headers.push(("Signature", SIGNATURE.as_bytes()));
    let request = test_request("example.com", &headers);
    let head = verify_at(&request, 1618884473, &components).unwrap();
    assert_eq!(head.ignore_body().keyid(), ED25519_KEY_NAME);
    assert_eq!(head.check_body(BODY).unwrap_err(), Error::BodyNotSigned);
    // The signature covers `content-length: 18`, thus the body is not empty.
    assert_eq!(head.check_body(b"").unwrap_err(), Error::BodyNotSigned);
}

#[test]
fn appendix_b_3_ecdsa() {
    let components = ["@path", "@query", "@method", "@authority", "client-cert"];
    let headers: Headers = vec![
        ("Host", b"service.internal.example"),
        ("Date", b"Tue, 20 Apr 2021 02:07:55 GMT"),
        ("Content-Type", b"application/json"),
        ("Content-Length", b"18"),
        ("Client-Cert", CLIENT_CERT.as_bytes()),
        (
            "Signature-Input",
            br#"ttrp=("@path" "@query" "@method" "@authority" "client-cert");created=1618884473;keyid="test-key-ecc-p256""#,
        ),
        (
            "Signature",
            b"ttrp=:xVMHVpawaAC/0SbHrKRs9i8I3eOs5RtTMGCWXm/9nvZzoHsIg6Mce9315T6xoklyy0yzhD9ah4JHRwMLOgmizw==:",
        ),
    ];
    let request = test_request("service.internal.example", &headers);
    assert_eq!(
        verify_example(&request, &components).unwrap().keyid(),
        ECDSA_KEY_NAME
    );
}

#[test]
fn appendix_b_4_transformations() {
    const TARGET: &str = "/demo?name1=Value1&Name2=value2";
    const DATE: (&str, &[u8]) = ("Date", b"Fri, 15 Jul 2022 14:24:55 GMT");
    const JSON: (&str, &[u8]) = ("Accept", b"application/json");
    const ALL: (&str, &[u8]) = ("Accept", b"*/*");

    fn check(
        method: &str,
        host: &str,
        target: &str,
        headers: &[(&str, &[u8])],
    ) -> Result<(), Error> {
        let mut headers = headers.to_vec();
        headers.push((
            "Signature-Input",
            br#"transform=("@method" "@path" "@authority" "accept");created=1618884473;keyid="test-key-ed25519""#,
        ));
        headers.push((
            "Signature",
            b"transform=:ZT1kooQsEHpZ0I1IjCqtQppOmIqlJPeo7DHR3SoMn0s5JZ1eRGS0A+vyYP9t/LXlh5QMFFQ6cpLt2m0pmj3NDA==:",
        ));
        let request = Request {
            method,
            target: Target::from_parts(Scheme::Https, host, target).unwrap(),
            headers: &headers,
        };
        verify_example(&request, &["@method", "@path", "@authority", "accept"]).map(|_| ())
    }

    // Original message.
    assert_eq!(
        check("GET", "example.org", TARGET, &[DATE, JSON, ALL]),
        Ok(())
    );
    // Additional header field and query parameter.
    let target = "/demo?name1=Value1&Name2=value2&param=added";
    let language: (&str, &[u8]) = ("Accept-Language", b"en-US,en;q=0.5");
    assert_eq!(
        check("GET", "example.org", target, &[DATE, JSON, ALL, language]),
        Ok(())
    );
    // Combined header fields.
    let referer: (&str, &[u8]) = ("Referer", b"https://developer.example.org/demo");
    let accept: (&str, &[u8]) = ("Accept", b"application/json, */*");
    assert_eq!(
        check("GET", "example.org", TARGET, &[referer, accept]),
        Ok(())
    );
    // Different order of the header fields.
    assert_eq!(
        check("GET", "example.org", TARGET, &[JSON, ALL, DATE]),
        Ok(())
    );
    // Different method and authority.
    assert_eq!(
        check("POST", "example.com", TARGET, &[DATE, JSON, ALL]),
        Err(Error::InvalidSignature)
    );
    // Different order of the lines of one header field.
    assert_eq!(
        check("GET", "example.org", TARGET, &[DATE, ALL, JSON]),
        Err(Error::InvalidSignature)
    );
}
