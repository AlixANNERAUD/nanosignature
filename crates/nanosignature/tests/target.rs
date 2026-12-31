//! Normalisation of the address of a request.

use nanosignature::{Error, Request, Scheme, SignatureParameters, Target, prepare};

/// Returns the values of `@target-uri`, `@scheme`, `@authority`, `@path` and `@query`.
fn components(target: Target<'_>) -> [String; 5] {
    let names = ["@target-uri", "@scheme", "@authority", "@path", "@query"];
    let parameters = SignatureParameters {
        label: "a",
        components: &names,
        created: 0,
        expires: None,
        keyid: "",
        nonce: None,
        tag: None,
    };
    let request = Request {
        method: "GET",
        target,
        headers: &[],
    };
    let mut buffer = [0; 1024];
    let prepared = prepare(&request, None, &parameters, &mut buffer).unwrap();
    let base = core::str::from_utf8(prepared.signature_base()).unwrap();
    let mut lines = base.lines();
    names.map(|name| {
        lines
            .next()
            .unwrap()
            .strip_prefix(&format!("\"{name}\": "))
            .unwrap()
            .to_string()
    })
}

#[test]
fn normalisation() {
    for (uri, expected) in [
        (
            "https://example.com/a?b",
            [
                "https://example.com/a?b",
                "https",
                "example.com",
                "/a",
                "?b",
            ],
        ),
        (
            "HTTPS://Example.COM/A?B",
            [
                "https://example.com/A?B",
                "https",
                "example.com",
                "/A",
                "?B",
            ],
        ),
        (
            "https://example.com",
            ["https://example.com/", "https", "example.com", "/", "?"],
        ),
        (
            "https://example.com?",
            ["https://example.com/?", "https", "example.com", "/", "?"],
        ),
        (
            "https://example.com?a=/?",
            [
                "https://example.com/?a=/?",
                "https",
                "example.com",
                "/",
                "?a=/?",
            ],
        ),
        (
            "https://example.com:443/",
            ["https://example.com/", "https", "example.com", "/", "?"],
        ),
        (
            "https://example.com:/",
            ["https://example.com/", "https", "example.com", "/", "?"],
        ),
        (
            "https://example.com:80/",
            [
                "https://example.com:80/",
                "https",
                "example.com:80",
                "/",
                "?",
            ],
        ),
        (
            "http://example.com:80/",
            ["http://example.com/", "http", "example.com", "/", "?"],
        ),
        (
            "http://example.com:443/",
            [
                "http://example.com:443/",
                "http",
                "example.com:443",
                "/",
                "?",
            ],
        ),
        (
            "http://192.0.2.1:65535/",
            [
                "http://192.0.2.1:65535/",
                "http",
                "192.0.2.1:65535",
                "/",
                "?",
            ],
        ),
        (
            "https://[2001:DB8::1]:443/",
            ["https://[2001:db8::1]/", "https", "[2001:db8::1]", "/", "?"],
        ),
        (
            "https://[::1]:8443",
            ["https://[::1]:8443/", "https", "[::1]:8443", "/", "?"],
        ),
        // The library does not change these parts.
        (
            "https://a./b/../c//%7e%2F",
            [
                "https://a./b/../c//%7e%2F",
                "https",
                "a.",
                "/b/../c//%7e%2F",
                "?",
            ],
        ),
    ] {
        assert_eq!(
            components(Target::from_uri(uri).unwrap()),
            expected,
            "{uri}"
        );
    }
}

#[test]
fn parts_and_uri_agree() {
    let target = Target::from_parts(Scheme::Https, "Example.com:443", "/a?b");
    assert_eq!(
        components(target.unwrap()),
        components(Target::from_uri("https://example.com/a?b").unwrap())
    );
    let target = Target::from_parts(Scheme::Http, "example.com", "");
    assert_eq!(
        components(target.unwrap()),
        components(Target::from_uri("http://example.com/").unwrap())
    );
}

#[test]
fn refused_addresses() {
    for uri in [
        "",
        "example.com",
        "/a",
        "://example.com",
        "ftp://example.com",
        "https:/example.com",
        "https://",
        "https:///a",
        "https://:443",
        "https://user@example.com",
        "https://user:password@example.com",
        "https://example.com/#a",
        "https://example.com#a",
        "https://example.com/a b",
        "https://example.com/\n",
        "https://example.com/\u{e9}",
        "https://\u{e9}.com",
        "https://exa mple.com",
        "https://exa%6Dple.com",
        "https://a,b",
        "https://example.com:0443",
        "https://example.com:65536",
        "https://example.com:99999999999999999999",
        "https://example.com:+80",
        "https://example.com:-1",
        "https://example.com:80:80",
        "https://::1",
        "https://[]",
        "https://[",
        "https://[::1",
        "https://[::1]a",
        "https://[fe80::1%25eth0]",
        "https://[[::1]]",
        "https://a\\b",
    ] {
        assert_eq!(
            Target::from_uri(uri).unwrap_err(),
            Error::InvalidTarget,
            "{uri}"
        );
    }

    for target in ["*", "a", "example.com:80", "https://example.com/", "/#"] {
        assert_eq!(
            Target::from_parts(Scheme::Https, "example.com", target).unwrap_err(),
            Error::InvalidTarget
        );
    }
}
