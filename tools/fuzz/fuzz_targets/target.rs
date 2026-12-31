//! Gives hostile addresses to the parser. The normalised address must be stable.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nanosignature::{Request, SignatureParameters, Target, prepare};

/// Returns the values of `@target-uri`, `@authority`, `@path` and `@query`.
fn components(target: Target<'_>) -> [String; 4] {
    let names = ["@target-uri", "@authority", "@path", "@query"];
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
    let mut buffer = [0; 1 << 15];
    let prepared = prepare(&request, None, &parameters, &mut buffer).unwrap();
    let base = core::str::from_utf8(prepared.signature_base()).unwrap();
    assert_eq!(base.lines().count(), names.len() + 1);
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

fuzz_target!(|uri: &str| {
    let Ok(target) = Target::from_uri(uri) else {
        return;
    };
    let normalised = components(target);
    let [uri, authority, path, query] = &normalised;
    assert!(path.starts_with('/') && query.starts_with('?'));
    assert!(uri.bytes().all(|byte| byte.is_ascii_graphic()));
    assert!(!authority.bytes().any(|byte| byte.is_ascii_uppercase()));
    assert_eq!(components(Target::from_uri(uri).unwrap()), normalised);
});
