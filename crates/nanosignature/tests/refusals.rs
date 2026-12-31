//! Requests that the library must refuse, each with the reason.

mod common;

use base64ct::{Base64, Encoding};
use common::{ECDSA_KEY_NAME, ED25519_KEY_NAME, ecdsa_key, ed25519_key, find_key};
use nanosignature::{
    BodyDigest, Error, MAXIMUM_COMPONENTS, MAXIMUM_SIGNATURES, Policy, PublicKey, Request,
    SignatureParameters, SignedHead, Signer, Target, ed25519_dalek, p256, verify,
};

const NOW: u64 = 1_800_000_000;
const POLICY: Policy = Policy {
    required_components: &["@method"],
    maximum_age: 300,
    clock_difference: 10,
    tag: None,
};
const KEY: &str = r#"keyid="test-key-ed25519""#;

/// Request that a test changes. The signature is made for the text of `list`, even if this text is not correct.
struct Example {
    method: &'static str,
    headers: Vec<(&'static str, Vec<u8>)>,
    base: String,
}

impl Example {
    /// Creates a signature with the label `a`. `lines` is the start of the signature base.
    fn new(lines: &str, list: &str) -> Self {
        let base = format!("{lines}\"@signature-params\": {list}");
        let signature = ed25519_key().sign(base.as_bytes()).unwrap();
        Self {
            method: "GET",
            headers: vec![
                ("Signature-Input", format!("a={list}").into_bytes()),
                (
                    "Signature",
                    format!("a=:{}:", Base64::encode_string(&signature)).into_bytes(),
                ),
            ],
            base,
        }
    }

    /// Creates a signature that covers only the method.
    fn method(parameters: &str) -> Self {
        Self::new("\"@method\": GET\n", &format!("(\"@method\"){parameters}"))
    }

    fn header(mut self, name: &'static str, value: impl Into<Vec<u8>>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    fn verify_with(&self, policy: &Policy<'_>, now: u64) -> Result<(), Error> {
        self.head(policy, now, |_| ())
    }

    fn head<T>(
        &self,
        policy: &Policy<'_>,
        now: u64,
        then: impl FnOnce(SignedHead<'_>) -> T,
    ) -> Result<T, Error> {
        let headers: Vec<_> = self
            .headers
            .iter()
            .map(|(name, value)| (*name, value.as_slice()))
            .collect();
        let request = Request {
            method: self.method,
            target: Target::from_uri("https://example.com/a?b").unwrap(),
            headers: &headers,
        };
        verify(&request, policy, now, find_key, &mut [0; 4096]).map(then)
    }

    fn verify(&self) -> Result<(), Error> {
        self.verify_with(&POLICY, NOW)
    }
}

fn valid() -> Example {
    Example::method(&format!(";created={NOW};{KEY}"))
}

#[test]
fn the_example_is_valid() {
    assert_eq!(valid().verify(), Ok(()));
}

#[test]
fn parameters() {
    for (parameters, expected) in [
        (format!(";{KEY};created={NOW}"), Ok(())),
        (format!(";created={NOW};{KEY};alg=\"ed25519\""), Ok(())),
        (
            format!(";created={NOW};{KEY};nonce=\"\";expires={NOW}"),
            Ok(()),
        ),
        (format!(";created={NOW}"), Err(Error::MissingKeyIdentifier)),
        (format!(";{KEY}"), Err(Error::MissingCreated)),
        (String::new(), Err(Error::MissingCreated)),
        (
            format!(";created={NOW};keyid=\"other\""),
            Err(Error::UnknownKey),
        ),
        // The algorithm of the key is the only one that is permitted.
        (
            format!(";created={NOW};{KEY};alg=\"ecdsa-p256-sha256\""),
            Err(Error::AlgorithmMismatch),
        ),
        (
            format!(";created={NOW};{KEY};alg=\"ED25519\""),
            Err(Error::AlgorithmMismatch),
        ),
        (
            format!(";created={NOW};{KEY};alg=\"\""),
            Err(Error::AlgorithmMismatch),
        ),
        (
            format!(";created={NOW};keyid=\"{ECDSA_KEY_NAME}\""),
            Err(Error::InvalidSignature),
        ),
        // Unknown and escaped parameters.
        (
            format!(";created={NOW};{KEY};audience=\"b\""),
            Err(Error::UnsupportedParameter),
        ),
        (
            format!(";created={NOW};{KEY};sf"),
            Err(Error::UnsupportedParameter),
        ),
        (
            format!(";created={NOW};{KEY};nonce=\"a\\\"b\""),
            Err(Error::UnsupportedParameter),
        ),
        // Repeated parameters. RFC 8941 uses the last one, but the text is then ambiguous.
        (
            format!(";created={NOW};created={NOW};{KEY}"),
            Err(Error::MalformedSignatureInput),
        ),
        (
            format!(";created={NOW};{KEY};{KEY}"),
            Err(Error::MalformedSignatureInput),
        ),
        // Incorrect types and forms.
        (
            format!(";created=\"{NOW}\";{KEY}"),
            Err(Error::MalformedSignatureInput),
        ),
        (
            format!(";created={NOW}.0;{KEY}"),
            Err(Error::MalformedSignatureInput),
        ),
        (
            format!(";created=0{NOW};{KEY}"),
            Err(Error::MalformedSignatureInput),
        ),
        (
            format!(";created=-{NOW};{KEY}"),
            Err(Error::MalformedSignatureInput),
        ),
        (
            format!(";created=-0;{KEY}"),
            Err(Error::MalformedSignatureInput),
        ),
        (
            format!(";created;{KEY}"),
            Err(Error::MalformedSignatureInput),
        ),
        (
            format!(";created=@{NOW};{KEY}"),
            Err(Error::MalformedSignatureInput),
        ),
        (
            format!("; created={NOW};{KEY}"),
            Err(Error::MalformedSignatureInput),
        ),
        (
            format!(";created={NOW};keyid=test-key-ed25519"),
            Err(Error::MalformedSignatureInput),
        ),
        (
            format!(";created={NOW};{KEY};nonce=:AAAA:"),
            Err(Error::MalformedSignatureInput),
        ),
        (
            format!(";created={NOW};{KEY};tag=1"),
            Err(Error::MalformedSignatureInput),
        ),
        // Integers with more than 15 digits are out of the range of Structured Fields.
        (
            format!(";created={NOW};expires=999999999999999;{KEY}"),
            Ok(()),
        ),
        (
            format!(";created={NOW};expires=1000000000000000;{KEY}"),
            Err(Error::MalformedSignatureInput),
        ),
        (
            format!(";created=99999999999999999999999;{KEY}"),
            Err(Error::MalformedSignatureInput),
        ),
    ] {
        assert_eq!(
            Example::method(&parameters).verify(),
            expected,
            "{parameters}"
        );
    }
}

#[test]
fn time() {
    let with_expires = |created: u64, expires: u64| {
        Example::method(&format!(";created={created};expires={expires};{KEY}"))
    };

    // `created` in the future.
    assert_eq!(valid().verify_with(&POLICY, NOW - 10), Ok(()));
    assert_eq!(
        valid().verify_with(&POLICY, NOW - 11),
        Err(Error::CreatedInFuture)
    );
    assert_eq!(valid().verify_with(&POLICY, 0), Err(Error::CreatedInFuture));
    // Maximum age.
    assert_eq!(valid().verify_with(&POLICY, NOW + 310), Ok(()));
    assert_eq!(valid().verify_with(&POLICY, NOW + 311), Err(Error::TooOld));
    assert_eq!(valid().verify_with(&POLICY, u64::MAX), Err(Error::TooOld));
    // `expires`.
    assert_eq!(
        with_expires(NOW, NOW + 5).verify_with(&POLICY, NOW + 15),
        Ok(())
    );
    assert_eq!(
        with_expires(NOW, NOW + 5).verify_with(&POLICY, NOW + 16),
        Err(Error::Expired)
    );
    assert_eq!(
        with_expires(NOW, NOW + 9000).verify_with(&POLICY, NOW + 311),
        Err(Error::TooOld)
    );
    assert_eq!(
        with_expires(NOW, NOW - 1).verify(),
        Err(Error::ExpiresBeforeCreated)
    );

    // The sums do not overflow.
    let policy = Policy {
        maximum_age: u64::MAX,
        clock_difference: u64::MAX,
        ..POLICY
    };
    assert_eq!(valid().verify_with(&policy, u64::MAX), Ok(()));
    assert_eq!(with_expires(0, 0).verify_with(&policy, u64::MAX), Ok(()));
}

#[test]
fn acceptable_until_is_the_last_accepted_second() {
    for (parameters, expected) in [
        (format!(";created={NOW};{KEY}"), NOW + 310),
        (
            format!(";created={NOW};expires={};{KEY}", NOW + 5),
            NOW + 15,
        ),
        (
            format!(";created={NOW};expires={};{KEY}", NOW + 9000),
            NOW + 310,
        ),
    ] {
        let example = Example::method(&parameters);
        let until = example
            .head(&POLICY, NOW, |head| head.ignore_body().acceptable_until())
            .unwrap();
        assert_eq!(until, expected);
        assert_eq!(example.verify_with(&POLICY, until), Ok(()));
        assert!(example.verify_with(&POLICY, until + 1).is_err());
    }
}

#[test]
fn components() {
    let parameters = format!(";created={NOW};{KEY}");
    let method = "\"@method\": GET\n";

    for (lines, list, expected) in [
        ("", "()", Error::NoComponent),
        (
            &*format!("{method}{method}"),
            r#"("@method" "@method")"#,
            Error::RepeatedComponent,
        ),
        (
            "\"x\": 1\n\"x\": 1\n",
            r#"("x" "x")"#,
            Error::RepeatedComponent,
        ),
        // The first line is the one that a careless verifier could accept.
        (
            "\"@method\";req: GET\n",
            r#"("@method";req)"#,
            Error::UnsupportedComponent,
        ),
        ("\"x\";sf: 1\n", r#"("x";sf)"#, Error::UnsupportedComponent),
        (
            "\"x\";key=\"a b\": 1\n",
            r#"("x";key="a b")"#,
            Error::UnsupportedComponent,
        ),
        ("\"x\";bs: 1\n", r#"("x";bs)"#, Error::UnsupportedComponent),
        ("\"x\";tr: 1\n", r#"("x";tr)"#, Error::UnsupportedComponent),
        ("\"X\": 1\n", r#"("X")"#, Error::UnsupportedComponent),
        ("\"\": 1\n", r#"("")"#, Error::UnsupportedComponent),
        ("\"x y\": 1\n", r#"("x y")"#, Error::UnsupportedComponent),
        ("\"x\\\"\": 1\n", r#"("x\"")"#, Error::UnsupportedComponent),
        (
            "\"@status\": 200\n",
            r#"("@status")"#,
            Error::UnsupportedComponent,
        ),
        (
            "\"@request-target\": /a?b\n",
            r#"("@request-target")"#,
            Error::UnsupportedComponent,
        ),
        (
            "\"@query-param\": b\n",
            r#"("@query-param")"#,
            Error::UnsupportedComponent,
        ),
        (
            "\"@signature-params\": b\n",
            r#"("@signature-params")"#,
            Error::UnsupportedComponent,
        ),
        (
            "\"@fake\": 1\n",
            r#"("@fake")"#,
            Error::UnsupportedComponent,
        ),
        (
            "\"signature\": 1\n",
            r#"("signature")"#,
            Error::UnsupportedComponent,
        ),
        (
            "\"signature-input\": 1\n",
            r#"("signature-input")"#,
            Error::UnsupportedComponent,
        ),
        (
            method,
            r#"("@method"  "x")"#,
            Error::MalformedSignatureInput,
        ),
        (method, r#"( "@method")"#, Error::MalformedSignatureInput),
        (method, r#"("@method" )"#, Error::MalformedSignatureInput),
        (method, r#"(@method)"#, Error::MalformedSignatureInput),
        (method, r#""@method""#, Error::MalformedSignatureInput),
        (method, r#"("@method"#, Error::MalformedSignatureInput),
        ("\"x\": 1\n", r#"("x")"#, Error::MissingComponent),
        (method, r#"("@method" "y")"#, Error::MissingField),
    ] {
        // A field that has the name of a derived component must have no effect.
        let example = Example::new(lines, &format!("{list}{parameters}"))
            .header("x", "1")
            .header("@fake", "1")
            .header("@method", "POST");
        assert_eq!(example.verify(), Err(expected), "{list}");
    }
}

#[test]
fn a_field_with_the_name_of_a_derived_component_is_ignored() {
    let example = valid().header("@method", "POST");
    assert_eq!(example.verify(), Ok(()));
}

#[test]
fn field_values() {
    let list = format!("(\"@method\" \"x\");created={NOW};{KEY}");
    let example =
        |signed: &str| Example::new(&format!("\"@method\": GET\n\"x\": {signed}\n"), &list);

    assert_eq!(example("1").header("X", "1").verify(), Ok(()));
    assert_eq!(example("1").header("X", " \t1\t ").verify(), Ok(()));
    assert_eq!(example("").header("X", "").verify(), Ok(()));
    assert_eq!(example("").header("X", "  ").verify(), Ok(()));
    assert_eq!(example("1\t2").header("X", "1\t2").verify(), Ok(()));
    assert_eq!(
        example("1, 2").header("X", "1").header("x", "2").verify(),
        Ok(())
    );
    assert_eq!(
        example(", ").header("X", "").header("x", "").verify(),
        Ok(())
    );
    // A person cannot add a line to a signed field.
    assert_eq!(
        example("1").header("X", "1").header("x", "").verify(),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        example("1").header("X", "1").header("x", "1").verify(),
        Err(Error::InvalidSignature)
    );

    for invalid in ["1\n2", "1\r\n 2", "1\r2", "\n", "1\0", "1\x7f", "\u{e9}"] {
        assert_eq!(
            example(invalid).header("x", invalid).verify(),
            Err(Error::InvalidFieldValue),
            "{invalid:?}"
        );
    }
    // The end of the signature base must not come from a field.
    let injected = "1\n\"y\": 2";
    let list = format!("(\"@method\" \"x\" \"y\");created={NOW};{KEY}");
    let example = Example::new(
        &format!("\"@method\": GET\n\"x\": {injected}\n\"y\": 3\n"),
        &list,
    );
    assert_eq!(
        example.header("x", injected).header("y", "3").verify(),
        Err(Error::InvalidFieldValue)
    );
}

#[test]
fn method_that_is_not_a_token() {
    for method in ["", "GET\n", "G T", "GET:"] {
        let mut example = Example::new(
            &format!("\"@method\": {method}\n"),
            &format!("(\"@method\");created={NOW};{KEY}"),
        );
        example.method = method;
        assert_eq!(example.verify(), Err(Error::InvalidMethod));
    }
}

#[test]
fn signature_fields() {
    let signature = |value: &str| {
        let mut example = valid();
        example.headers[1].1 = value.as_bytes().to_vec();
        example.verify()
    };
    let input = |value: String| {
        let mut example = valid();
        example.headers[0].1 = value.into_bytes();
        example.verify()
    };
    let text = String::from_utf8(valid().headers[1].1.clone()).unwrap();
    let list = String::from_utf8(valid().headers[0].1.clone()).unwrap();

    assert_eq!(signature(&text), Ok(()));
    assert_eq!(signature(&format!("  {text} ")), Ok(()));
    assert_eq!(signature(""), Err(Error::LabelMismatch));
    assert_eq!(
        signature(&text.replace("a=", "b=")),
        Err(Error::LabelMismatch)
    );
    assert_eq!(
        signature(&format!("{text}, b=:AAAA:")),
        Err(Error::LabelMismatch)
    );
    assert_eq!(
        signature(&format!("{text}, {text}")),
        Err(Error::MalformedSignature)
    );
    assert_eq!(
        signature(&format!("{text},")),
        Err(Error::MalformedSignature)
    );
    assert_eq!(
        signature(&format!("{text};x")),
        Err(Error::MalformedSignature)
    );
    assert_eq!(signature("a"), Err(Error::MalformedSignature));
    assert_eq!(signature("a=?1"), Err(Error::MalformedSignature));
    assert_eq!(signature("a=::"), Err(Error::MalformedSignature));
    assert_eq!(signature("a=:AAAA:"), Err(Error::MalformedSignature));
    assert_eq!(
        signature(&text.replace("==:", ":")),
        Err(Error::MalformedSignature)
    );
    assert_eq!(
        signature(&text.replace("a=:", "a=:AAAA")),
        Err(Error::MalformedSignature)
    );
    // The last character of 64 bytes in Base64 has four unused bits, which must be zero.
    let index = text.len() - 4;
    let character = char::from(text.as_bytes()[index] + 1);
    let mut changed = text.clone();
    changed.replace_range(index..=index, &character.to_string());
    assert_eq!(signature(&changed), Err(Error::MalformedSignature));

    assert_eq!(input(list.clone()), Ok(()));
    assert_eq!(
        input(format!("{list}, {list}")),
        Err(Error::MalformedSignatureInput)
    );
    assert_eq!(
        input(format!("{list}, b=(\"@method\")")),
        Err(Error::AmbiguousSignature)
    );
    assert_eq!(
        input(format!("{list}, b=(\"@method\");tag=\"t\"")),
        Err(Error::LabelMismatch)
    );
    assert_eq!(
        input(format!("{list}, b=1")),
        Err(Error::MalformedSignatureInput)
    );
    assert_eq!(input(String::new()), Err(Error::LabelMismatch));
    // The two fields have the same number of labels, but one label is different.
    let mut example = valid();
    example.headers[0].1.extend(b", b=();tag=\"t\"");
    example.headers[1].1.extend(b", c=:AAAA:");
    assert_eq!(example.verify(), Err(Error::LabelMismatch));

    // The Base64 text of a signature that is not selected must be correct too.
    for (value, expected) in [
        (", b=:AAAA:", Ok(())),
        (", b=:A:", Err(Error::MalformedSignature)),
    ] {
        let mut example = valid();
        example.headers[0].1.extend(b", b=();tag=\"t\"");
        example.headers[1].1.extend(value.as_bytes());
        assert_eq!(example.verify(), expected);
    }

    let mut example = valid();
    example.headers.clear();
    assert_eq!(example.verify(), Err(Error::NoSignature));
}

#[test]
fn tags_select_the_signature() {
    let policy = Policy {
        tag: Some("t"),
        ..POLICY
    };
    let tagged = || Example::method(&format!(";created={NOW};{KEY};tag=\"t\""));

    assert_eq!(tagged().verify_with(&policy, NOW), Ok(()));
    assert_eq!(tagged().verify(), Err(Error::NoSignature));
    assert_eq!(valid().verify_with(&policy, NOW), Err(Error::NoSignature));

    // Another signature with other components and parameters has no effect, before or after the selected one.
    let other =
        r#"b=("@status";req "x";key="a, b=(");created=1.5;tag="o\"";x=*t/k;y=:AA==:;z;w=?0"#;
    let mut example = tagged();
    example
        .headers
        .insert(0, ("signature-input", other.as_bytes().to_vec()));
    example.headers.push(("signature", b"b=:AAAA:".to_vec()));
    assert_eq!(example.verify_with(&policy, NOW), Ok(()));
    let mut example = tagged();
    example.headers[0].1.extend(format!(" ,\t{other}").bytes());
    example.headers[1].1.extend(b" ,\tb=:AAAA:");
    assert_eq!(example.verify_with(&policy, NOW), Ok(()));

    // Two signatures for the same application.
    let mut example = tagged();
    example.headers[0].1.extend(b", b=();tag=\"t\"");
    example.headers[1].1.extend(b", b=:AAAA:");
    assert_eq!(
        example.verify_with(&policy, NOW),
        Err(Error::AmbiguousSignature)
    );

    let parameters = format!(";created={NOW};{KEY};tag=\"u\";tag=\"t\"");
    assert_eq!(
        Example::method(&parameters).verify_with(&policy, NOW),
        Err(Error::MalformedSignatureInput)
    );
}

#[test]
fn each_required_component_is_necessary() {
    let example = Example::new(
        "\"@method\": GET\n\"x\": 1\n",
        &format!("(\"@method\" \"x\");created={NOW};{KEY}"),
    )
    .header("x", "1")
    .header("y", "1");
    let verify = |required_components| {
        let policy = Policy {
            required_components,
            ..POLICY
        };
        example.verify_with(&policy, NOW)
    };

    assert_eq!(verify(&[]), Ok(()));
    assert_eq!(verify(&["x", "@method"]), Ok(()));
    assert_eq!(verify(&["@method", "y"]), Err(Error::MissingComponent));
    assert_eq!(verify(&["y", "@method"]), Err(Error::MissingComponent));
    assert_eq!(
        verify(&["@method", "x", "@path"]),
        Err(Error::MissingComponent)
    );
    assert_eq!(verify(&["X"]), Err(Error::MissingComponent));
}

#[test]
fn number_of_signatures() {
    assert_eq!((MAXIMUM_SIGNATURES, MAXIMUM_COMPONENTS), (8, 32));

    for (others, expected) in [
        (MAXIMUM_SIGNATURES - 1, Ok(())),
        (MAXIMUM_SIGNATURES, Err(Error::TooManySignatures)),
    ] {
        let mut example = valid();
        for index in 0..others {
            example.headers[0]
                .1
                .extend(format!(", b{index}=();tag=\"t\"").bytes());
            example.headers[1]
                .1
                .extend(format!(", b{index}=::").bytes());
        }
        assert_eq!(example.verify(), expected);
    }
}

#[test]
fn number_of_components() {
    for (count, expected) in [
        (MAXIMUM_COMPONENTS, Ok(())),
        (MAXIMUM_COMPONENTS + 1, Err(Error::TooManyComponents)),
    ] {
        let names: Vec<String> = (1..count).map(|index| format!("x{index}")).collect();
        let lines: String = names
            .iter()
            .map(|name| format!("\"{name}\": 1\n"))
            .collect();
        let list: String = names.iter().map(|name| format!(" \"{name}\"")).collect();
        let list = format!("(\"@method\"{list});created={NOW};{KEY}");
        let mut example = Example::new(&format!("\"@method\": GET\n{lines}"), &list);
        for name in names {
            example.headers.push((name.leak(), b"1".to_vec()));
        }
        assert_eq!(example.verify(), expected);
    }
}

#[test]
fn buffer_size() {
    let example = valid();
    let headers: Vec<_> = example
        .headers
        .iter()
        .map(|(name, value)| (*name, value.as_slice()))
        .collect();
    let request = Request {
        method: "GET",
        target: Target::from_uri("https://example.com").unwrap(),
        headers: &headers,
    };
    let verify =
        |size: usize| verify(&request, &POLICY, NOW, find_key, &mut vec![0; size]).map(|_| ());

    for size in 0..example.base.len() {
        assert_eq!(verify(size), Err(Error::BufferTooSmall));
    }
    assert_eq!(verify(example.base.len()), Ok(()));
}

fn body_example(digest: &str) -> Example {
    let lines = format!("\"@method\": GET\n\"content-digest\": {digest}\n");
    Example::new(
        &lines,
        &format!("(\"@method\" \"content-digest\");created={NOW};{KEY}"),
    )
}

#[test]
fn body() {
    let body = b"{\"hello\": \"world\"}";
    let sha_256 = "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:";
    let check = |example: &Example, body: &[u8]| {
        example
            .head(&POLICY, NOW, |head| head.check_body(body).map(|_| ()))
            .unwrap()
    };
    let covered =
        |digest: &str| check(&body_example(digest).header("Content-Digest", digest), body);

    assert_eq!(covered(sha_256), Ok(()));
    assert_eq!(
        covered(&format!("md5=:AAAA:, {sha_256}, sha-512=:AAAA:")),
        Ok(())
    );
    assert_eq!(covered("sha-512=:AAAA:"), Err(Error::MissingBodyDigest));
    assert_eq!(covered(""), Err(Error::MissingBodyDigest));
    assert_eq!(
        covered(&format!("{sha_256}, {sha_256}")),
        Err(Error::MalformedBodyDigest)
    );
    assert_eq!(
        covered(&format!("{sha_256}, md5")),
        Err(Error::MalformedBodyDigest)
    );
    assert_eq!(covered("sha-256=:X48E:"), Err(Error::MalformedBodyDigest));
    assert_eq!(
        covered(&format!("{sha_256}, md5=:A:")),
        Err(Error::MalformedBodyDigest)
    );
    assert_eq!(
        covered(&sha_256.replace("=:X", "=:AAAAX")),
        Err(Error::MalformedBodyDigest)
    );
    assert_eq!(
        covered(&sha_256.replace("sha", "SHA")),
        Err(Error::MalformedBodyDigest)
    );

    let example = body_example(sha_256).header("Content-Digest", sha_256);
    assert_eq!(
        check(&example, b"{\"hello\": \"World\"}"),
        Err(Error::BodyMismatch)
    );
    assert_eq!(check(&example, b""), Err(Error::BodyMismatch));
    let digest = BodyDigest::of(body);
    assert!(
        example
            .head(&POLICY, NOW, |head| head.check_digest(digest).is_ok())
            .unwrap()
    );

    // The digest is in the request, but the signature does not cover it.
    let example = valid().header("Content-Digest", sha_256);
    assert_eq!(check(&example, body), Err(Error::BodyNotSigned));
    assert_eq!(check(&valid(), body), Err(Error::BodyNotSigned));
    assert_eq!(check(&valid(), b""), Ok(()));
}

/// A person who removes the body must not get a different accepted request, if the signature shows that there was a body.
#[test]
fn removed_body() {
    let check = |covered: &str, received: Option<&str>, body: &[u8]| {
        let mut example = Example::new(
            &format!("\"@method\": GET\n\"content-length\": {covered}\n"),
            &format!("(\"@method\" \"content-length\");created={NOW};{KEY}"),
        );
        for line in received.unwrap_or(covered).split(", ") {
            example = example.header("Content-Length", line);
        }
        example.head(&POLICY, NOW, |head| head.check_body(body).map(|_| ()))
    };

    assert_eq!(check("18", None, b""), Ok(Err(Error::BodyNotSigned)));
    assert_eq!(check("0, 18", None, b""), Ok(Err(Error::BodyNotSigned)));
    assert_eq!(check("00", None, b""), Ok(Err(Error::BodyNotSigned)));
    assert_eq!(check("0", None, b""), Ok(Ok(())));
    assert_eq!(check("0", None, b"a"), Ok(Err(Error::BodyNotSigned)));
    assert_eq!(check("18", Some("0"), b""), Err(Error::InvalidSignature));

    // A length that the signature does not cover proves nothing.
    let example = valid().header("Content-Length", "18");
    assert_eq!(
        example.head(&POLICY, NOW, |head| head.check_body(b"").map(|_| ())),
        Ok(Ok(()))
    );
}

fn verify_signature(
    key: PublicKey,
    algorithm: &str,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Result<(), Error> {
    let list = format!("(\"@method\");created={NOW};keyid=\"k\";alg=\"{algorithm}\"");
    let signature = sign(format!("\"@method\": GET\n\"@signature-params\": {list}").as_bytes());
    let input = format!("a={list}");
    let signature = format!("a=:{}:", Base64::encode_string(&signature));
    let request = Request {
        method: "GET",
        target: Target::from_uri("https://example.com").unwrap(),
        headers: &[
            ("signature-input", input.as_bytes()),
            ("signature", signature.as_bytes()),
        ],
    };
    verify(&request, &POLICY, NOW, |_| Some(key), &mut [0; 512]).map(|_| ())
}

#[test]
fn ecdsa_forms() {
    let key = find_key(ECDSA_KEY_NAME).unwrap();
    let verify = |change: fn(p256::ecdsa::Signature) -> Vec<u8>| {
        verify_signature(key, "ecdsa-p256-sha256", |base| {
            change(p256::ecdsa::signature::Signer::sign(&ecdsa_key(), base))
        })
    };

    assert_eq!(verify(|signature| signature.to_bytes().to_vec()), Ok(()));
    // The other valid form of the same signature is accepted, as the documentation says.
    assert_eq!(
        verify(|signature| {
            let (r, s) = signature.split_scalars();
            let other = p256::ecdsa::Signature::from_scalars(r, -s).unwrap();
            assert_ne!(other, signature);
            other.to_bytes().to_vec()
        }),
        Ok(())
    );
    assert_eq!(
        verify(|signature| signature.to_der().as_bytes().to_vec()),
        Err(Error::MalformedSignature)
    );
    assert_eq!(verify(|_| vec![0; 64]), Err(Error::InvalidSignature));
    assert_eq!(verify(|_| vec![0xff; 64]), Err(Error::InvalidSignature));
}

/// The key and the signature are the neutral element, thus a verification that is not strict accepts each message.
#[test]
fn ed25519_verification_is_strict() {
    use ed25519_dalek::Verifier;

    let mut point = [0; 32];
    point[0] = 1;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&point).unwrap();
    let mut signature = [0; 64];
    signature[0] = 1;
    assert!(
        key.verify(
            b"any message",
            &ed25519_dalek::Signature::from_bytes(&signature)
        )
        .is_ok()
    );
    assert_eq!(
        verify_signature(PublicKey::Ed25519(key), "ed25519", |_| signature.to_vec()),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn signing() {
    const PARAMETERS: SignatureParameters = SignatureParameters {
        label: "a",
        components: &["@method"],
        created: NOW,
        expires: None,
        keyid: ED25519_KEY_NAME,
        nonce: None,
        tag: None,
    };
    let sign = |parameters: &SignatureParameters<'_>| {
        let request = Request {
            method: "GET",
            target: Target::from_uri("https://example.com").unwrap(),
            headers: &[("Content-Digest", b"sha-256=::"), ("x", b"1\n2")],
        };
        let mut buffer = [0; 1024];
        nanosignature::prepare(&request, None, parameters, &mut buffer).map(|_| ())
    };

    assert_eq!(sign(&PARAMETERS), Ok(()));
    for label in ["", "A", "1", "a b", "a=", "a,b", "\u{e9}"] {
        assert_eq!(
            sign(&SignatureParameters {
                label,
                ..PARAMETERS
            }),
            Err(Error::InvalidParameter),
            "{label}"
        );
    }
    for text in ["\"", "\\", "a\nb", "\u{e9}", "\x7f"] {
        assert_eq!(
            sign(&SignatureParameters {
                keyid: text,
                ..PARAMETERS
            }),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            sign(&SignatureParameters {
                nonce: Some(text),
                ..PARAMETERS
            }),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            sign(&SignatureParameters {
                tag: Some(text),
                ..PARAMETERS
            }),
            Err(Error::InvalidParameter)
        );
    }
    for (components, error) in [
        (&[][..], Error::NoComponent),
        (&["@method", "@method"], Error::RepeatedComponent),
        (&["Content-Type"], Error::UnsupportedComponent),
        (&["a\" \"b"], Error::UnsupportedComponent),
        (&["@signature-params"], Error::UnsupportedComponent),
        (&["y"], Error::MissingField),
        (&["x"], Error::InvalidFieldValue),
    ] {
        assert_eq!(
            sign(&SignatureParameters {
                components,
                ..PARAMETERS
            }),
            Err(error),
            "{components:?}"
        );
    }

    let maximum = 999_999_999_999_999;
    let with = |created, expires| {
        sign(&SignatureParameters {
            created,
            expires,
            ..PARAMETERS
        })
    };
    assert_eq!(with(maximum, Some(maximum)), Ok(()));
    assert_eq!(with(maximum + 1, None), Err(Error::InvalidParameter));
    assert_eq!(with(0, Some(maximum + 1)), Err(Error::InvalidParameter));
    assert_eq!(with(5, Some(4)), Err(Error::ExpiresBeforeCreated));

    // Body digest.
    let digest = BodyDigest::of(b"body");
    let prepare = |components, headers| {
        let request = Request {
            method: "GET",
            target: Target::from_uri("https://example.com").unwrap(),
            headers,
        };
        let parameters = SignatureParameters {
            components,
            ..PARAMETERS
        };
        nanosignature::prepare(&request, Some(&digest), &parameters, &mut [0; 1024]).map(|_| ())
    };
    assert_eq!(prepare(&["content-digest"], &[]), Ok(()));
    assert_eq!(prepare(&["@method"], &[]), Err(Error::UncoveredBodyDigest));
    assert_eq!(
        prepare(&["content-digest"], &[("Content-Digest", b"a=::")]),
        Err(Error::RepeatedBodyDigest)
    );
}
