//! Compares `nanosignature` with `httpsig-hyper`, an independent implementation of RFC 9421.
//!
//! The program makes requests from a fixed seed. For each request and each algorithm, one library signs and the other
//! one verifies, in the two directions. Then the program changes the request, and the two libraries must refuse it.
//! The addresses are in normal form, thus this is not a comparison of the normalisation.

use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures::executor::block_on;
use http_body_util::Full;
use httpsig_hyper::prelude::message_component::HttpMessageComponentId;
use httpsig_hyper::prelude::{AlgorithmName, HttpSignatureParams, SecretKey};
use httpsig_hyper::{ContentDigestType, MessageSignatureReq, RequestContentDigest};
use nanosignature::{
    BodyDigest, Error, Policy, PublicKey, Request, SignatureParameters, Target, ed25519_dalek,
    p256, sign, verify,
};

const CASES: usize = 250;
const NAMES: [&str; 9] = [
    "@method",
    "@target-uri",
    "@authority",
    "@scheme",
    "@path",
    "@query",
    "content-digest",
    "content-type",
    "x-list",
];

/// Xorshift generator. The quality of the numbers is not important, but the sequence must be the same each time.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % limit
    }

    fn pick<'a>(&mut self, values: &[&'a str]) -> &'a str {
        values[self.below(values.len())]
    }

    fn text(&mut self, characters: &[u8], maximum: usize) -> String {
        (0..self.below(maximum + 1))
            .map(|_| char::from(characters[self.below(characters.len())]))
            .collect()
    }
}

#[derive(Clone, Copy, Debug)]
enum Algorithm {
    EcdsaP256,
    Ed25519,
}

struct Case {
    method: &'static str,
    uri: String,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
    components: Vec<&'static str>,
    keyid: String,
    nonce: String,
    tag: String,
}

impl Case {
    fn new(random: &mut Random) -> Self {
        const PATH: &[u8] = b"abcXYZ019-._~!$&'()*+,;=:@/%2F";
        // Printable ASCII characters without `"` and `\`.
        let printable: Vec<u8> = (b' '..=b'~')
            .filter(|byte| !matches!(byte, b'"' | b'\\'))
            .collect();

        let scheme = random.pick(&["http", "https"]);
        let host = random.pick(&["example.com", "a.b-c.example", "192.0.2.7", "[2001:db8::1]"]);
        let port = random.pick(&["", "", ":8080", ":1"]);
        let path = match random.below(4) {
            0 => String::new(),
            _ => format!("/{}", random.text(PATH, 20)),
        };
        let query = match random.below(3) {
            0 => String::new(),
            _ => format!("?{}", random.text(PATH, 20)),
        };

        let mut headers = vec![("content-type", "application/json".to_string())];
        for _ in 0..=random.below(3) {
            // An HTTP parser removes the spaces at the ends, and `httpsig-hyper` relies on this.
            headers.push(("x-list", random.text(&printable, 30).trim().to_string()));
        }

        let mut components = NAMES.to_vec();
        for index in (1..components.len()).rev() {
            components.swap(index, random.below(index + 1));
        }
        components.truncate(1 + random.below(NAMES.len()));

        Self {
            method: random.pick(&["GET", "POST", "PUT", "DELETE", "PATCH"]),
            uri: format!("{scheme}://{host}{port}{path}{query}"),
            headers,
            body: random.text(&printable, 60).into_bytes(),
            components,
            keyid: random.text(&printable, 20),
            nonce: random.text(&printable, 20),
            tag: random.text(&printable, 20),
        }
    }

    /// Creates the request that `httpsig-hyper` reads.
    fn http(&self) -> http::Request<Full<Bytes>> {
        let mut builder = http::Request::builder().method(self.method).uri(&self.uri);
        for (name, value) in &self.headers {
            builder = builder.header(*name, value);
        }
        builder
            .body(Full::new(Bytes::from(self.body.clone())))
            .unwrap()
    }
}

fn own_key(algorithm: Algorithm, bytes: &[u8; 32]) -> PublicKey {
    match algorithm {
        Algorithm::EcdsaP256 => PublicKey::EcdsaP256(
            *p256::ecdsa::SigningKey::from_slice(bytes)
                .unwrap()
                .verifying_key(),
        ),
        Algorithm::Ed25519 => {
            PublicKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(bytes).verifying_key())
        }
    }
}

fn other_key(algorithm: Algorithm, bytes: &[u8; 32]) -> SecretKey {
    let name = match algorithm {
        Algorithm::EcdsaP256 => AlgorithmName::EcdsaP256Sha256,
        Algorithm::Ed25519 => AlgorithmName::Ed25519,
    };
    SecretKey::from_bytes(&name, bytes).unwrap()
}

/// Verifies a request of the `http` library with `nanosignature`.
fn own_verify<B>(
    request: &http::Request<B>,
    case: &Case,
    now: u64,
    key: PublicKey,
) -> Result<(), Error> {
    let uri = request.uri().to_string();
    let headers: Vec<_> = request
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_bytes()))
        .collect();
    let policy = Policy {
        required_components: &case.components,
        maximum_age: 60,
        clock_difference: 0,
        tag: Some(&case.tag),
    };
    let request = Request {
        method: request.method().as_str(),
        target: Target::from_uri(&uri)?,
        headers: &headers,
    };
    let find_key = |keyid: &str| (keyid == case.keyid).then_some(key);
    let head = verify(&request, &policy, now, find_key, &mut [0; 4096])?;

    let verified = if case.components.contains(&"content-digest") {
        head.check_body(&case.body)?
    } else {
        head.ignore_body()
    };
    assert_eq!(verified.nonce(), Some(case.nonce.as_str()));
    Ok(())
}

fn sign_here_and_verify_there(case: &Case, now: u64, algorithm: Algorithm, key: &[u8; 32]) {
    let headers: Vec<_> = case
        .headers
        .iter()
        .map(|(name, value)| (*name, value.as_bytes()))
        .collect();
    let request = Request {
        method: case.method,
        target: Target::from_uri(&case.uri).unwrap(),
        headers: &headers,
    };
    let parameters = SignatureParameters {
        label: "own",
        components: &case.components,
        created: now,
        expires: Some(now + 60),
        keyid: &case.keyid,
        nonce: Some(&case.nonce),
        tag: Some(&case.tag),
    };
    let digest = BodyDigest::of(&case.body);
    let digest = case
        .components
        .contains(&"content-digest")
        .then_some(&digest);
    let mut buffer = [0; 4096];
    let signed = match algorithm {
        Algorithm::EcdsaP256 => {
            let mut key = p256::ecdsa::SigningKey::from_slice(key).unwrap();
            sign(&request, digest, &parameters, &mut key, &mut buffer).unwrap()
        }
        Algorithm::Ed25519 => {
            let mut key = ed25519_dalek::SigningKey::from_bytes(key);
            sign(&request, digest, &parameters, &mut key, &mut buffer).unwrap()
        }
    };

    let mut request = case.http();
    let headers = request.headers_mut();
    if let Some(value) = signed.content_digest {
        headers.insert("content-digest", value.parse().unwrap());
    }
    headers.insert("signature-input", signed.signature_input.parse().unwrap());
    headers.insert("signature", signed.signature.parse().unwrap());

    let public_key = other_key(algorithm, key).public_key();
    let request = if signed.content_digest.is_some() {
        block_on(request.verify_content_digest())
            .unwrap()
            .map(|_| Full::new(Bytes::new()))
    } else {
        request
    };
    let result = block_on(request.verify_message_signature(&public_key, None));
    assert!(result.is_ok(), "{result:?} {:?}", request.headers());

    let changed = change(request, &case.components);
    assert!(block_on(changed.verify_message_signature(&public_key, None)).is_err());
    assert_eq!(
        own_verify(&changed, case, now, own_key(algorithm, key)),
        Err(Error::InvalidSignature)
    );
}

fn sign_there_and_verify_here(case: &Case, now: u64, algorithm: Algorithm, key: &[u8; 32]) {
    let components: Vec<_> = case
        .components
        .iter()
        .map(|name| HttpMessageComponentId::try_from(*name).unwrap())
        .collect();
    let signing_key = other_key(algorithm, key);
    let mut parameters = HttpSignatureParams::try_new(&components).unwrap();
    // The other library also writes the `alg` parameter.
    parameters.set_key_info(&signing_key);
    parameters
        .set_created(now)
        .set_expires(now + 60)
        .set_keyid(&case.keyid)
        .set_nonce(&case.nonce)
        .set_tag(&case.tag);

    let mut request = block_on(case.http().set_content_digest(&ContentDigestType::Sha256)).unwrap();
    block_on(request.set_message_signature(&parameters, &signing_key, Some("other"))).unwrap();

    let result = own_verify(&request, case, now, own_key(algorithm, key));
    assert_eq!(result, Ok(()), "{:?}", request.headers());

    let changed = change(request, &case.components);
    assert_eq!(
        own_verify(&changed, case, now, own_key(algorithm, key)),
        Err(Error::InvalidSignature)
    );
}

/// Changes a component that the signature covers.
fn change<B>(mut request: http::Request<B>, components: &[&str]) -> http::Request<B> {
    let uri = request.uri().to_string();
    let changed = match components[0] {
        "@method" => {
            *request.method_mut() = http::Method::HEAD;
            return request;
        }
        name if !name.starts_with('@') => {
            request.headers_mut().append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                "x".parse().unwrap(),
            );
            return request;
        }
        "@scheme" if uri.starts_with("https") => uri.replacen("https", "http", 1),
        "@scheme" => uri.replacen("http", "https", 1),
        "@authority" => uri.replacen("://", "://1", 1).replacen("1[2001", "[1", 1),
        "@query" if uri.contains('?') => format!("{uri}x"),
        "@query" => format!("{uri}?x"),
        // `@path` and `@target-uri`.
        _ => match uri.split_once('?') {
            Some((path, query)) => format!("{path}x?{query}"),
            None => format!("{uri}x"),
        },
    };
    *request.uri_mut() = changed.parse().unwrap();
    request
}

fn main() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut random = Random(0x9E37_79B9_7F4A_7C15);

    for algorithm in [Algorithm::EcdsaP256, Algorithm::Ed25519] {
        for _ in 0..CASES {
            let case = Case::new(&mut random);
            let key = core::array::from_fn(|_| random.below(255) as u8);
            sign_here_and_verify_there(&case, now, algorithm, &key);
            sign_there_and_verify_here(&case, now, algorithm, &key);
        }

        println!("{algorithm:?}: {CASES} requests agree in the two directions");
    }
}
