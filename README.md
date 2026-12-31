# nanosignature

`nanosignature` signs and verifies HTTP requests on microcontrollers.
It implements the part of [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) (HTTP Message Signatures) that requests need, and the SHA-256 form of `Content-Digest` of [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530).
It is `no_std` Rust without allocation and without `unsafe` code of its own.
A signature proves which key made a request and that nobody changed the covered parts, which a constant password in an `Authorization` field has never proved to anybody.

- **Algorithms:** `ecdsa-p256-sha256` and `ed25519`, each behind its own feature.
- **Keys:** a small `Signer` trait, so that the private key can stay in a security chip.
- **Memory:** one buffer, which the caller gives.
- **Verification:** strict. Text that has two possible meanings is refused.

## Terms

- A **component** is one part of a request that a signature covers. It is a header field, for example `content-type`, or a derived component, whose name starts with `@`: `@method`, `@target-uri`, `@authority`, `@scheme`, `@path` or `@query`.
- The **signature base** is the text that the key signs. It has one line for each component.
- `keyid`, `created`, `expires`, `nonce` and `tag` are parameters of the signature. The signature protects them too.

The library writes the values of three header fields: `Content-Digest`, `Signature-Input` and `Signature`.
The request of the example below looks like this:

```http
POST /measurements HTTP/1.1
Host: example.com
Content-Type: application/json
Content-Digest: sha-256=:hBTDGx96/X0KCvEiVZy8z945BqDjpAwUp/H5ONs6v3E=:
Signature-Input: sig1=("@method" "@target-uri" "content-type" "content-digest");created=1798675200;nonce="b3k2pp5k7z";keyid="sensor-42";tag="measurements"
Signature: sig1=:(64 bytes in Base64):

{"temperature":21.5}
```

## Example

A device signs a request, and a server verifies it.

```rust
use nanosignature::p256::ecdsa::{SigningKey, VerifyingKey};
use nanosignature::{BodyDigest, Policy, PublicKey, Request, SignatureParameters, Target, sign, verify};

# fn main() -> Result<(), Box<dyn core::error::Error>> {
let body = br#"{"temperature":21.5}"#;
let now = 1_798_675_200;

// On the device. A real key comes from a random number generator, not from a README.
let mut private_key = SigningKey::from_slice(&[7; 32])?;
let public_key = VerifyingKey::from(&private_key);
let mut buffer = [0; 1024];
let signed = sign(
    &Request {
        method: "POST",
        target: Target::from_uri("https://example.com/measurements")?,
        headers: &[("Content-Type", b"application/json")],
    },
    Some(&BodyDigest::of(body)),
    &SignatureParameters {
        label: "sig1",
        components: &["@method", "@target-uri", "content-type", "content-digest"],
        created: now,
        expires: None,
        keyid: "sensor-42",
        nonce: Some("b3k2pp5k7z"),
        tag: Some("measurements"),
    },
    &mut private_key,
    &mut buffer,
)?;
let content_digest = signed.content_digest.unwrap_or_default();

// On the server, with the header fields that it received.
let headers: [(&str, &[u8]); 4] = [
    ("Content-Type", b"application/json"),
    ("Content-Digest", content_digest.as_bytes()),
    ("Signature-Input", signed.signature_input.as_bytes()),
    ("Signature", signed.signature.as_bytes()),
];
let mut buffer = [0; 1024];
let head = verify(
    &Request {
        method: "POST",
        target: Target::from_uri("https://example.com/measurements")?,
        headers: &headers,
    },
    &Policy {
        required_components: &["@method", "@target-uri", "content-type", "content-digest"],
        maximum_age: 60,
        clock_difference: 5,
        tag: Some("measurements"),
    },
    now + 2,
    |keyid| (keyid == "sensor-42").then_some(PublicKey::EcdsaP256(public_key)),
    &mut buffer,
)?;

// The identity of the signer is available only after the examination of the body.
let verified = head.check_body(body)?;
assert_eq!(verified.keyid(), "sensor-42");

// The server must now refuse a nonce that it knows, and remember this one.
let nonce = verified.nonce().ok_or("the request has no nonce")?;
assert_eq!(nonce, "b3k2pp5k7z");
# Ok(())
# }
```

The `p256` and `ed25519-dalek` crates load and create the keys. The library exports the two crates.
If the signer is asynchronous, call `prepare`, sign `Prepared::signature_base` and call `Prepared::finish`.

## What the application must do

1. **Refuse repeated requests.** The library checks the age of a signature. It does not remember requests. An attacker who records a request can send it again until `Verified::acceptable_until`. The server must remember each pair (`keyid`, `nonce`) until this time, and it must refuse a request that has no nonce. The signer must use a different nonce for each request, for example 16 random bytes in Base64.
2. **Do not use the bytes of the signature for this memory.** An ECDSA signature `(r, s)` has a second valid form `(r, n - s)`. Each person can calculate it without the private key. The library accepts the two forms, because many signers and security chips do not choose one.
3. **Require `content-digest` if the request can have a body.** Without a signed digest, an attacker can remove the body, and `SignedHead::check_body` accepts an empty body. It refuses an empty body only if the signature covers a `content-length` that is not `0`.
4. **Use only the covered parts of a request.** Put each part that the application reads in `Policy::required_components`. `Verified::covers` tells if the signature covers a component.
5. **Combine all the lines of a header field before you read it.** The signature covers the combination. An attacker can divide `guest, admin` into two lines or combine two lines, and the signature stays valid. An application that reads only the first line then gets a different value.
6. **Refuse an authority that is not a name of this server.** The attacker controls the `Host` field. If two servers know the same key, a request for the first one is otherwise valid on the second one.
7. **Give the address that the client used.** A server behind a proxy must use the scheme and the authority of the client. Give the path as it was received, before the server decodes or changes it. Refuse a request that has more than one `Host` field, or a `Host` field that is different from `:authority`.
8. **Supply a correct clock.** The signer and the verifier need the time in seconds since 1 January 1970 (UTC).

## Behaviour

- **Algorithm.** It comes from the type of the public key. If the request has an `alg` parameter that is different, the request is refused.
- **Ed25519.** The verification is strict (`verify_strict` of `ed25519-dalek`). It refuses points of small order.
- **Several signatures.** The `tag` selects the signature. The request is refused if zero or two signatures have the expected `tag`. If the policy has no `tag`, a second signature without a `tag`, for example from a proxy, causes a refusal.
- **Malformed fields.** An error in one member of `Signature-Input` or `Signature` refuses the request, also if the error is in a signature that is not selected. A proxy that writes such a member thus blocks the request.
- **Base64.** Text without its `=` padding, or with unused bits that are not zero, is refused in the values that the library uses. RFC 8941 section 4.2.7 recommends that a parser accepts them. In the other members, the library examines only the characters and the padding.
- **Mandatory parameters.** A signature without `created` or `keyid` is refused.
- **Repeated header fields.** Their values are joined with a comma and a space, as RFC 9421 section 2.1 describes. Spaces and tabs at the ends of a value are removed. A value with a line break is refused.
- **Addresses.** The scheme and the host are put in lower case, the default port is removed, and an empty path becomes `/`. Percent-encoded characters and `..` segments do not change. The documentation of `Target` gives the complete list.

## Limits

- Requests only. Signed responses are not supported.
- `@request-target`, `@query-param` and the component parameters (`sf`, `key`, `bs`, `tr`, `req`) are refused.
- The algorithms RSA, HMAC and ECDSA P-384 are not supported.
- A signature covers at most 32 components, and a request has at most 8 signatures.
- The digests in `Content-Digest` cannot have parameters. A request with `sha-256=:...:;a=1` is refused.
- Text parameters contain printable ASCII characters, without `"` and `\`.
- The library has no HTTP client, no TLS, no key storage and no enrolment.
- No independent security audit was made.

## Memory and flash

The numbers are bytes that a program adds to an empty program, measured on 31 December 2026 with rustc 1.100.0, `sha2` 0.11.3, `opt-level = "z"`, `lto = "fat"` and `codegen-units = 1`.
"Compact" is the flash with `RUSTFLAGS='--cfg sha2_backend_soft="compact"'`, which selects a smaller SHA-2 implementation of the `sha2` crate.
Its effect on the time was not measured.

`thumbv7em-none-eabihf`:

| Operation | Flash | Flash, compact | Highest stack |
| --- | ---: | ---: | ---: |
| Sign, ECDSA P-256 | 36,820 | 30,008 | 4,780 |
| Verify, ECDSA P-256 | 40,978 | 34,166 | 7,172 |
| Sign, Ed25519 | 62,440 | 29,796 | 3,836 |
| Verify, Ed25519 | 61,974 | 29,332 | 8,308 |
| Sign, external security chip | 19,312 | 12,696 | 668 |

`riscv32imc-unknown-none-elf`:

| Operation | Flash | Flash, compact | Highest stack |
| --- | ---: | ---: | ---: |
| Sign, ECDSA P-256 | 43,724 | 32,660 | 4,696 |
| Verify, ECDSA P-256 | 49,180 | 38,130 | 7,032 |
| Sign, Ed25519 | 88,186 | 40,664 | 3,852 |
| Verify, Ed25519 | 85,884 | 38,364 | 8,412 |
| Sign, external security chip | 24,640 | 13,596 | 764 |

- The library uses no static RAM.
- Each program handles a request with four covered components and a body of 99 bytes. The numbers include the load of the key and the SHA-256 digest of the body.
- The numbers do not include the buffer of the caller, which had 1024 bytes.
- The stack column is for the build without the "compact" option. With this option, the stack increases by at most 172 bytes, and only for the external security chip.
- The programs ran in an emulator, not on a device. The stack is the lowest byte that the program wrote. Bytes that a function reserves and does not write can be missing from the number.
- Give the task that verifies more stack than the table shows.

To measure again, run this command in `tools/measure`:

```sh
uv run --with-requirements requirements.txt measure.py
```

## Buffer

The buffer receives the signature base: one line for each covered component, with its name and its value, then a copy of the value of `Signature-Input`.
For `sign`, it also contains the values of the header fields.
If the buffer is too small, the functions return `Error::BufferTooSmall`.
The signature base of the example has 323 bytes, and 1024 bytes are sufficient for each of the two functions.

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `ecdsa-p256` | yes | `PublicKey::EcdsaP256`, and `Signer` for the signing key of `p256` |
| `ed25519` | yes | `PublicKey::Ed25519`, and `Signer` for the signing key of `ed25519-dalek` |

Without these features, the library still signs through a `Signer` of the application, but it verifies nothing.

The minimum Rust version is 1.87, because `ecdsa` 0.17.1 needs it.
With a Rust version before 1.88, use `resolver = "3"` in `Cargo.toml` (the default of edition 2024), or select `sha2` 0.11.0 in the lock file. Newer versions of `sha2` need Rust 1.88.

## Evidence

- The tests use the examples of RFC 9421 appendix B that apply to requests and to these two algorithms.
- `tools/interoperability` compares the library with `httpsig` in both directions. It does not compare the normalisation of addresses.
- `crates/nanosignature/tests/changes.rs` changes each signed part of a request and expects a refusal.
- `tools/fuzz` sends hostile input to the parsers and compares the accepted text with the `sfv` parser.

[DESIGN.md](https://github.com/AlixANNERAUD/nanosignature/blob/main/DESIGN.md) gives the reasons for the decisions.

## License

[MIT](https://github.com/AlixANNERAUD/nanosignature/blob/main/LICENSE)
