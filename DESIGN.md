# Design

## Purpose

`nanosignature` signs and verifies HTTP requests as [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) describes.
It binds the body with the `Content-Digest` field of [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530) (SHA-256).
It is a `no_std` library without allocation and without `unsafe`.
The existing Rust implementations need an allocator (checked on 31 December 2026: `httpsig`, `web-bot-auth`, `fiki`, `wimsey-httpsig` and others).

## Scope

| Included | Left out | Reason |
| --- | --- | --- |
| Requests | Responses, `@status`, `;req` | The devices that this library is for send or receive requests. |
| `ecdsa-p256-sha256`, `ed25519` | RSA, HMAC, P-384 | Large code, or a secret that both sides share. |
| `@method`, `@target-uri`, `@authority`, `@scheme`, `@path`, `@query`, header fields | `@request-target`, `@query-param`, all component parameters (`;sf`, `;key`, `;bs`, `;tr`) | RFC 9421 advises against the first. The others need a form decoder or a complete Structured Fields serializer. |
| `Content-Digest` with SHA-256 | SHA-512, `Repr-Digest` | One algorithm is sufficient. |
| Age check | Nonce memory, key storage, enrolment, HTTP client, TLS | They belong to the application. |

## Public interface

- `Request` holds the method, a `Target` and a slice of header fields. `Target` is validated and normalised one time.
- `sign(request, body_digest, parameters, signer, buffer)` returns the values of the header fields as `SignedHeaders`.
- `prepare(...)` and `Prepared::finish(signature)` are the two halves of `sign`.
- `Signer` is a trait with one method that can fail. The keys of `p256` and `ed25519-dalek` implement it.
- `verify(request, policy, now, find_key, buffer)` returns a `SignedHead`. `SignedHead::check_body` returns a `Verified`.
- `PublicKey` is an enumeration with one variant for each algorithm.

## Decisions

1. **The signature base is in the buffer of the caller.** Strict Ed25519 verification and Ed25519 signing read the message as one slice or two times. One buffer is smaller and simpler than two code paths. The caller sets the limit of the memory.
2. **No asynchronous trait.** An asynchronous signer calls `prepare`, waits for its chip and calls `finish`. This works with each executor.
3. **The algorithm comes from the key.** The signer does not write `alg`. The verifier refuses an `alg` that is not the algorithm of the key.
4. **The body check is part of the result type.** `verify` does not give the identity of the signer. Only `check_body`, `check_digest` or the explicit `ignore_body` give it. A body that is not empty and that has no signed digest is refused. An empty body without a signed digest is accepted, because most `GET` requests have neither. Thus a policy must require `content-digest` if a body is possible. As a second barrier, a covered `content-length` that is not `0` refuses an empty body.
5. **The `tag` selects the signature.** The verifier examines the signatures whose `tag` is equal to the `tag` of the policy (or that have no `tag`, if the policy has none). It refuses the request if there is not exactly one. Labels have no meaning, as RFC 9421 section 7.2.5 says. One malformed member refuses the request, because two parsers can disagree about the text after it.
6. **Text that is not canonical is refused.** RFC 9421 section 4.1 requires the serialized value in `Signature-Input`. The library uses the received text and does not serialize it again. Two spaces, a leading zero or a repeated parameter are errors. Base64 text without padding is an error too, although RFC 8941 section 4.2.7 recommends that a parser accepts it.
7. **Unknown signature parameters are refused.** They can contain a restriction that the verifier would ignore.
8. **`created` and `keyid` are mandatory.** Without them, no age check and no key search are possible.
9. **Both forms of an ECDSA signature are accepted.** Many signers and chips produce a high `s`. Thus the bytes of a signature do not identify a request. A server must remember the pair (`keyid`, `nonce`).
10. **Field values with a line break are refused.** RFC 9112 section 5.2 permits this for obsolete line folding.
11. **Fixed limits.** A signature covers at most 32 components. A request has at most 8 signatures. The work is proportional to the length of the header fields and is limited by these numbers.
12. **The minimum Rust version is 1.87.** `ecdsa` 0.17.1, which `p256` 0.14 uses, needs it.

## Verification order

Select the signature, check the parameters and the time, check the required components, create the signature base, find the key, compare the algorithm, verify the signature. The cryptographic operation is last because it is the slowest.

## Evidence

- The applicable examples of RFC 9421 appendix B.
- A comparison in both directions with `httpsig` in `tools/interoperability`. It does not compare the normalisation of addresses. The tests of `Target` examine it.
- A test that changes each signed part and expects a refusal.
- Fuzz targets in `tools/fuzz`, with the `sfv` parser as a reference.
- Flash and stack measurements in `tools/measure`.
