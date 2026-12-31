# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `sign`, `prepare` and `Prepared::finish` sign a request as RFC 9421 describes.
- `verify` verifies the signature of a request with a policy.
- `SignedHead::check_body` compares the body with the signed `Content-Digest` field (RFC 9530, SHA-256).
- The algorithms `ecdsa-p256-sha256` and `ed25519`, each behind its own feature.
- The `Signer` trait for a private key in a security chip.
