#![no_std]
#![forbid(unsafe_code)]
// The input is hostile: each operation that can panic must be visible in a review.
#![warn(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::missing_errors_doc,
    clippy::panic,
    clippy::string_slice,
    clippy::unreachable,
    clippy::unwrap_used
)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(all(feature = "ecdsa-p256", feature = "ed25519"), doc = include_str!("../README.md"))]
#![cfg_attr(
    not(all(feature = "ecdsa-p256", feature = "ed25519")),
    doc = "Signs and verifies HTTP requests with RFC 9421, without allocation."
)]

mod base;
mod digest;
mod error;
mod key;
mod request;
mod sign;
mod structured;
mod target;
mod verify;
mod writer;

pub use base::MAXIMUM_COMPONENTS;
pub use digest::{BodyDigest, BodyHasher};
#[cfg(feature = "ed25519")]
pub use ed25519_dalek;
pub use error::{Error, SignError};
pub use key::{PublicKey, SIGNATURE_LENGTH, Signer};
#[cfg(feature = "ecdsa-p256")]
pub use p256;
pub use request::Request;
pub use sign::{Prepared, SignatureParameters, SignedHeaders, prepare, sign};
pub use target::{Scheme, Target};
pub use verify::{MAXIMUM_SIGNATURES, Policy, SignedHead, Verified, verify};
