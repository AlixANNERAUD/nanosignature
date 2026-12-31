//! Loads an ECDSA P-256 private key and signs.

#![no_std]
#![no_main]

use core::hint::black_box;

use nanosignature::p256::ecdsa::SigningKey;
use nanosignature_measure::{keys, run, sign_request};

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    run(|buffer| {
        let key = SigningKey::from_slice(black_box(&keys::ECDSA_P256_PRIVATE)).ok()?;
        sign_request(key, buffer)
    })
}
