//! Loads an Ed25519 private key and signs.

#![no_std]
#![no_main]

use core::hint::black_box;

use nanosignature::ed25519_dalek::SigningKey;
use nanosignature_measure::{keys, run, sign_request};

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    run(|buffer| {
        let key = SigningKey::from_bytes(black_box(&keys::ED25519_PRIVATE));
        sign_request(key, buffer)
    })
}
