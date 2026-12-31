//! Loads an Ed25519 public key and verifies.

#![no_std]
#![no_main]

use core::hint::black_box;

use nanosignature::PublicKey;
use nanosignature::ed25519_dalek::VerifyingKey;
use nanosignature_measure::{Fields, keys, run, verify_request};

/// Values that the program `sign_ed25519` writes. `measure.py` compares them.
static FIELDS: Fields = [
    "sha-256=:395LTewLgPNSe1krJcNjYOt7ktOduZsydQkO925SabQ=:",
    r#"sig1=("@method" "@target-uri" "content-type" "content-digest");created=1798675200;expires=1798675260;nonce="b3k2pp5k7z";keyid="sensor-42";tag="measurements""#,
    "sig1=:OQw9SYFcWUOdM2P7tqPXBqTD2627pWX12dMboeexvsmmUKNyxW+OxzdqhPc2ABzisIDXTejdtHBDT5bAQWH8BA==:",
];

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    let find_key = || {
        VerifyingKey::from_bytes(black_box(&keys::ED25519_PUBLIC))
            .ok()
            .map(PublicKey::Ed25519)
    };

    run(|buffer| verify_request(&FIELDS, find_key, buffer))
}
