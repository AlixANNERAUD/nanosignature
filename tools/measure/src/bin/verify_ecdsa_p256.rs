//! Loads an ECDSA P-256 public key and verifies.

#![no_std]
#![no_main]

use core::hint::black_box;

use nanosignature::PublicKey;
use nanosignature::p256::ecdsa::VerifyingKey;
use nanosignature_measure::{Fields, keys, run, verify_request};

/// Values that the program `sign_ecdsa_p256` writes. `measure.py` compares them.
static FIELDS: Fields = [
    "sha-256=:395LTewLgPNSe1krJcNjYOt7ktOduZsydQkO925SabQ=:",
    r#"sig1=("@method" "@target-uri" "content-type" "content-digest");created=1798675200;expires=1798675260;nonce="b3k2pp5k7z";keyid="sensor-42";tag="measurements""#,
    "sig1=:Url4+QTMG9va/BqzyHgsoXlxGfhSUa9WVID2OTmtj9UenySERNEVtW9SOPpbueMGShkik4QapykUfZKxVsdamQ==:",
];

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    let find_key = || {
        VerifyingKey::from_sec1_bytes(black_box(&keys::ECDSA_P256_PUBLIC))
            .ok()
            .map(PublicKey::EcdsaP256)
    };

    run(|buffer| verify_request(&FIELDS, find_key, buffer))
}
