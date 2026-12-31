//! Signs through a signer that represents a security chip. The program contains no private key operation.

#![no_std]
#![no_main]

use core::convert::Infallible;
use core::hint::black_box;

use nanosignature::{SIGNATURE_LENGTH, Signer};
use nanosignature_measure::{run, sign_request};

struct SecureElement;

impl Signer for SecureElement {
    type Error = Infallible;

    /// A driver sends the signature base, or its digest, to the chip. This one returns a constant signature.
    fn sign(&mut self, signature_base: &[u8]) -> Result<[u8; SIGNATURE_LENGTH], Self::Error> {
        black_box(signature_base);
        Ok(black_box([0x5a; SIGNATURE_LENGTH]))
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    run(|buffer| sign_request(SecureElement, buffer))
}
