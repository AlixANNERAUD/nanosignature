//! Common parts of the measured programs: the request, the start and the report to `measure.py`.
//!
//! All the programs, and also the empty one, contain the request and the buffer. Thus the difference against the empty
//! program does not contain them.

#![no_std]

use core::hint::black_box;
use core::panic::PanicInfo;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};

use nanosignature::{
    BodyDigest, Policy, PublicKey, Request, SignatureParameters, SignedHeaders, Signer, Target,
    sign, verify,
};

/// Values of `STATUS`. Zero means that the program did not finish.
const ACCEPTED: u32 = 1;
const REFUSED: u32 = 2;
const PANICKED: u32 = 3;

const BUFFER_LENGTH: usize = 1024;
const CREATED: u64 = 1_798_675_200;
const KEY_IDENTIFIER: &str = "sensor-42";
const TAG: &str = "measurements";

/// Request that each program signs or verifies.
struct Input {
    method: &'static str,
    uri: &'static str,
    content_type: &'static str,
    body: &'static [u8],
}

static INPUT: Input = Input {
    method: "POST",
    uri: "https://api.example.com/v1/measurements?device=42",
    content_type: "application/json",
    body: br#"{"device":42,"time":1798675200,"temperature":21.5,"humidity":48.2,"pressure":1013.2,"battery":3.71}"#,
};

/// Values of the three header fields: `Content-Digest`, `Signature-Input` and `Signature`.
pub type Fields = [&'static str; 3];

#[unsafe(no_mangle)]
static STATUS: AtomicU32 = AtomicU32::new(0);

/// Address and length of each header field value that the program wrote or accepted.
#[unsafe(no_mangle)]
static REPORT: [(AtomicPtr<u8>, AtomicUsize); 3] =
    [const { (AtomicPtr::new(null_mut()), AtomicUsize::new(0)) }; 3];

static mut BUFFER: [u8; BUFFER_LENGTH] = [0; BUFFER_LENGTH];

/// Runs one case, reports its result and stops.
///
/// `None` is a refusal. The buffer is static, so that the stack use does not contain it.
pub fn run(case: impl FnOnce(&'static mut [u8]) -> Option<Fields>) -> ! {
    let buffer = &raw mut BUFFER;
    // SAFETY: each program calls this function one time, and there is only one thread.
    let buffer = unsafe { &mut *buffer };
    black_box(&INPUT);

    match case(black_box(buffer)) {
        Some(fields) => {
            for ((address, length), field) in REPORT.iter().zip(fields) {
                address.store(field.as_ptr().cast_mut(), Ordering::Relaxed);
                length.store(field.len(), Ordering::Relaxed);
            }

            STATUS.store(ACCEPTED, Ordering::Relaxed);
        }
        None => STATUS.store(REFUSED, Ordering::Relaxed),
    }

    finished()
}

/// The emulator stops at the address of this function.
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn finished() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    STATUS.store(PANICKED, Ordering::Relaxed);
    finished()
}

/// Signs the request. The measurement contains the SHA-256 digest of the body.
pub fn sign_request(mut signer: impl Signer, buffer: &'static mut [u8]) -> Option<Fields> {
    let input = black_box(&INPUT);
    let SignedHeaders {
        content_digest,
        signature_input,
        signature,
    } = sign(
        &Request {
            method: input.method,
            target: Target::from_uri(input.uri).ok()?,
            headers: &[("Content-Type", input.content_type.as_bytes())],
        },
        Some(&BodyDigest::of(input.body)),
        black_box(&SignatureParameters {
            label: "sig1",
            components: &["@method", "@target-uri", "content-type", "content-digest"],
            created: CREATED,
            expires: Some(CREATED + 60),
            keyid: KEY_IDENTIFIER,
            nonce: Some("b3k2pp5k7z"),
            tag: Some(TAG),
        }),
        &mut signer,
        buffer,
    )
    .ok()?;

    Some([content_digest?, signature_input, signature])
}

/// Verifies the request with the given header fields, then compares the body with its digest.
pub fn verify_request(
    fields: &'static Fields,
    find_key: impl FnOnce() -> Option<PublicKey>,
    buffer: &mut [u8],
) -> Option<Fields> {
    let input = black_box(&INPUT);
    let fields = *black_box(fields);
    let [content_digest, signature_input, signature] = fields;
    let headers = [
        ("Content-Type", input.content_type.as_bytes()),
        ("Content-Digest", content_digest.as_bytes()),
        ("Signature-Input", signature_input.as_bytes()),
        ("Signature", signature.as_bytes()),
    ];
    let verified = verify(
        &Request {
            method: input.method,
            target: Target::from_uri(input.uri).ok()?,
            headers: &headers,
        },
        black_box(&Policy {
            required_components: &["@method", "@target-uri", "content-type", "content-digest"],
            maximum_age: 60,
            clock_difference: 5,
            tag: Some(TAG),
        }),
        black_box(CREATED + 2),
        |keyid| (keyid == KEY_IDENTIFIER).then(find_key).flatten(),
        buffer,
    )
    .and_then(|head| head.check_body(input.body))
    .ok()?;

    (verified.keyid() == KEY_IDENTIFIER).then_some(fields)
}

/// Keys of RFC 9421 appendix B.1. They are public, so use them only for tests.
pub mod keys {
    /// Private key `test-key-ecc-p256`.
    pub static ECDSA_P256_PRIVATE: [u8; 32] = [
        0x52, 0x9b, 0x85, 0xf3, 0x59, 0x7e, 0x90, 0xec, 0x5b, 0x8d, 0xfe, 0xd3, 0xe2, 0x63, 0x52,
        0xbf, 0x4a, 0xf9, 0xb4, 0xde, 0xbb, 0x1a, 0x29, 0xbb, 0xae, 0x77, 0xfa, 0x10, 0x5a, 0x5c,
        0x60, 0x3b,
    ];
    /// Public key `test-key-ecc-p256`, as an uncompressed SEC1 point.
    pub static ECDSA_P256_PUBLIC: [u8; 65] = [
        0x04, 0xa8, 0x85, 0x58, 0x65, 0x52, 0xc2, 0xac, 0xf6, 0x47, 0x18, 0x78, 0xcf, 0xd7, 0xb0,
        0x93, 0x5b, 0x4f, 0xfe, 0x0f, 0xd2, 0xdf, 0xc3, 0x41, 0x24, 0x8e, 0xa1, 0x7b, 0xc4, 0x1e,
        0x05, 0x8a, 0xf0, 0x31, 0xce, 0x27, 0x37, 0xd2, 0xd3, 0x0c, 0xe0, 0x61, 0x7e, 0x85, 0x1e,
        0x83, 0xc6, 0x1e, 0xf5, 0x67, 0x9d, 0x15, 0x18, 0x67, 0x65, 0x76, 0x49, 0x03, 0x5d, 0x90,
        0xa7, 0x4c, 0xd9, 0xe8, 0x5d,
    ];
    /// Private key `test-key-ed25519`.
    pub static ED25519_PRIVATE: [u8; 32] = [
        0x9f, 0x83, 0x62, 0xf8, 0x7a, 0x48, 0x4a, 0x95, 0x4e, 0x6e, 0x74, 0x0c, 0x5b, 0x4c, 0x0e,
        0x84, 0x22, 0x91, 0x39, 0xa2, 0x0a, 0xa8, 0xab, 0x56, 0xff, 0x66, 0x58, 0x6f, 0x6a, 0x7d,
        0x29, 0xc5,
    ];
    /// Public key `test-key-ed25519`.
    pub static ED25519_PUBLIC: [u8; 32] = [
        0x26, 0xb4, 0x0b, 0x8f, 0x93, 0xff, 0xf3, 0xd8, 0x97, 0x11, 0x2f, 0x7e, 0xbc, 0x58, 0x2b,
        0x23, 0x2d, 0xbd, 0x72, 0x51, 0x7d, 0x08, 0x2f, 0xe8, 0x3c, 0xfb, 0x30, 0xdd, 0xce, 0x43,
        0xd1, 0xbb,
    ];
}
