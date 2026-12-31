use sha2::{Digest, Sha256};

use crate::structured::{Dictionary, Malformed};
use crate::{Error, Request};

/// Key of the digest algorithm in the `Content-Digest` field.
pub(crate) const ALGORITHM: &str = "sha-256";

/// SHA-256 digest of the body of a request.
///
/// The body is the content as HTTP transfers it: after the content encoding (for example `gzip`) and without the
/// transfer coding (for example the chunk sizes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyDigest([u8; 32]);

impl BodyDigest {
    /// Calculates the digest of a complete body.
    pub fn of(body: &[u8]) -> Self {
        Self(Sha256::digest(body).into())
    }

    /// Uses a digest that another implementation of SHA-256 calculated, for example a hardware accelerator.
    pub fn from_bytes(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Calculates the digest of a body that the application reads or writes in parts.
///
/// ```
/// use nanosignature::{BodyDigest, BodyHasher};
///
/// let mut hasher = BodyHasher::new();
/// hasher.update(b"first part, ");
/// hasher.update(b"second part");
/// assert_eq!(hasher.finish(), BodyDigest::of(b"first part, second part"));
/// ```
#[derive(Clone, Debug, Default)]
pub struct BodyHasher(Sha256);

impl BodyHasher {
    /// Starts the calculation.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the next part of the body.
    pub fn update(&mut self, part: &[u8]) {
        self.0.update(part);
    }

    /// Returns the digest of all the parts.
    pub fn finish(self) -> BodyDigest {
        BodyDigest(self.0.finalize().into())
    }
}

/// Reads the SHA-256 digest from the `Content-Digest` field of a request.
///
/// The digests of other algorithms are ignored, as RFC 9530 section 2 permits.
pub(crate) fn read(request: &Request<'_>) -> Result<BodyDigest, Error> {
    find(request)
        .map_err(|Malformed| Error::MalformedBodyDigest)?
        .ok_or(Error::MissingBodyDigest)
}

fn find(request: &Request<'_>) -> Result<Option<BodyDigest>, Malformed> {
    let mut found = None;

    for line in request.field_lines("content-digest") {
        let mut members = Dictionary::new(line)?;

        while let Some(key) = members.next_key()? {
            let text = members.cursor.byte_sequence()?;

            // Two digests of one algorithm are ambiguous.
            if key == ALGORITHM
                && found
                    .replace(BodyDigest(decode(text).ok_or(Malformed)?))
                    .is_some()
            {
                return Err(Malformed);
            }
        }
    }

    Ok(found)
}

/// Decodes a byte sequence that must have exactly `N` bytes.
pub(crate) fn decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    use base64ct::{Base64, Encoding};

    let mut bytes = [0; N];
    let length = Base64::decode(text, &mut bytes).ok()?.len();
    (length == N).then_some(bytes)
}
