use crate::Error;

/// Number of bytes of a signature, for the two algorithms.
pub const SIGNATURE_LENGTH: usize = 64;

/// Private key that signs a signature base.
///
/// The keys [`p256::ecdsa::SigningKey`] (feature `ecdsa-p256`) and [`ed25519_dalek::SigningKey`] (feature `ed25519`)
/// implement this trait. Implement it for a driver if the key is in a security chip. If the driver is asynchronous, do
/// not implement it: use [`prepare`](crate::prepare) and [`Prepared::finish`](crate::Prepared::finish).
///
/// The signature must have this form:
///
/// - `ecdsa-p256-sha256`: ECDSA on the SHA-256 digest of the signature base. The result is `r` and then `s`, each as 32
///   bytes with the most significant byte first. It is not the DER form.
/// - `ed25519`: Ed25519 on the signature base itself, without a digest before it. The result is `R` and then `S`.
pub trait Signer {
    /// Error of the signer. A key in memory uses [`core::convert::Infallible`] or the error of its library.
    type Error;

    /// Signs the signature base.
    ///
    /// # Errors
    ///
    /// The signer returns its own error, for example if the security chip does not answer.
    fn sign(&mut self, signature_base: &[u8]) -> Result<[u8; SIGNATURE_LENGTH], Self::Error>;
}

/// The signature is deterministic (RFC 6979), so no random number generator is necessary.
#[cfg(feature = "ecdsa-p256")]
impl Signer for p256::ecdsa::SigningKey {
    type Error = p256::ecdsa::Error;

    fn sign(&mut self, signature_base: &[u8]) -> Result<[u8; SIGNATURE_LENGTH], Self::Error> {
        let signature: p256::ecdsa::Signature =
            p256::ecdsa::signature::Signer::try_sign(self, signature_base)?;
        Ok(signature.to_bytes().into())
    }
}

#[cfg(feature = "ed25519")]
impl Signer for ed25519_dalek::SigningKey {
    type Error = ed25519_dalek::SignatureError;

    fn sign(&mut self, signature_base: &[u8]) -> Result<[u8; SIGNATURE_LENGTH], Self::Error> {
        ed25519_dalek::Signer::try_sign(self, signature_base).map(|signature| signature.to_bytes())
    }
}

/// Public key that verifies a signature. The type of the key sets the algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublicKey {
    /// Key for `ecdsa-p256-sha256`.
    ///
    /// ECDSA signatures have two valid forms, `(r, s)` and `(r, n - s)`. The library accepts both, because many signers
    /// do not choose one. Thus a person without the private key can change the bytes of a valid signature.
    #[cfg(feature = "ecdsa-p256")]
    EcdsaP256(p256::ecdsa::VerifyingKey),
    /// Key for `ed25519`.
    ///
    /// The verification is strict: it refuses the points of small order in the key and in the signature
    /// ([`ed25519_dalek::VerifyingKey::verify_strict`]).
    #[cfg(feature = "ed25519")]
    Ed25519(ed25519_dalek::VerifyingKey),
}

impl PublicKey {
    /// Name of the algorithm in the registry of RFC 9421.
    pub fn algorithm(&self) -> &'static str {
        match *self {
            #[cfg(feature = "ecdsa-p256")]
            Self::EcdsaP256(_) => "ecdsa-p256-sha256",
            #[cfg(feature = "ed25519")]
            Self::Ed25519(_) => "ed25519",
        }
    }

    #[cfg_attr(
        not(any(feature = "ecdsa-p256", feature = "ed25519")),
        allow(unused_variables)
    )]
    pub(crate) fn verify(
        &self,
        signature_base: &[u8],
        signature: &[u8; SIGNATURE_LENGTH],
    ) -> Result<(), Error> {
        match *self {
            #[cfg(feature = "ecdsa-p256")]
            Self::EcdsaP256(ref key) => p256::ecdsa::Signature::from_slice(signature)
                .and_then(|signature| {
                    p256::ecdsa::signature::Verifier::verify(key, signature_base, &signature)
                })
                .map_err(|_| Error::InvalidSignature),
            #[cfg(feature = "ed25519")]
            Self::Ed25519(ref key) => key
                .verify_strict(
                    signature_base,
                    &ed25519_dalek::Signature::from_bytes(signature),
                )
                .map_err(|_| Error::InvalidSignature),
        }
    }
}
