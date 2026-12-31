use core::fmt;

/// Reason why a request cannot be signed or is refused.
///
/// Do not send the exact reason to the sender of a refused request. It helps an attacker more than a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The buffer is too small for the signature base or for the values of the header fields.
    BufferTooSmall,
    /// The method is not an HTTP token.
    InvalidMethod,
    /// The address is not one that [`Target`](crate::Target) accepts.
    InvalidTarget,
    /// A parameter for the signature contains a character or a number that is not permitted.
    InvalidParameter,
    /// `expires` is before `created`.
    ExpiresBeforeCreated,
    /// A covered header field contains a line break, a control character or a character that is not ASCII.
    InvalidFieldValue,
    /// A covered header field is not in the request.
    MissingField,
    /// The signature covers no component.
    NoComponent,
    /// The signature covers more than [`MAXIMUM_COMPONENTS`](crate::MAXIMUM_COMPONENTS) components.
    TooManyComponents,
    /// The signature covers the same component two times.
    RepeatedComponent,
    /// A component is unknown, has parameters, or is not in lower case.
    UnsupportedComponent,
    /// The request already has a `Content-Digest` field, and the caller also gave a body digest.
    RepeatedBodyDigest,
    /// The caller gave a body digest, but `content-digest` is not in the covered components.
    UncoveredBodyDigest,
    /// The request has no signature with the expected `tag`.
    NoSignature,
    /// The request has more than one signature with the expected `tag`.
    AmbiguousSignature,
    /// The request has more than [`MAXIMUM_SIGNATURES`](crate::MAXIMUM_SIGNATURES) signatures.
    TooManySignatures,
    /// The `Signature-Input` field is not valid or is not in canonical form.
    MalformedSignatureInput,
    /// The `Signature` field is not valid, or the signature does not have 64 bytes.
    MalformedSignature,
    /// The `Signature-Input` and `Signature` fields do not have the same labels.
    LabelMismatch,
    /// The signature has a parameter that the library does not know, or a parameter with an escaped character.
    UnsupportedParameter,
    /// The signature has no `created` parameter.
    MissingCreated,
    /// The signature has no `keyid` parameter.
    MissingKeyIdentifier,
    /// `created` is in the future.
    CreatedInFuture,
    /// The signature is older than the maximum age of the policy.
    TooOld,
    /// The time of `expires` is in the past.
    Expired,
    /// The signature does not cover a component that the policy requires.
    MissingComponent,
    /// The caller does not know the key.
    UnknownKey,
    /// The `alg` parameter is not the algorithm of the key.
    AlgorithmMismatch,
    /// The signature is not valid for this request and this key.
    InvalidSignature,
    /// The request has a body, or had one when it was signed, but the signature does not cover `content-digest`.
    BodyNotSigned,
    /// The signed `Content-Digest` field is not valid.
    MalformedBodyDigest,
    /// The signed `Content-Digest` field has no `sha-256` digest.
    MissingBodyDigest,
    /// The body does not agree with the signed digest.
    BodyMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::BufferTooSmall => "the buffer is too small",
            Self::InvalidMethod => "the method is not valid",
            Self::InvalidTarget => "the address is not valid",
            Self::InvalidParameter => "a signature parameter is not valid",
            Self::ExpiresBeforeCreated => "the signature expires before its creation",
            Self::InvalidFieldValue => {
                "a covered header field has a character that is not permitted"
            }
            Self::MissingField => "a covered header field is absent",
            Self::NoComponent => "the signature covers no component",
            Self::TooManyComponents => "the signature covers too many components",
            Self::RepeatedComponent => "the signature covers a component two times",
            Self::UnsupportedComponent => "a component is not supported",
            Self::RepeatedBodyDigest => "the request already has a body digest",
            Self::UncoveredBodyDigest => "the signature does not cover the given body digest",
            Self::NoSignature => "there is no applicable signature",
            Self::AmbiguousSignature => "there is more than one applicable signature",
            Self::TooManySignatures => "there are too many signatures",
            Self::MalformedSignatureInput => "the Signature-Input field is not valid",
            Self::MalformedSignature => "the Signature field is not valid",
            Self::LabelMismatch => "the labels of the signature fields are different",
            Self::UnsupportedParameter => "a signature parameter is not supported",
            Self::MissingCreated => "the signature has no creation time",
            Self::MissingKeyIdentifier => "the signature has no key identifier",
            Self::CreatedInFuture => "the creation time of the signature is in the future",
            Self::TooOld => "the signature is too old",
            Self::Expired => "the signature is expired",
            Self::MissingComponent => "the signature does not cover a required component",
            Self::UnknownKey => "the key is unknown",
            Self::AlgorithmMismatch => "the algorithm is not the algorithm of the key",
            Self::InvalidSignature => "the signature is not valid",
            Self::BodyNotSigned => "the signature does not cover the body",
            Self::MalformedBodyDigest => "the Content-Digest field is not valid",
            Self::MissingBodyDigest => "the Content-Digest field has no SHA-256 digest",
            Self::BodyMismatch => "the body does not agree with its digest",
        })
    }
}

impl core::error::Error for Error {}

/// Error of [`sign`](crate::sign).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError<E> {
    /// The request cannot be signed.
    Request(Error),
    /// The [`Signer`](crate::Signer) failed.
    Signer(E),
}

impl<E> From<Error> for SignError<E> {
    fn from(error: Error) -> Self {
        Self::Request(error)
    }
}

impl<E: fmt::Display> fmt::Display for SignError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request(error) => error.fmt(formatter),
            Self::Signer(error) => write!(formatter, "the signer failed: {error}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for SignError<E> {}
