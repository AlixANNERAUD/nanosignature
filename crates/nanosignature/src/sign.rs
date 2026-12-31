use base64ct::{Base64, Encoding};

use crate::base::{self, Components};
use crate::digest::{ALGORITHM, BodyDigest};
use crate::key::{SIGNATURE_LENGTH, Signer};
use crate::request::check_name;
use crate::structured::{Cursor, Dictionary, InnerList, Malformed};
use crate::writer::{Writer, written};
use crate::{Error, Request, SignError};

/// Largest integer of Structured Fields (RFC 8941 section 3.3.1).
const MAXIMUM_INTEGER: u64 = 999_999_999_999_999;

/// Covered components and parameters of a new signature.
///
/// The library does not write the `alg` parameter: the receiver must take the algorithm from the key. The text
/// parameters accept the printable ASCII characters and the space, but not `"` and `\`.
#[derive(Clone, Copy, Debug)]
pub struct SignatureParameters<'a> {
    /// Label of the signature in the two header fields, for example `sig1`. It starts with a lower case letter or `*`
    /// and contains lower case letters, digits, `_`, `-`, `.` and `*`. The signature does not cover it.
    pub label: &'a str,
    /// Names of the covered components, for example `@method` or `content-type`, in lower case.
    pub components: &'a [&'a str],
    /// Time of the signature, in seconds since 1 January 1970 (UTC).
    pub created: u64,
    /// Time after which the receiver must refuse the signature, in seconds since 1 January 1970 (UTC).
    pub expires: Option<u64>,
    /// Identifier of the key. The receiver uses it to find the public key.
    pub keyid: &'a str,
    /// Value that is different for each request. The receiver uses it to refuse a repeated request.
    pub nonce: Option<&'a str>,
    /// Name of the application or protocol for which the signature is made.
    pub tag: Option<&'a str>,
}

impl SignatureParameters<'_> {
    /// Writes the member of the `Signature-Input` field.
    fn write(&self, writer: &mut Writer<'_>) -> Result<(), Error> {
        let mut label = Cursor::new(self.label);

        if label.key().is_err() || !label.is_empty() {
            return Err(Error::InvalidParameter);
        }

        if self.expires.is_some_and(|expires| expires < self.created) {
            return Err(Error::ExpiresBeforeCreated);
        }

        writer.push(self.label)?;
        writer.push("=")?;

        // For an empty list, the first iteration does not occur and `Components::new` refuses the result.
        let mut separator = "(\"";
        for name in self.components {
            check_name(name)?;
            writer.push(separator)?;
            writer.push(name)?;
            writer.push("\"")?;
            separator = " \"";
        }

        writer.push(if self.components.is_empty() {
            "()"
        } else {
            ")"
        })?;

        // RFC 9421 permits each order. Some verifiers accept only this one, for example `httpsig` 0.0.27.
        write_integer(writer, ";created=", self.created)?;

        if let Some(expires) = self.expires {
            write_integer(writer, ";expires=", expires)?;
        }

        if let Some(nonce) = self.nonce {
            write_string(writer, ";nonce=\"", nonce)?;
        }

        write_string(writer, ";keyid=\"", self.keyid)?;

        if let Some(tag) = self.tag {
            write_string(writer, ";tag=\"", tag)?;
        }

        Ok(())
    }
}

fn write_integer(writer: &mut Writer<'_>, name: &str, value: u64) -> Result<(), Error> {
    if value > MAXIMUM_INTEGER {
        return Err(Error::InvalidParameter);
    }

    writer.push(name)?;
    writer.push_integer(value)
}

fn write_string(writer: &mut Writer<'_>, name: &str, value: &str) -> Result<(), Error> {
    if !value
        .bytes()
        .all(|byte| matches!(byte, b' '..=b'~') && byte != b'"' && byte != b'\\')
    {
        return Err(Error::InvalidParameter);
    }

    writer.push(name)?;
    writer.push(value)?;
    writer.push("\"")
}

/// Values of the header fields that the application adds to the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedHeaders<'b> {
    /// Value of `Content-Digest`, if the caller gave a body digest.
    pub content_digest: Option<&'b str>,
    /// Value of `Signature-Input`.
    pub signature_input: &'b str,
    /// Value of `Signature`.
    pub signature: &'b str,
}

/// Request that waits for its signature.
///
/// Use it when the signer is asynchronous: call [`prepare`], sign [`signature_base`](Self::signature_base) as the
/// documentation of [`Signer`] describes, then call [`finish`](Self::finish).
///
/// ```
/// # use nanosignature::{BodyDigest, Error, Request, SignatureParameters, Target, prepare};
/// # struct Chip;
/// # impl Chip {
/// #     async fn sign(&mut self, _message: &[u8]) -> Result<[u8; 64], Error> { Ok([0; 64]) }
/// # }
/// async fn sign_with(chip: &mut Chip, request: &Request<'_>, parameters: &SignatureParameters<'_>) -> Result<(), Error> {
///     let mut buffer = [0; 1024];
///     let prepared = prepare(request, None, parameters, &mut buffer)?;
///     let signature = chip.sign(prepared.signature_base()).await?;
///     let headers = prepared.finish(&signature);
///     // Send the request with these header fields.
///     # let _ = headers;
///     Ok(())
/// }
/// ```
#[derive(Debug)]
#[must_use = "the request has no signature until `finish`"]
pub struct Prepared<'b> {
    /// Values of `Content-Digest` and of `Signature-Input`, one after the other.
    values: &'b [u8],
    /// Number of bytes of the value of `Content-Digest`.
    digest_length: usize,
    label_length: usize,
    /// Signature base, then unused bytes. `finish` writes the value of `Signature` here.
    rest: &'b mut [u8],
    base_length: usize,
}

impl<'b> Prepared<'b> {
    /// Returns the bytes that the private key signs.
    pub fn signature_base(&self) -> &[u8] {
        self.rest.get(..self.base_length).unwrap_or_default()
    }

    /// Adds the signature and returns the values of the header fields.
    ///
    /// The library does not examine the signature.
    pub fn finish(self, signature: &[u8; SIGNATURE_LENGTH]) -> SignedHeaders<'b> {
        let (content_digest, signature_input) = self
            .values
            .split_at_checked(self.digest_length)
            .unwrap_or_default();
        let signature_input = written(signature_input);
        let label = signature_input.get(..self.label_length).unwrap_or_default();

        let mut writer = Writer::new(self.rest);
        // `prepare` made sure that the buffer has the space for the signature, thus this does not fail.
        let _ = write_signature(&mut writer, label, signature);
        let length = writer.length();
        let rest: &'b [u8] = self.rest;

        SignedHeaders {
            content_digest: (!content_digest.is_empty()).then(|| written(content_digest)),
            signature_input,
            signature: written(rest.get(..length).unwrap_or_default()),
        }
    }
}

fn write_signature(
    writer: &mut Writer<'_>,
    label: &str,
    signature: &[u8; SIGNATURE_LENGTH],
) -> Result<(), Error> {
    writer.push(label)?;
    writer.push("=")?;
    writer.push_byte_sequence(signature)
}

fn read_back(signature_input: &[u8]) -> Result<InnerList<'_>, Malformed> {
    let mut members = Dictionary::new(signature_input)?;
    members.next_key()?;
    members.cursor.inner_list()
}

/// Creates the signature base of a request. This is the first half of [`sign`].
///
/// # Errors
///
/// The same errors as [`sign`], but not the errors of the signer.
pub fn prepare<'b>(
    request: &Request<'_>,
    body_digest: Option<&BodyDigest>,
    parameters: &SignatureParameters<'_>,
    buffer: &'b mut [u8],
) -> Result<Prepared<'b>, Error> {
    let mut writer = Writer::new(buffer);

    if let Some(digest) = body_digest {
        if request.field_lines("content-digest").next().is_some() {
            return Err(Error::RepeatedBodyDigest);
        }

        if !parameters.components.contains(&"content-digest") {
            return Err(Error::UncoveredBodyDigest);
        }

        writer.push(ALGORITHM)?;
        writer.push("=")?;
        writer.push_byte_sequence(digest.as_bytes())?;
    }

    let digest_length = writer.length();
    parameters.write(&mut writer)?;
    let values_length = writer.length();
    let (values, rest) = buffer
        .split_at_mut_checked(values_length)
        .ok_or(Error::BufferTooSmall)?;
    let values: &'b [u8] = values;
    let (content_digest, signature_input) =
        values.split_at_checked(digest_length).unwrap_or_default();

    // The library reads its own text with the parser of the verifier. Thus the verifier accepts the text.
    let list = read_back(signature_input).map_err(|Malformed| Error::InvalidParameter)?;
    let components = Components::new(&list)?;

    let mut writer = Writer::new(rest);
    let content_digest = body_digest.map(|_| written(content_digest));
    base::write(request, content_digest, components, &list, &mut writer)?;
    let base_length = writer.length();

    // Label, equals sign, two colons and the signature.
    let signature_length = parameters
        .label
        .len()
        .saturating_add(3)
        .saturating_add(Base64::encoded_len(&[0; SIGNATURE_LENGTH]));

    if rest.len() < signature_length {
        return Err(Error::BufferTooSmall);
    }

    Ok(Prepared {
        values,
        digest_length,
        label_length: parameters.label.len(),
        rest,
        base_length,
    })
}

/// Signs a request.
///
/// `body_digest` is the digest of the body. The library then writes the value of `Content-Digest`, and `components` must
/// contain `content-digest`. If the request has a body, always give its digest: a signature without it does not protect
/// the body, and [`verify`](crate::verify) refuses such a request.
///
/// `buffer` receives the header field values and, during the operation, the signature base. The signature base has one
/// line for each covered component, with its name and its value, and a copy of the value of `Signature-Input`.
///
/// # Errors
///
/// [`SignError::Request`] if a parameter or the address is not valid, if a covered header field is absent or has
/// characters that are not permitted, or if the buffer is too small. [`SignError::Signer`] if the signer fails.
pub fn sign<'b, S: Signer>(
    request: &Request<'_>,
    body_digest: Option<&BodyDigest>,
    parameters: &SignatureParameters<'_>,
    signer: &mut S,
    buffer: &'b mut [u8],
) -> Result<SignedHeaders<'b>, SignError<S::Error>> {
    let prepared = prepare(request, body_digest, parameters, buffer)?;
    let signature = signer
        .sign(prepared.signature_base())
        .map_err(SignError::Signer)?;
    Ok(prepared.finish(&signature))
}
