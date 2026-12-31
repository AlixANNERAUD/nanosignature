use crate::base::{self, Components};
use crate::digest::{self, BodyDigest};
use crate::structured::{Cursor, Dictionary, InnerList, Item};
use crate::writer::Writer;
use crate::{Error, PublicKey, Request};

/// Largest number of signatures in one request.
pub const MAXIMUM_SIGNATURES: usize = 8;

/// Conditions that a signature must meet.
///
/// The signature is accepted if `created - clock_difference <= now` and
/// `now <= created + maximum_age + clock_difference`. If it has an `expires` parameter, `now <= expires + clock_difference`
/// is also necessary.
#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    /// Names of the components that the signature must cover, in lower case. It can cover more components.
    ///
    /// Trust only the parts of a request that the signature covers. A good list for a request with a body is `@method`,
    /// `@target-uri`, `content-type` and `content-digest`.
    ///
    /// Always require `content-digest` if the request can have a body. Without a signed digest, the library cannot know
    /// that an attacker removed the body.
    pub required_components: &'a [&'a str],
    /// Largest age of a signature, in seconds.
    pub maximum_age: u64,
    /// Permitted difference between the clocks of the signer and of the verifier, in seconds.
    pub clock_difference: u64,
    /// Expected `tag` parameter. `None` accepts only a signature that has no `tag`, because a signature with a `tag` was
    /// made for another application.
    pub tag: Option<&'a str>,
}

/// Request whose signature is valid, but whose body is not examined.
///
/// The signature covers the `Content-Digest` field and not the body itself. This type does not give the identity of the
/// signer until the application compares the body with the digest.
#[derive(Clone, Copy, Debug)]
#[must_use = "the signature is valid, but the body is not examined"]
pub struct SignedHead<'a> {
    verified: Verified<'a>,
    body: SignedBody,
}

/// What the signature tells about the body.
#[derive(Clone, Copy, Debug)]
enum SignedBody {
    /// The signature covers this digest.
    Digest(BodyDigest),
    /// The signature does not cover a digest, and nothing in the covered parts shows that there is a body.
    Unknown,
    /// No body is acceptable.
    Refused(Error),
}

impl SignedBody {
    fn read(request: &Request<'_>, components: Components<'_>) -> Self {
        if components.contains("content-digest") {
            digest::read(request).map_or_else(Self::Refused, Self::Digest)
        } else if components.contains("content-length")
            && request
                .field_lines("content-length")
                .any(|length| length != b"0")
        {
            Self::Refused(Error::BodyNotSigned)
        } else {
            Self::Unknown
        }
    }
}

impl<'a> SignedHead<'a> {
    /// Compares the body with the signed digest.
    ///
    /// Give an empty slice if the request has no body.
    ///
    /// If the signature does not cover `content-digest`, only an empty body is accepted. This does not prove that the
    /// signer sent an empty body: see [`Policy::required_components`].
    ///
    /// # Errors
    ///
    /// - [`Error::BodyMismatch`] if the body is not the one that the digest describes.
    /// - [`Error::BodyNotSigned`] if the signature does not cover `content-digest`, and there is a body or the signature
    ///   covers a `content-length` that is not `0`.
    /// - [`Error::MissingBodyDigest`] or [`Error::MalformedBodyDigest`] if the signed `Content-Digest` field does not
    ///   contain a correct SHA-256 digest.
    pub fn check_body(self, body: &[u8]) -> Result<Verified<'a>, Error> {
        self.check_digest(BodyDigest::of(body))
    }

    /// Compares the digest of the body with the signed digest.
    ///
    /// Use it with [`BodyHasher`](crate::BodyHasher) when the application receives the body in parts. Do not use the
    /// body before the result of this function.
    ///
    /// # Errors
    ///
    /// The same errors as [`SignedHead::check_body`].
    pub fn check_digest(self, received: BodyDigest) -> Result<Verified<'a>, Error> {
        match self.body {
            SignedBody::Digest(expected) if expected == received => Ok(self.verified),
            SignedBody::Digest(_) => Err(Error::BodyMismatch),
            // Many requests have no body and no digest, for example with the method `GET`.
            SignedBody::Unknown if received == BodyDigest::of(&[]) => Ok(self.verified),
            SignedBody::Unknown => Err(Error::BodyNotSigned),
            SignedBody::Refused(error) => Err(error),
        }
    }

    /// Accepts the request without an examination of the body.
    ///
    /// Use it only if the application does not read the body.
    pub fn ignore_body(self) -> Verified<'a> {
        self.verified
    }
}

/// Request that the verifier accepted.
///
/// The library does not remember requests. An attacker who records a request can send it again until
/// [`Verified::acceptable_until`]. To refuse it, the server must remember each pair ([`keyid`](Self::keyid),
/// [`nonce`](Self::nonce)) until this time and refuse a request that has no nonce. Do not remember the bytes of the
/// signature instead: an attacker can change the bytes of an ECDSA signature, and the signature stays valid.
///
/// The signature covers the combination of all the lines of a header field, with a comma and a space between them. An
/// attacker can divide one line at such a comma, or combine two lines, and the signature stays valid. Thus an application
/// that reads a covered field must combine all its lines first. It must not read only the first or the last one.
#[derive(Clone, Copy, Debug)]
pub struct Verified<'a> {
    components: Components<'a>,
    keyid: &'a str,
    nonce: Option<&'a str>,
    created: u64,
    expires: Option<u64>,
    acceptable_until: u64,
}

impl<'a> Verified<'a> {
    /// Identifier of the key that signed the request.
    pub fn keyid(&self) -> &'a str {
        self.keyid
    }

    /// Value that the signer uses for only one request.
    pub fn nonce(&self) -> Option<&'a str> {
        self.nonce
    }

    /// Time of the signature, in seconds since 1 January 1970 (UTC).
    pub fn created(&self) -> u64 {
        self.created
    }

    /// Time of the end of the signature, in seconds since 1 January 1970 (UTC).
    pub fn expires(&self) -> Option<u64> {
        self.expires
    }

    /// Last second at which the verifier accepts this signature with the same policy.
    pub fn acceptable_until(&self) -> u64 {
        self.acceptable_until
    }

    /// Tells if the signature covers a component. The name is in lower case.
    pub fn covers(&self, component: &str) -> bool {
        self.components.contains(component)
    }
}

/// Verifies the signature of a request.
///
/// `now` is the current time in seconds since 1 January 1970 (UTC). `find_key` receives the `keyid` parameter and returns
/// the public key, or `None` if the key is unknown. The `keyid` is not verified when `find_key` receives it. `buffer`
/// receives the signature base: one line for each covered component, with its name and its value, and a copy of the
/// value of `Signature-Input`.
///
/// The verifier selects the signature whose `tag` is the `tag` of the policy. It ignores the other signatures, but the
/// two header fields must be correct as a whole. If two signatures have the expected `tag`, it refuses the request.
///
/// The result is not the end of the verification: compare the body with [`SignedHead::check_body`], then use the nonce
/// to refuse a repeated request. Do not use only `verify(...).is_ok()`: it accepts a request with a changed body.
///
/// # Errors
///
/// An [`Error`] that gives the first condition that the request does not meet.
pub fn verify<'a>(
    request: &Request<'a>,
    policy: &Policy<'_>,
    now: u64,
    find_key: impl FnOnce(&'a str) -> Option<PublicKey>,
    buffer: &mut [u8],
) -> Result<SignedHead<'a>, Error> {
    let (list, signature) = select(request, policy.tag)?;
    let parameters = Parameters::read(list.parameters)?;
    let created = parameters.created.ok_or(Error::MissingCreated)?;
    let keyid = parameters.keyid.ok_or(Error::MissingKeyIdentifier)?;
    let acceptable_until = check_time(created, parameters.expires, policy, now)?;
    let components = Components::new(&list)?;

    if !policy
        .required_components
        .iter()
        .all(|name| components.contains(name))
    {
        return Err(Error::MissingComponent);
    }

    let mut writer = Writer::new(buffer);
    base::write(request, None, components, &list, &mut writer)?;
    let length = writer.length();
    let signature_base = buffer.get(..length).unwrap_or_default();

    let key = find_key(keyid).ok_or(Error::UnknownKey)?;

    if parameters
        .algorithm
        .is_some_and(|algorithm| algorithm != key.algorithm())
    {
        return Err(Error::AlgorithmMismatch);
    }

    let signature = digest::decode(signature).ok_or(Error::MalformedSignature)?;
    key.verify(signature_base, &signature)?;

    Ok(SignedHead {
        verified: Verified {
            components,
            keyid,
            nonce: parameters.nonce,
            created,
            expires: parameters.expires,
            acceptable_until,
        },
        body: SignedBody::read(request, components),
    })
}

/// Returns the last second at which the signature is acceptable.
fn check_time(
    created: u64,
    expires: Option<u64>,
    policy: &Policy<'_>,
    now: u64,
) -> Result<u64, Error> {
    if expires.is_some_and(|expires| expires < created) {
        return Err(Error::ExpiresBeforeCreated);
    }

    if created > now.saturating_add(policy.clock_difference) {
        return Err(Error::CreatedInFuture);
    }

    let oldest = created
        .saturating_add(policy.maximum_age)
        .saturating_add(policy.clock_difference);

    if now > oldest {
        return Err(Error::TooOld);
    }

    match expires.map(|expires| expires.saturating_add(policy.clock_difference)) {
        Some(end) if now > end => Err(Error::Expired),
        Some(end) => Ok(oldest.min(end)),
        None => Ok(oldest),
    }
}

/// Finds the only signature that has the expected `tag`. Returns its parameters and its Base64 text.
fn select<'a>(request: &Request<'a>, tag: Option<&str>) -> Result<(InnerList<'a>, &'a str), Error> {
    let mut inputs = Labels::default();
    let mut selected = None;

    for line in request.field_lines("signature-input") {
        let malformed = |_| Error::MalformedSignatureInput;
        let mut members = Dictionary::new(line).map_err(malformed)?;

        while let Some(label) = members.next_key().map_err(malformed)? {
            let list = members.cursor.inner_list().map_err(malformed)?;
            inputs.add(label, Error::MalformedSignatureInput)?;

            if read_tag(list.parameters)? == tag && selected.replace((label, list)).is_some() {
                return Err(Error::AmbiguousSignature);
            }
        }
    }

    let mut signatures = Labels::default();
    let mut value = None;

    for line in request.field_lines("signature") {
        let malformed = |_| Error::MalformedSignature;
        let mut members = Dictionary::new(line).map_err(malformed)?;

        while let Some(label) = members.next_key().map_err(malformed)? {
            let text = members.cursor.byte_sequence().map_err(malformed)?;
            signatures.add(label, Error::MalformedSignature)?;

            if !inputs.contains(label) {
                return Err(Error::LabelMismatch);
            }

            if selected.is_some_and(|(selected, _)| selected == label) {
                value = Some(text);
            }
        }
    }

    // The labels are different in each field, thus the two fields have the same labels if the numbers are equal.
    if inputs.count != signatures.count {
        return Err(Error::LabelMismatch);
    }

    let (_, list) = selected.ok_or(Error::NoSignature)?;
    Ok((list, value.ok_or(Error::LabelMismatch)?))
}

/// Labels of one header field, without repetition.
#[derive(Default)]
struct Labels<'a> {
    names: [&'a str; MAXIMUM_SIGNATURES],
    count: usize,
}

impl<'a> Labels<'a> {
    fn add(&mut self, label: &'a str, repeated: Error) -> Result<(), Error> {
        if self.contains(label) {
            return Err(repeated);
        }

        *self
            .names
            .get_mut(self.count)
            .ok_or(Error::TooManySignatures)? = label;
        self.count = self.count.saturating_add(1);
        Ok(())
    }

    /// The unused names are empty, and the parser does not accept an empty label.
    fn contains(&self, label: &str) -> bool {
        self.names.contains(&label)
    }
}

fn read_tag(parameters: &str) -> Result<Option<&str>, Error> {
    let mut cursor = Cursor::new(parameters);
    let mut tag = None;

    while let Some((key, value)) = cursor
        .parameter()
        .map_err(|_| Error::MalformedSignatureInput)?
    {
        if key == "tag" {
            let Item::String(value) = value else {
                return Err(Error::MalformedSignatureInput);
            };
            set(&mut tag, value)?;
        }
    }

    Ok(tag)
}

/// Parameters of the selected signature.
#[derive(Default)]
struct Parameters<'a> {
    created: Option<u64>,
    expires: Option<u64>,
    keyid: Option<&'a str>,
    nonce: Option<&'a str>,
    algorithm: Option<&'a str>,
    tag: Option<&'a str>,
}

impl<'a> Parameters<'a> {
    fn read(text: &'a str) -> Result<Self, Error> {
        let mut parameters = Self::default();
        let mut cursor = Cursor::new(text);

        while let Some((key, value)) = cursor
            .parameter()
            .map_err(|_| Error::MalformedSignatureInput)?
        {
            match key {
                "created" => set(&mut parameters.created, time(value)?)?,
                "expires" => set(&mut parameters.expires, time(value)?)?,
                "keyid" => set(&mut parameters.keyid, plain_string(value)?)?,
                "nonce" => set(&mut parameters.nonce, plain_string(value)?)?,
                "alg" => set(&mut parameters.algorithm, plain_string(value)?)?,
                "tag" => set(&mut parameters.tag, plain_string(value)?)?,
                _ => return Err(Error::UnsupportedParameter),
            }
        }

        Ok(parameters)
    }
}

fn set<T>(parameter: &mut Option<T>, value: T) -> Result<(), Error> {
    match parameter.replace(value) {
        Some(_) => Err(Error::MalformedSignatureInput),
        None => Ok(()),
    }
}

/// Reads a time that is not negative and that is in canonical form.
fn time(item: Item<'_>) -> Result<u64, Error> {
    match item {
        Item::Integer(text) if text == "0" || !text.starts_with(['0', '-']) => {
            text.parse().map_err(|_| Error::MalformedSignatureInput)
        }
        _ => Err(Error::MalformedSignatureInput),
    }
}

/// Reads a string that has no escaped character.
fn plain_string(item: Item<'_>) -> Result<&str, Error> {
    match item {
        Item::String(text) if text.contains('\\') => Err(Error::UnsupportedParameter),
        Item::String(text) => Ok(text),
        _ => Err(Error::MalformedSignatureInput),
    }
}
