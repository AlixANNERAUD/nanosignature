use crate::structured::is_token_character;
use crate::writer::Writer;
use crate::{Error, Target};

/// The parts of an HTTP request that a signature can cover.
///
/// The library does not read a socket. The HTTP client or server gives the parts of the request.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Method in the letter case of the request, for example `POST`.
    pub method: &'a str,
    /// Address of the request.
    pub target: Target<'a>,
    /// Names and values of the header fields, in the order of the request.
    ///
    /// The letter case of the names is not important. For a verification, give every line of the fields
    /// `Signature-Input`, `Signature` and `Content-Digest` and of each field that a signature can cover. Repeated lines
    /// of one field are combined as RFC 9421 section 2.1 describes.
    pub headers: &'a [(&'a str, &'a [u8])],
}

impl<'a> Request<'a> {
    /// Returns the value of each line of a field, without the spaces at its ends.
    pub(crate) fn field_lines(&self, name: &str) -> impl Iterator<Item = &'a [u8]> {
        self.headers
            .iter()
            .filter(move |(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .map(|(_, value)| trim(value))
    }

    /// Writes the value of a component whose name [`check_name`] accepted.
    pub(crate) fn write_component(&self, name: &str, writer: &mut Writer<'_>) -> Result<(), Error> {
        match name {
            "@method" => {
                if self.method.is_empty() || !self.method.bytes().all(is_token_character) {
                    return Err(Error::InvalidMethod);
                }

                writer.push(self.method)
            }
            "@target-uri" => self.target.write_uri(writer),
            "@authority" => self.target.write_authority(writer),
            "@scheme" => writer.push(self.target.scheme().as_str()),
            "@path" => writer.push(self.target.path()),
            "@query" => {
                writer.push("?")?;
                writer.push(self.target.query().unwrap_or_default())
            }
            _ => self.write_field(name, writer),
        }
    }

    fn write_field(&self, name: &str, writer: &mut Writer<'_>) -> Result<(), Error> {
        let mut found = false;

        for line in self.field_lines(name) {
            if !line.iter().all(|byte| matches!(byte, b'\t' | b' '..=b'~')) {
                return Err(Error::InvalidFieldValue);
            }

            if found {
                writer.push(", ")?;
            }

            writer.push_bytes(line)?;
            found = true;
        }

        if found {
            Ok(())
        } else {
            Err(Error::MissingField)
        }
    }
}

/// Accepts the names of the components that the library knows.
///
/// A name that starts with `@` is never the name of a header field (RFC 9421 section 7.5.1).
pub(crate) fn check_name(name: &str) -> Result<(), Error> {
    let supported = if name.starts_with('@') {
        matches!(
            name,
            "@method" | "@target-uri" | "@authority" | "@scheme" | "@path" | "@query"
        )
    } else {
        // A signature cannot cover the two fields that contain it.
        !matches!(name, "" | "signature" | "signature-input")
            && name
                .bytes()
                .all(|byte| is_token_character(byte) && !byte.is_ascii_uppercase())
    };

    if supported {
        Ok(())
    } else {
        Err(Error::UnsupportedComponent)
    }
}

fn trim(mut value: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }

    value
}
