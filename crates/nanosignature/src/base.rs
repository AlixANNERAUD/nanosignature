//! Signature base of RFC 9421 section 2.5.

use crate::request::check_name;
use crate::structured::InnerList;
use crate::writer::Writer;
use crate::{Error, Request};

/// Largest number of components that a signature can cover.
pub const MAXIMUM_COMPONENTS: usize = 32;

/// Covered components, after a check of their number and of their names.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Components<'a>(&'a str);

impl<'a> Components<'a> {
    pub(crate) fn new(list: &InnerList<'a>) -> Result<Self, Error> {
        if list.items.is_empty() {
            return Err(Error::NoComponent);
        }

        let components = Self(list.items);

        if components.texts().nth(MAXIMUM_COMPONENTS).is_some() {
            return Err(Error::TooManyComponents);
        }

        for (index, text) in components.texts().enumerate() {
            // The parser accepted the list, thus a text that is a name between quotes has no parameter.
            check_name(unquote(text).ok_or(Error::UnsupportedComponent)?)?;

            if components
                .texts()
                .take(index)
                .any(|earlier| earlier == text)
            {
                return Err(Error::RepeatedComponent);
            }
        }

        Ok(components)
    }

    fn texts(&self) -> impl Iterator<Item = &'a str> + use<'a> {
        self.0.split(' ')
    }

    pub(crate) fn names(&self) -> impl Iterator<Item = &'a str> + use<'a> {
        self.texts().filter_map(unquote)
    }

    pub(crate) fn contains(&self, name: &str) -> bool {
        self.names().any(|candidate| candidate == name)
    }
}

fn unquote(text: &str) -> Option<&str> {
    text.strip_prefix('"')?.strip_suffix('"')
}

/// Writes the signature base. `body_digest` replaces the `content-digest` field of the request.
pub(crate) fn write(
    request: &Request<'_>,
    body_digest: Option<&str>,
    components: Components<'_>,
    list: &InnerList<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), Error> {
    for name in components.names() {
        writer.push("\"")?;
        writer.push(name)?;
        writer.push("\": ")?;

        match body_digest {
            Some(value) if name == "content-digest" => writer.push(value)?,
            _ => request.write_component(name, writer)?,
        }

        writer.push("\n")?;
    }

    writer.push("\"@signature-params\": ")?;
    writer.push(list.text)
}
