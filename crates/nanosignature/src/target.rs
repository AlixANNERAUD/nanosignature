use crate::Error;
use crate::writer::Writer;

/// Scheme of the address of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// `http`, with the default port 80.
    Http,
    /// `https`, with the default port 443.
    Https,
}

impl Scheme {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    fn default_port(self) -> &'static str {
        match self {
            Self::Http => "80",
            Self::Https => "443",
        }
    }
}

/// Address of a request, with the normalisation of RFC 9421 section 2.2.
///
/// The library does these changes:
///
/// - The scheme and the host are in lower case.
/// - An empty port and the default port of the scheme are removed.
/// - An empty path becomes `/`.
/// - `@query` is `?` if the address has no query.
/// - `@target-uri` is the combination of the normalised scheme, authority and path, and of the query if there is one.
///
/// The library makes no other change. It does not decode or change percent-encoded characters, remove `.` and `..`
/// segments, change the form of an IPv6 address, or remove a period at the end of a host name. The two ends must use the
/// same text.
///
/// These addresses are refused: a scheme that is not `http` or `https`, user information (`user@`), a fragment (`#`), a
/// host with characters other than letters, digits, `-`, `.`, `_` and `~` (or an IPv6 address in brackets), a port that
/// has a leading zero or is more than 65535, a space, a control character, and a character that is not ASCII. Give an
/// internationalised host name in its `xn--` form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target<'a> {
    scheme: Scheme,
    host: &'a str,
    port: Option<&'a str>,
    path: &'a str,
    query: Option<&'a str>,
}

impl<'a> Target<'a> {
    /// Reads an absolute address, for example `https://example.com/measurements?unit=celsius`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidTarget`] if the address is not one that the library accepts.
    pub fn from_uri(uri: &'a str) -> Result<Self, Error> {
        let (scheme, rest) = uri.split_once("://").ok_or(Error::InvalidTarget)?;

        let scheme = if scheme.eq_ignore_ascii_case("https") {
            Scheme::Https
        } else if scheme.eq_ignore_ascii_case("http") {
            Scheme::Http
        } else {
            return Err(Error::InvalidTarget);
        };

        let length = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, path_and_query) =
            rest.split_at_checked(length).ok_or(Error::InvalidTarget)?;
        Self::from_parts(scheme, authority, path_and_query)
    }

    /// Uses the parts that a server receives.
    ///
    /// `authority` is the value of the `Host` field, or of `:authority` in HTTP/2. The server must refuse a request that
    /// has more than one `Host` field, or a `Host` field that is different from `:authority`. An attacker controls this
    /// value: the server must also refuse an authority that is not one of its own names. If not, a request that was signed
    /// for another server with the same keys is accepted.
    ///
    /// `path_and_query` is the target of the request line, for example `/measurements?unit=celsius`. Give it as it was
    /// received, before a part of the server decodes it. If it is a complete address, use [`Target::from_uri`]. The
    /// targets of `CONNECT` and of `OPTIONS *` are not supported.
    ///
    /// `scheme` is the scheme that the client used. A server behind a proxy that terminates TLS must give
    /// [`Scheme::Https`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidTarget`] if a part is not one that the library accepts.
    pub fn from_parts(
        scheme: Scheme,
        authority: &'a str,
        path_and_query: &'a str,
    ) -> Result<Self, Error> {
        let (host, port) = split_authority(authority).ok_or(Error::InvalidTarget)?;

        let (path, query) = match path_and_query.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (path_and_query, None),
        };

        let valid = (path.is_empty() || path.starts_with('/'))
            && path_and_query
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'#');

        if !valid {
            return Err(Error::InvalidTarget);
        }

        Ok(Self {
            scheme,
            host,
            port: port.filter(|port| !port.is_empty() && *port != scheme.default_port()),
            path: if path.is_empty() { "/" } else { path },
            query,
        })
    }

    pub(crate) fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub(crate) fn path(&self) -> &'a str {
        self.path
    }

    pub(crate) fn query(&self) -> Option<&'a str> {
        self.query
    }

    pub(crate) fn write_authority(&self, writer: &mut Writer<'_>) -> Result<(), Error> {
        writer.push_lowercase(self.host)?;

        if let Some(port) = self.port {
            writer.push(":")?;
            writer.push(port)?;
        }

        Ok(())
    }

    pub(crate) fn write_uri(&self, writer: &mut Writer<'_>) -> Result<(), Error> {
        writer.push(self.scheme.as_str())?;
        writer.push("://")?;
        self.write_authority(writer)?;
        writer.push(self.path)?;

        if let Some(query) = self.query {
            writer.push("?")?;
            writer.push(query)?;
        }

        Ok(())
    }
}

/// Splits the authority into the host and the port, and accepts only the characters that they can have.
fn split_authority(authority: &str) -> Option<(&str, Option<&str>)> {
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?.checked_add(1)?;
        let (host, rest) = authority.split_at_checked(end)?;
        let address = host.strip_prefix('[')?.strip_suffix(']')?;

        if address.is_empty()
            || !address
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b':' | b'.'))
        {
            return None;
        }

        match rest.strip_prefix(':') {
            Some(port) => (host, Some(port)),
            None if rest.is_empty() => (host, None),
            None => return None,
        }
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };

        let valid =
            |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');

        if host.is_empty() || !host.bytes().all(valid) {
            return None;
        }

        (host, port)
    };

    match port {
        Some(port) if !port.is_empty() => {
            // The conversion also accepts a plus sign, thus the digits are examined first.
            let valid = port.bytes().all(|byte| byte.is_ascii_digit())
                && (port == "0" || !port.starts_with('0'))
                && port.parse::<u16>().is_ok();

            valid.then_some((host, Some(port)))
        }
        _ => Some((host, port)),
    }
}
