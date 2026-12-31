use crate::Error;

/// Writes text at the start of a buffer of the caller.
pub(crate) struct Writer<'b> {
    buffer: &'b mut [u8],
    length: usize,
}

impl<'b> Writer<'b> {
    pub(crate) fn new(buffer: &'b mut [u8]) -> Self {
        Self { buffer, length: 0 }
    }

    pub(crate) fn length(&self) -> usize {
        self.length
    }

    pub(crate) fn push(&mut self, text: &str) -> Result<(), Error> {
        self.push_bytes(text.as_bytes()).map(|_| ())
    }

    pub(crate) fn push_lowercase(&mut self, text: &str) -> Result<(), Error> {
        self.push_bytes(text.as_bytes())?.make_ascii_lowercase();
        Ok(())
    }

    /// Writes bytes and returns the place where they are.
    pub(crate) fn push_bytes(&mut self, bytes: &[u8]) -> Result<&mut [u8], Error> {
        let destination = self.reserve(bytes.len())?;
        destination.copy_from_slice(bytes);
        Ok(destination)
    }

    pub(crate) fn push_integer(&mut self, value: u64) -> Result<(), Error> {
        // A `u64` has at most 20 decimal digits.
        let mut digits = [b'0'; 20];
        let mut remainder = value;
        let mut length: usize = 0;

        for digit in digits.iter_mut().rev() {
            // The remainder of a division by 10 is less than 10, so the conversion loses nothing.
            *digit = b'0' | (remainder % 10) as u8;
            remainder /= 10;
            length = length.saturating_add(1);

            if remainder == 0 {
                break;
            }
        }

        let start = digits.len().saturating_sub(length);
        self.push_bytes(digits.get(start..).unwrap_or_default())
            .map(|_| ())
    }

    /// Writes a Structured Fields byte sequence.
    pub(crate) fn push_byte_sequence(&mut self, bytes: &[u8]) -> Result<(), Error> {
        use base64ct::{Base64, Encoding};

        self.push(":")?;
        let destination = self.reserve(Base64::encoded_len(bytes))?;
        Base64::encode(bytes, destination).map_err(|_| Error::BufferTooSmall)?;
        self.push(":")
    }

    fn reserve(&mut self, length: usize) -> Result<&mut [u8], Error> {
        let end = self
            .length
            .checked_add(length)
            .ok_or(Error::BufferTooSmall)?;
        let destination = self
            .buffer
            .get_mut(self.length..end)
            .ok_or(Error::BufferTooSmall)?;
        self.length = end;
        Ok(destination)
    }
}

/// Reads back text that a [`Writer`] wrote.
///
/// The library writes only ASCII characters, thus the conversion does not fail.
pub(crate) fn written(buffer: &[u8]) -> &str {
    core::str::from_utf8(buffer).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn integer(value: u64, buffer: &mut [u8]) -> Result<&str, Error> {
        let mut writer = Writer::new(buffer);
        writer.push_integer(value)?;
        let length = writer.length();
        Ok(written(&buffer[..length]))
    }

    #[test]
    fn integers() {
        assert_eq!(integer(0, &mut [0; 1]), Ok("0"));
        assert_eq!(integer(10, &mut [0; 2]), Ok("10"));
        assert_eq!(integer(1_618_884_473, &mut [0; 10]), Ok("1618884473"));
        assert_eq!(integer(u64::MAX, &mut [0; 20]), Ok("18446744073709551615"));
        assert_eq!(integer(u64::MAX, &mut [0; 19]), Err(Error::BufferTooSmall));
    }

    #[test]
    fn a_full_buffer_keeps_its_length() {
        let mut buffer = [0; 3];
        let mut writer = Writer::new(&mut buffer);
        assert_eq!(writer.push("ab"), Ok(()));
        assert_eq!(writer.push("cd"), Err(Error::BufferTooSmall));
        assert_eq!(writer.push("c"), Ok(()));
        assert_eq!(writer.push(""), Ok(()));
        assert_eq!(writer.length(), 3);
        assert_eq!(&buffer, b"abc");
    }
}
