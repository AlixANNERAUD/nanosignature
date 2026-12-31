//! The part of Structured Fields (RFC 8941) that the signature fields and `Content-Digest` need.
//!
//! The parser accepts no optional spaces inside a member of a dictionary. RFC 9421 section 4.1 requires that
//! `Signature-Input` contains the serialized value, thus another form is an error of the signer. It accepts numbers that
//! are not canonical, for example `007`. The verifier refuses them in the selected signature. Between the members, the
//! parser accepts all the spaces that RFC 8941 permits, because a proxy can combine header fields.

/// The text does not follow the grammar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Malformed;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Item<'a> {
    /// Digits, with a possible sign.
    Integer(&'a str),
    /// Characters between the quotes, with their escape characters.
    String(&'a str),
    /// Characters between the colons.
    ByteSequence(&'a str),
    /// A decimal, a token or a boolean. No known parameter uses them.
    Other,
}

/// An inner list of strings, with its parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InnerList<'a> {
    /// The complete text.
    pub(crate) text: &'a str,
    /// The text between the parentheses.
    pub(crate) items: &'a str,
    /// The text after the parentheses.
    pub(crate) parameters: &'a str,
}

/// Reads the members of a dictionary from one header field line.
pub(crate) struct Dictionary<'a> {
    pub(crate) cursor: Cursor<'a>,
    started: bool,
}

impl<'a> Dictionary<'a> {
    pub(crate) fn new(line: &'a [u8]) -> Result<Self, Malformed> {
        Ok(Self {
            cursor: Cursor::new(core::str::from_utf8(line).map_err(|_| Malformed)?),
            started: false,
        })
    }

    /// Reads the key of the next member. The caller then reads the value with the cursor.
    pub(crate) fn next_key(&mut self) -> Result<Option<&'a str>, Malformed> {
        if self.started {
            self.cursor.skip_whitespace();
        }

        if self.cursor.is_empty() {
            return Ok(None);
        }

        if self.started {
            self.cursor.expect(',')?;
            self.cursor.skip_whitespace();
        }

        self.started = true;
        let key = self.cursor.key()?;
        self.cursor.expect('=')?;
        Ok(Some(key))
    }
}

pub(crate) struct Cursor<'a> {
    rest: &'a str,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        Self { rest: text }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn eat(&mut self, character: char) -> bool {
        match self.rest.strip_prefix(character) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn expect(&mut self, character: char) -> Result<(), Malformed> {
        if self.eat(character) {
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    fn skip_whitespace(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t']);
    }

    fn take_while(&mut self, accept: impl Fn(u8) -> bool) -> &'a str {
        let start = self.rest;
        self.rest =
            start.trim_start_matches(|character: char| u8::try_from(character).is_ok_and(&accept));
        self.since(start)
    }

    /// Returns the text between an earlier position and the current position.
    fn since(&self, start: &'a str) -> &'a str {
        start
            .get(..start.len().saturating_sub(self.rest.len()))
            .unwrap_or_default()
    }

    pub(crate) fn key(&mut self) -> Result<&'a str, Malformed> {
        if !self
            .rest
            .starts_with(|first: char| first.is_ascii_lowercase() || first == '*')
        {
            return Err(Malformed);
        }

        Ok(self.take_while(
            |byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'*'),
        ))
    }

    fn string(&mut self) -> Result<&'a str, Malformed> {
        self.expect('"')?;
        let start = self.rest;

        loop {
            self.take_while(|byte| matches!(byte, b' '..=b'~') && byte != b'"' && byte != b'\\');

            if self.rest.starts_with('"') {
                let text = self.since(start);
                self.expect('"')?;
                return Ok(text);
            }

            self.expect('\\')?;

            if !self.eat('"') {
                self.expect('\\')?;
            }
        }
    }

    /// Reads Base64 text, and refuses text without its padding.
    ///
    /// RFC 8941 section 4.2.7 recommends that a parser accepts it. This parser does not, so that each value has only one
    /// text.
    pub(crate) fn byte_sequence(&mut self) -> Result<&'a str, Malformed> {
        self.expect(':')?;
        let text = self
            .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='));
        self.expect(':')?;

        if is_padded(text) {
            Ok(text)
        } else {
            Err(Malformed)
        }
    }

    fn number(&mut self) -> Result<Item<'a>, Malformed> {
        let start = self.rest;
        self.eat('-');
        let digits = self.take_while(|byte| byte.is_ascii_digit()).len();

        if self.eat('.') {
            let decimals = self.take_while(|byte| byte.is_ascii_digit()).len();

            return match (digits, decimals) {
                (1..=12, 1..=3) => Ok(Item::Other),
                _ => Err(Malformed),
            };
        }

        match digits {
            1..=15 => Ok(Item::Integer(self.since(start))),
            _ => Err(Malformed),
        }
    }

    fn item(&mut self) -> Result<Item<'a>, Malformed> {
        match self.rest.bytes().next() {
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'"') => self.string().map(Item::String),
            Some(b':') => self.byte_sequence().map(Item::ByteSequence),
            Some(b'?') => {
                self.expect('?')?;

                if !self.eat('0') {
                    self.expect('1')?;
                }

                Ok(Item::Other)
            }
            Some(b'A'..=b'Z' | b'a'..=b'z' | b'*') => {
                self.take_while(|byte| is_token_character(byte) || matches!(byte, b':' | b'/'));
                Ok(Item::Other)
            }
            _ => Err(Malformed),
        }
    }

    /// Reads the next parameter. A parameter without a value is a boolean.
    pub(crate) fn parameter(&mut self) -> Result<Option<(&'a str, Item<'a>)>, Malformed> {
        if !self.eat(';') {
            return Ok(None);
        }

        let key = self.key()?;
        let value = if self.eat('=') {
            self.item()?
        } else {
            Item::Other
        };
        Ok(Some((key, value)))
    }

    pub(crate) fn inner_list(&mut self) -> Result<InnerList<'a>, Malformed> {
        let start = self.rest;
        self.expect('(')?;
        let first = self.rest;

        if !self.rest.starts_with(')') {
            loop {
                self.string()?;
                while self.parameter()?.is_some() {}

                if self.rest.starts_with(')') {
                    break;
                }

                self.expect(' ')?;
            }
        }

        let items = self.since(first);
        self.expect(')')?;
        let first = self.rest;
        while self.parameter()?.is_some() {}

        Ok(InnerList {
            text: self.since(start),
            items,
            parameters: self.since(first),
        })
    }
}

/// Characters of an HTTP token (RFC 9110 section 5.6.2).
pub(crate) fn is_token_character(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Tells if the text has complete groups of four characters, and `=` only at the end of the last group.
fn is_padded(text: &str) -> bool {
    let data = text.trim_end_matches('=');
    let padding = text.len().saturating_sub(data.len());
    text.len().is_multiple_of(4) && padding <= 2 && !data.contains('=')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whole<'a, T>(
        text: &'a str,
        read: impl Fn(&mut Cursor<'a>) -> Result<T, Malformed>,
    ) -> Result<T, Malformed> {
        let mut cursor = Cursor::new(text);
        let value = read(&mut cursor)?;
        if cursor.is_empty() {
            Ok(value)
        } else {
            Err(Malformed)
        }
    }

    #[test]
    fn numbers() {
        for valid in [
            "0",
            "-0",
            "007",
            "-1",
            "999999999999999",
            "-999999999999999",
        ] {
            assert_eq!(whole(valid, Cursor::item), Ok(Item::Integer(valid)));
        }
        for valid in ["1.5", "-0.125", "123456789012.123"] {
            assert_eq!(whole(valid, Cursor::item), Ok(Item::Other), "{valid}");
        }
        for invalid in [
            "",
            "-",
            "--1",
            "+1",
            "1000000000000000",
            "1.",
            ".5",
            "1.2345",
            "1234567890123.1",
            "1.5.1",
            "1e3",
        ] {
            assert_eq!(whole(invalid, Cursor::item), Err(Malformed), "{invalid}");
        }
    }

    #[test]
    fn strings() {
        assert_eq!(whole(r#""""#, Cursor::item), Ok(Item::String("")));
        assert_eq!(whole(r#""a b""#, Cursor::item), Ok(Item::String("a b")));
        assert_eq!(
            whole(r#""a\"b\\""#, Cursor::item),
            Ok(Item::String(r#"a\"b\\"#))
        );
        for invalid in [
            "\"",
            "\"a",
            r#""\""#,
            r#""\a""#,
            "\"a\nb\"",
            "\"a\tb\"",
            "\"\u{e9}\"",
            "\"\u{7f}\"",
            r#""a"b"#,
        ] {
            assert_eq!(whole(invalid, Cursor::item), Err(Malformed), "{invalid}");
        }
    }

    #[test]
    fn other_items() {
        assert_eq!(
            whole(":YQ==:", Cursor::item),
            Ok(Item::ByteSequence("YQ=="))
        );
        assert_eq!(whole("::", Cursor::item), Ok(Item::ByteSequence("")));
        for valid in ["?0", "?1", "token", "*a/b:c", "A"] {
            assert_eq!(whole(valid, Cursor::item), Ok(Item::Other), "{valid}");
        }
        for invalid in [
            ":",
            ":YQ==",
            ":Y Q:",
            ":YQ-_:",
            ":YQ:",
            ":Y:",
            ":Y===:",
            ":=:",
            ":====:",
            ":YQ==YQ==:",
            ":=YQ=:",
            "?",
            "?2",
            "?01",
            "@1",
            "%\"a\"",
            "(",
            "\u{e9}",
        ] {
            assert_eq!(whole(invalid, Cursor::item), Err(Malformed), "{invalid}");
        }
    }

    #[test]
    fn inner_lists() {
        let text = r#"("@method" "a";sf "b";key="c d");created=1;keyid="k";x"#;
        let list = whole(text, Cursor::inner_list).unwrap();
        assert_eq!(list.text, text);
        assert_eq!(list.items, r#""@method" "a";sf "b";key="c d""#);
        assert_eq!(list.parameters, r#";created=1;keyid="k";x"#);

        let list = whole("()", Cursor::inner_list).unwrap();
        assert_eq!((list.text, list.items, list.parameters), ("()", "", ""));

        for invalid in [
            "",
            "(",
            ")",
            "(a)",
            "(\"a\"",
            "( \"a\")",
            "(\"a\" )",
            "(\"a\"  \"b\")",
            "(\"a\"\t\"b\")",
            "(\"a\"\"b\")",
            "( )",
            "(\"a\");",
            "(\"a\"); created=1",
            "(\"a\");Created=1",
            "(\"a\");created=",
            "(\"a\") ;created=1",
            "(\"a\"",
            "(1)",
        ] {
            assert_eq!(
                whole(invalid, Cursor::inner_list),
                Err(Malformed),
                "{invalid}"
            );
        }
    }

    #[test]
    fn dictionaries() {
        fn keys(line: &[u8]) -> Result<usize, Malformed> {
            let mut dictionary = Dictionary::new(line)?;
            let mut count = 0;
            while dictionary.next_key()?.is_some() {
                dictionary.cursor.byte_sequence()?;
                count += 1;
            }
            Ok(count)
        }

        assert_eq!(keys(b""), Ok(0));
        assert_eq!(keys(b"a=::"), Ok(1));
        assert_eq!(keys(b"a=::,b=::"), Ok(2));
        assert_eq!(keys(b"a=:: \t, \t*b.c-d_1=::"), Ok(2));
        for invalid in [
            &b"a"[..],
            b"a=",
            b"a=::,",
            b"a=::, ",
            b",a=::",
            b"a=::;b=1",
            b"a=:: b=::",
            b"A=::",
            b"1=::",
            b"a =::",
            b"a= ::",
            b"a=::,,b=::",
            b"a=::\nb=::",
            b"\xff",
        ] {
            assert_eq!(keys(invalid), Err(Malformed), "{invalid:?}");
        }
    }
}
