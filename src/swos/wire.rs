use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwValue {
    Num(u64),
    Hex(String),
    List(Vec<SwValue>),
    Map(Vec<(String, SwValue)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub offset: usize,
    pub expected: &'static str,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "swos body: expected {} at byte {}",
            self.expected, self.offset
        )
    }
}

impl std::error::Error for ParseError {}

pub fn parse(body: &str) -> Result<SwValue, ParseError> {
    let mut p = Parser {
        src: body.as_bytes(),
        pos: 0,
    };
    let value = p.value()?;
    p.skip_ws();
    if p.pos == p.src.len() {
        Ok(value)
    } else {
        Err(p.error("end of input"))
    }
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn error(&self, expected: &'static str) -> ParseError {
        ParseError {
            offset: self.pos,
            expected,
        }
    }

    fn skip_ws(&mut self) {
        while self.src.get(self.pos).is_some_and(u8::is_ascii_whitespace) {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    fn eat(&mut self, byte: u8, expected: &'static str) -> Result<(), ParseError> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.error(expected))
        }
    }

    fn take_while(&mut self, keep: impl Fn(u8) -> bool) -> &str {
        let start = self.pos;
        while self.src.get(self.pos).is_some_and(|b| keep(*b)) {
            self.pos += 1;
        }
        std::str::from_utf8(&self.src[start..self.pos]).unwrap_or_default()
    }

    fn value(&mut self) -> Result<SwValue, ParseError> {
        match self.peek() {
            Some(b'{') => self.map(),
            Some(b'[') => self.list(),
            Some(b'\'') => self.hex_string(),
            Some(b'0') => self.number(),
            _ => Err(self.error("a value")),
        }
    }

    fn separated<T>(
        &mut self,
        close: u8,
        mut item: impl FnMut(&mut Self) -> Result<T, ParseError>,
    ) -> Result<Vec<T>, ParseError> {
        self.pos += 1;
        let mut out = Vec::new();
        if self.peek() == Some(close) {
            self.pos += 1;
            return Ok(out);
        }
        loop {
            out.push(item(self)?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b) if b == close => {
                    self.pos += 1;
                    return Ok(out);
                }
                _ => return Err(self.error("`,` or a closing bracket")),
            }
        }
    }

    fn map(&mut self) -> Result<SwValue, ParseError> {
        self.separated(b'}', |p| {
            p.skip_ws();
            let key = p
                .take_while(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
                .to_owned();
            if key.is_empty() {
                return Err(p.error("a key"));
            }
            p.eat(b':', "`:`")?;
            Ok((key, p.value()?))
        })
        .map(SwValue::Map)
    }

    fn list(&mut self) -> Result<SwValue, ParseError> {
        self.separated(b']', Self::value).map(SwValue::List)
    }

    fn hex_string(&mut self) -> Result<SwValue, ParseError> {
        self.pos += 1;
        let hex = self.take_while(|b| b.is_ascii_hexdigit()).to_owned();
        self.eat(b'\'', "a closing `'`")?;
        if hex.len().is_multiple_of(2) {
            Ok(SwValue::Hex(hex))
        } else {
            Err(self.error("an even number of hex digits"))
        }
    }

    fn number(&mut self) -> Result<SwValue, ParseError> {
        if self.src.get(self.pos + 1) != Some(&b'x') {
            return Err(self.error("`0x`"));
        }
        self.pos += 2;
        let digits = self.take_while(|b| b.is_ascii_hexdigit()).to_owned();
        u64::from_str_radix(&digits, 16)
            .map(SwValue::Num)
            .map_err(|_| self.error("hex digits"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    pub key: String,
    pub expected: &'static str,
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "swos field `{}`: expected {}", self.key, self.expected)
    }
}

impl std::error::Error for FieldError {}

pub fn decode_hex(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks_exact(2)
        .filter_map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
        })
        .collect()
}

pub fn hex_text(hex: &str) -> String {
    let bytes: Vec<u8> = decode_hex(hex)
        .into_iter()
        .take_while(|b| *b != 0)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

impl SwValue {
    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn field(&self, key: &str, expected: &'static str) -> Result<&Self, FieldError> {
        self.get(key).ok_or_else(|| FieldError {
            key: key.to_owned(),
            expected,
        })
    }

    fn mismatch<T>(key: &str, expected: &'static str) -> Result<T, FieldError> {
        Err(FieldError {
            key: key.to_owned(),
            expected,
        })
    }

    pub fn num(&self, key: &str) -> Result<u64, FieldError> {
        match self.field(key, "a number")? {
            Self::Num(n) => Ok(*n),
            _ => Self::mismatch(key, "a number"),
        }
    }

    pub fn text(&self, key: &str) -> Result<String, FieldError> {
        match self.field(key, "a hex string")? {
            Self::Hex(h) => Ok(hex_text(h)),
            _ => Self::mismatch(key, "a hex string"),
        }
    }

    pub fn raw_hex(&self, key: &str) -> Result<String, FieldError> {
        match self.field(key, "a hex string")? {
            Self::Hex(h) => Ok(h.clone()),
            _ => Self::mismatch(key, "a hex string"),
        }
    }

    pub fn nums(&self, key: &str) -> Result<Vec<u64>, FieldError> {
        match self.field(key, "a number list")? {
            Self::List(items) => items
                .iter()
                .map(|v| match v {
                    Self::Num(n) => Ok(*n),
                    _ => Self::mismatch(key, "a number list"),
                })
                .collect(),
            _ => Self::mismatch(key, "a number list"),
        }
    }

    pub fn texts(&self, key: &str) -> Result<Vec<String>, FieldError> {
        match self.field(key, "a string list")? {
            Self::List(items) => items
                .iter()
                .map(|v| match v {
                    Self::Hex(h) => Ok(hex_text(h)),
                    _ => Self::mismatch(key, "a string list"),
                })
                .collect(),
            _ => Self::mismatch(key, "a string list"),
        }
    }

    pub fn items(&self) -> Result<&[Self], FieldError> {
        match self {
            Self::List(items) => Ok(items),
            _ => Self::mismatch("(table)", "a list"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::swos::tests::SNMP;

    #[test]
    fn parses_numbers_and_hex_strings() {
        let v = parse(SNMP).unwrap();
        assert_eq!(v.num("i01").unwrap(), 1);
        assert_eq!(v.text("i02").unwrap(), "public");
        assert_eq!(v.text("i03").unwrap(), "");
    }

    #[test]
    fn parses_lists_and_empty_tables() {
        let v = parse("{i15:[0x01,0x00,0x02],i0a:['66726565','6272616769']}").unwrap();
        assert_eq!(v.nums("i15").unwrap(), vec![1, 0, 2]);
        assert_eq!(v.texts("i0a").unwrap(), vec!["free", "bragi"]);
        assert_eq!(parse("[]").unwrap(), SwValue::List(Vec::new()));
    }

    #[test]
    fn parses_backup_keys_with_dots() {
        let v = parse("{.pwd.b:{B:'41'},sys.b:{F:'706564726f',S:0x03ff}}").unwrap();
        assert_eq!(v.get("sys.b").unwrap().num("S").unwrap(), 0x03ff);
    }

    #[test]
    fn rejects_malformed_input() {
        assert_eq!(
            parse("{i01:0x01").unwrap_err().expected,
            "`,` or a closing bracket"
        );
        assert_eq!(
            parse("{i01:'abc'}").unwrap_err().expected,
            "an even number of hex digits"
        );
        assert_eq!(parse("{:0x1}").unwrap_err().expected, "a key");
    }

    #[test]
    fn reports_wrong_field_types() {
        let v = parse(SNMP).unwrap();
        assert_eq!(v.num("i02").unwrap_err().expected, "a number");
        assert_eq!(v.text("zz").unwrap_err().key, "zz");
    }
}
