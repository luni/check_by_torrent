use std::collections::BTreeMap;

use crate::error::{Result, TorsumError};

const MAX_DEPTH: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Integer(i64),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Dict(BTreeMap<Vec<u8>, Value>),
}

pub fn decode(input: &[u8]) -> Result<Value> {
    let mut parser = Parser { input, pos: 0 };
    let value = parser.value(0)?;
    if parser.pos != input.len() {
        return Err(TorsumError::InvalidBencode(format!(
            "trailing data at byte {}",
            parser.pos
        )));
    }
    Ok(value)
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn value(&mut self, depth: usize) -> Result<Value> {
        if depth > MAX_DEPTH {
            return Err(TorsumError::InvalidBencode(
                "maximum nesting exceeded".into(),
            ));
        }
        match self.peek() {
            Some(b'i') => self.integer(),
            Some(b'l') => self.list(depth),
            Some(b'd') => self.dict(depth),
            Some(b'0'..=b'9') => self.bytes(),
            Some(byte) => Err(TorsumError::InvalidBencode(format!(
                "unexpected byte {byte:#04x} at offset {}",
                self.pos
            ))),
            None => Err(TorsumError::InvalidBencode(
                "unexpected end of input".into(),
            )),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn integer(&mut self) -> Result<Value> {
        self.pos += 1;
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if byte == b'e' {
                let text = std::str::from_utf8(&self.input[start..self.pos])
                    .map_err(|_| TorsumError::InvalidBencode("non-ASCII integer".into()))?;
                if text.is_empty()
                    || text == "-0"
                    || (text.len() > 1 && text.starts_with('0'))
                    || (text.len() > 2 && text.starts_with("-0"))
                {
                    return Err(TorsumError::InvalidBencode(format!(
                        "non-canonical integer at offset {start}"
                    )));
                }
                let value = text.parse::<i64>().map_err(|_| {
                    TorsumError::InvalidBencode(format!("integer overflow at offset {start}"))
                })?;
                self.pos += 1;
                return Ok(Value::Integer(value));
            }
            if !(byte.is_ascii_digit() || byte == b'-' && self.pos == start) {
                return Err(TorsumError::InvalidBencode(format!(
                    "invalid integer byte {byte:#04x} at offset {}",
                    self.pos
                )));
            }
            self.pos += 1;
        }
        Err(TorsumError::InvalidBencode(format!(
            "unterminated integer at offset {start}"
        )))
    }

    fn bytes(&mut self) -> Result<Value> {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.peek() != Some(b':') {
            return Err(TorsumError::InvalidBencode(format!(
                "missing byte-string length terminator at offset {start}"
            )));
        }
        let text = std::str::from_utf8(&self.input[start..self.pos])
            .map_err(|_| TorsumError::InvalidBencode("invalid byte-string length".into()))?;
        if text.is_empty() || (text.len() > 1 && text.starts_with('0')) {
            return Err(TorsumError::InvalidBencode(format!(
                "non-canonical byte-string length at offset {start}"
            )));
        }
        let len = text.parse::<usize>().map_err(|_| {
            TorsumError::InvalidBencode(format!("byte-string length overflow at offset {start}"))
        })?;
        self.pos += 1;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| TorsumError::InvalidBencode("byte-string length overflow".into()))?;
        if end > self.input.len() {
            return Err(TorsumError::InvalidBencode(format!(
                "byte-string at offset {start} extends beyond input"
            )));
        }
        let bytes = self.input[self.pos..end].to_vec();
        self.pos = end;
        Ok(Value::Bytes(bytes))
    }

    fn list(&mut self, depth: usize) -> Result<Value> {
        self.pos += 1;
        let mut values = Vec::new();
        loop {
            match self.peek() {
                Some(b'e') => {
                    self.pos += 1;
                    return Ok(Value::List(values));
                }
                Some(_) => values.push(self.value(depth + 1)?),
                None => return Err(TorsumError::InvalidBencode("unterminated list".into())),
            }
        }
    }

    fn dict(&mut self, depth: usize) -> Result<Value> {
        self.pos += 1;
        let mut values = BTreeMap::new();
        loop {
            match self.peek() {
                Some(b'e') => {
                    self.pos += 1;
                    return Ok(Value::Dict(values));
                }
                Some(b'0'..=b'9') => {
                    let key = match self.bytes()? {
                        Value::Bytes(bytes) => bytes,
                        _ => unreachable!(),
                    };
                    if values.contains_key(&key) {
                        return Err(TorsumError::InvalidBencode(format!(
                            "duplicate dictionary key at offset {}",
                            self.pos
                        )));
                    }
                    let value = self.value(depth + 1)?;
                    values.insert(key, value);
                }
                Some(byte) => {
                    return Err(TorsumError::InvalidBencode(format!(
                        "non-string dictionary key {byte:#04x} at offset {}",
                        self.pos
                    )));
                }
                None => {
                    return Err(TorsumError::InvalidBencode(
                        "unterminated dictionary".into(),
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_unsorted_dict_keys() {
        let value = decode(b"d1:bi2e1:ai1ee").unwrap();
        let Value::Dict(dict) = value else {
            panic!("expected dict")
        };
        assert_eq!(dict[b"a".as_slice()], Value::Integer(1));
        assert_eq!(dict[b"b".as_slice()], Value::Integer(2));
    }

    #[test]
    fn rejects_duplicate_keys_and_trailing_data() {
        assert!(decode(b"d1:ai1e1:ai2ee").is_err());
        assert!(decode(b"i1ei2e").is_err());
    }

    #[test]
    fn rejects_bad_integers_and_lengths() {
        for input in [&b"i-0e"[..], b"i01e", b"i1x", b"03:a", b"4:abc"] {
            assert!(decode(input).is_err(), "input {input:?}");
        }
    }
}
