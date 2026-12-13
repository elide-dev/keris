//! Strict JSON for headers, claims and keys.
//!
//! Parsing goes through `serde_json` into a small tree that rejects duplicate member names at
//! every depth, which `serde_json::Value` would silently resolve. Writing is by hand, member by
//! member, so every token serializes in the fixed member order the test vectors use, compactly
//! and deterministically.

use core::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

/// Why bytes are not an acceptable JSON object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JsonError {
  /// Not JSON, nested too deeply, or holds a duplicate member name.
  Syntax,
  /// Valid JSON, but not an object.
  NotObject,
}

/// A parsed JSON value, keeping only what the token rules inspect.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Json {
  Null,
  Bool,
  /// A non-negative integer that fits in 64 bits.
  UInt(u64),
  /// Any other number: negative, fractional, exponent form or too large.
  OtherNumber,
  String(String),
  /// The elements, in order.
  Array(Vec<Self>),
  Object(Object),
}

/// A JSON object with unique member names, in document order.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Object(Vec<(String, Json)>);

/// Why a member is unacceptable. Callers map this onto their own coarse error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Member {
  Missing,
  Invalid,
}

impl Object {
  pub(crate) fn get(&self, name: &str) -> Option<&Json> {
    self.0.iter().find(|(key, _)| key == name).map(|(_, value)| value)
  }

  pub(crate) fn names(&self) -> impl Iterator<Item = &str> {
    self.0.iter().map(|(key, _)| key.as_str())
  }

  pub(crate) fn contains(&self, name: &str) -> bool {
    self.get(name).is_some()
  }

  /// A string member that must be present.
  pub(crate) fn str(&self, name: &str) -> Result<&str, Member> {
    self.opt_str(name)?.ok_or(Member::Missing)
  }

  /// Overwrites a string member's text with zeros and empties it, so a secret parsed into this
  /// tree does not outlive its use. Does nothing when the member is absent or not a string.
  pub(crate) fn wipe_str(&mut self, name: &str) {
    if let Some((_, Json::String(value))) = self.0.iter_mut().find(|(key, _)| key == name) {
      let mut bytes = core::mem::take(value).into_bytes();
      zeroize::Zeroize::zeroize(bytes.as_mut_slice());
    }
  }

  /// A string member that may be absent; any other type is invalid.
  pub(crate) fn opt_str(&self, name: &str) -> Result<Option<&str>, Member> {
    match self.get(name) {
      None => Ok(None),
      Some(Json::String(value)) => Ok(Some(value)),
      Some(_) => Err(Member::Invalid),
    }
  }

  /// A non-negative integer member that must be present.
  pub(crate) fn uint(&self, name: &str) -> Result<u64, Member> {
    match self.get(name) {
      None => Err(Member::Missing),
      Some(Json::UInt(value)) => Ok(*value),
      Some(_) => Err(Member::Invalid),
    }
  }

  /// An array member that must be present: its elements, in order.
  pub(crate) fn array(&self, name: &str) -> Result<&[Json], Member> {
    match self.get(name) {
      None => Err(Member::Missing),
      Some(Json::Array(elements)) => Ok(elements),
      Some(_) => Err(Member::Invalid),
    }
  }

  /// An object member that must be present.
  pub(crate) fn object(&self, name: &str) -> Result<&Self, Member> {
    self.opt_object(name)?.ok_or(Member::Missing)
  }

  /// An object member that may be absent; any other type is invalid.
  pub(crate) fn opt_object(&self, name: &str) -> Result<Option<&Self>, Member> {
    match self.get(name) {
      None => Ok(None),
      Some(Json::Object(value)) => Ok(Some(value)),
      Some(_) => Err(Member::Invalid),
    }
  }
}

/// Parses bytes that must hold exactly one JSON object.
pub(crate) fn parse_object(bytes: &[u8]) -> Result<Object, JsonError> {
  match serde_json::from_slice::<Json>(bytes) {
    Ok(Json::Object(object)) => Ok(object),
    Ok(_) => Err(JsonError::NotObject),
    Err(_) => Err(JsonError::Syntax),
  }
}

impl<'de> Deserialize<'de> for Json {
  fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    deserializer.deserialize_any(JsonVisitor)
  }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
  type Value = Json;

  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("a JSON value")
  }

  fn visit_unit<E: de::Error>(self) -> Result<Json, E> {
    Ok(Json::Null)
  }

  fn visit_bool<E: de::Error>(self, _: bool) -> Result<Json, E> {
    Ok(Json::Bool)
  }

  fn visit_u64<E: de::Error>(self, value: u64) -> Result<Json, E> {
    Ok(Json::UInt(value))
  }

  fn visit_i64<E: de::Error>(self, value: i64) -> Result<Json, E> {
    // serde_json reports non-negative integers through `visit_u64`; keep this total anyway.
    Ok(u64::try_from(value).map_or(Json::OtherNumber, Json::UInt))
  }

  fn visit_f64<E: de::Error>(self, _: f64) -> Result<Json, E> {
    Ok(Json::OtherNumber)
  }

  fn visit_str<E: de::Error>(self, value: &str) -> Result<Json, E> {
    Ok(Json::String(value.to_owned()))
  }

  fn visit_string<E: de::Error>(self, value: String) -> Result<Json, E> {
    Ok(Json::String(value))
  }

  fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
    let mut elements = Vec::new();
    while let Some(element) = seq.next_element::<Json>()? {
      elements.push(element);
    }
    Ok(Json::Array(elements))
  }

  fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
    let mut members: Vec<(String, Json)> = Vec::new();
    while let Some(key) = map.next_key::<String>()? {
      if members.iter().any(|(existing, _)| *existing == key) {
        return Err(de::Error::custom("duplicate member"));
      }
      let value = map.next_value::<Json>()?;
      members.push((key, value));
    }
    Ok(Json::Object(Object(members)))
  }
}

/// Writes one JSON object compactly, members in the order they are added.
#[derive(Debug)]
pub(crate) struct ObjectWriter {
  buf: String,
}

impl ObjectWriter {
  pub(crate) fn new() -> Self {
    Self { buf: String::from("{") }
  }

  fn key(&mut self, name: &str) {
    if self.buf.len() > 1 {
      self.buf.push(',');
    }
    write_string(&mut self.buf, name);
    self.buf.push(':');
  }

  pub(crate) fn str(mut self, name: &str, value: &str) -> Self {
    self.key(name);
    write_string(&mut self.buf, value);
    self
  }

  pub(crate) fn opt_str(self, name: &str, value: Option<&str>) -> Self {
    match value {
      Some(value) => self.str(name, value),
      None => self,
    }
  }

  pub(crate) fn uint(mut self, name: &str, value: u64) -> Self {
    self.key(name);
    self.buf.push_str(&value.to_string());
    self
  }

  pub(crate) fn object(mut self, name: &str, value: Self) -> Self {
    self.key(name);
    self.buf.push_str(&value.finish());
    self
  }

  /// An array of strings.
  pub(crate) fn strs<'a>(mut self, name: &str, values: impl IntoIterator<Item = &'a str>) -> Self {
    self.key(name);
    self.buf.push('[');
    for (index, value) in values.into_iter().enumerate() {
      if index > 0 {
        self.buf.push(',');
      }
      write_string(&mut self.buf, value);
    }
    self.buf.push(']');
    self
  }

  /// An array of objects.
  pub(crate) fn objects(mut self, name: &str, values: impl IntoIterator<Item = Self>) -> Self {
    self.key(name);
    self.buf.push('[');
    for (index, value) in values.into_iter().enumerate() {
      if index > 0 {
        self.buf.push(',');
      }
      self.buf.push_str(&value.finish());
    }
    self.buf.push(']');
    self
  }

  pub(crate) fn finish(mut self) -> String {
    self.buf.push('}');
    self.buf
  }
}

/// Writes a JSON string literal. Escapes exactly what RFC 8259 requires, using the short forms
/// where they exist, which is what both `serde_json` and Python's `json` module produce for
/// ASCII text. Other characters are written as UTF-8.
fn write_string(out: &mut String, value: &str) {
  out.push('"');
  for c in value.chars() {
    match c {
      '"' => out.push_str("\\\""),
      '\\' => out.push_str("\\\\"),
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\t' => out.push_str("\\t"),
      '\u{8}' => out.push_str("\\b"),
      '\u{c}' => out.push_str("\\f"),
      c if u32::from(c) < 0x20 => {
        out.push_str("\\u00");
        let code = u32::from(c);
        for nibble in [code >> 4, code & 0xf] {
          out.push(char::from_digit(nibble, 16).unwrap_or('0'));
        }
      }
      c => out.push(c),
    }
  }
  out.push('"');
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn parses_objects_and_keeps_order() {
    let object = parse_object(br#"{"b":1,"a":"x","c":{"d":null},"e":[1,{"f":true}],"g":-1,"h":1.5}"#).unwrap();
    assert_eq!(object.names().collect::<Vec<_>>(), ["b", "a", "c", "e", "g", "h"]);
    assert_eq!(object.uint("b"), Ok(1));
    assert_eq!(object.str("a"), Ok("x"));
    assert_eq!(object.uint("g"), Err(Member::Invalid));
    assert_eq!(object.uint("h"), Err(Member::Invalid));
    assert_eq!(object.str("b"), Err(Member::Invalid));
    assert_eq!(object.str("z"), Err(Member::Missing));
    assert_eq!(object.opt_str("z"), Ok(None));
    assert!(object.object("c").unwrap().contains("d"));
    let array = object.array("e").unwrap();
    assert_eq!(array.len(), 2);
    assert_eq!(array[0], Json::UInt(1));
    assert!(matches!(&array[1], Json::Object(inner) if inner.contains("f")));
    assert_eq!(object.array("a"), Err(Member::Invalid));
    assert_eq!(object.array("z"), Err(Member::Missing));
  }

  #[test]
  fn rejects_duplicates_at_any_depth() {
    for bad in [
      &br#"{"a":1,"a":1}"#[..],
      br#"{"a":{"b":1,"b":2}}"#,
      br#"{"a":[{"b":1,"b":2}]}"#,
      br#"{"a":1,"a":2}"#,
    ] {
      assert_eq!(parse_object(bad), Err(JsonError::Syntax));
    }
  }

  #[test]
  fn rejects_non_objects_and_garbage() {
    assert_eq!(parse_object(b"[]"), Err(JsonError::NotObject));
    assert_eq!(parse_object(b"\"x\""), Err(JsonError::NotObject));
    for bad in [
      &b""[..],
      b"{",
      b"{}x",
      b"{} {}",
      b"\xef\xbb\xbf{}",
      br#"{"a":"\ud800"}"#,
      b"{'a':1}",
    ] {
      assert_eq!(parse_object(bad), Err(JsonError::Syntax), "{bad:?}");
    }
    let deep = format!("{}{}", r#"{"a":"#.repeat(200), "}".repeat(200));
    assert_eq!(parse_object(deep.as_bytes()), Err(JsonError::Syntax));
  }

  #[test]
  fn writes_compactly_in_order_with_escapes() {
    let inner = ObjectWriter::new().str("k", "v");
    let text = ObjectWriter::new()
      .str("z", "a\"b\\c\n\u{1}\u{7f}é/")
      .uint("n", 18_446_744_073_709_551_615)
      .opt_str("skip", None)
      .object("o", inner)
      .objects("l", [ObjectWriter::new(), ObjectWriter::new().uint("i", 1)])
      .strs("s", ["a", "\""])
      .strs("e", [])
      .finish();
    assert_eq!(
      text,
      r#"{"z":"a\"b\\c\n\u0001"#.to_owned()
        + "\u{7f}é/"
        + r#"","n":18446744073709551615,"o":{"k":"v"},"l":[{},{"i":1}],"s":["a","\""],"e":[]}"#
    );
    // What is written parses back to the same values.
    let object = parse_object(text.as_bytes()).unwrap();
    assert_eq!(object.str("z"), Ok("a\"b\\c\n\u{1}\u{7f}é/"));
    assert_eq!(ObjectWriter::new().finish(), "{}");
  }
}
