//! HTTP message signatures (RFC 9421), as a request made with an access token carries one
//! (section "Using the access token").
//!
//! - The Structured Fields subset (RFC 9651) that `Signature-Input` and `Signature` need: a
//!   Dictionary whose members are parameterized Inner Lists of Strings, or Byte Sequences, with
//!   parameters of type Integer or String. Every other construct is refused, not guessed at:
//!   Decimals, Tokens, Booleans, Dates, Display Strings, parameters on component identifiers,
//!   and parameters on a Byte Sequence.
//! - The signature base of RFC 9421 section 2.5, for the derived components `@method`,
//!   `@target-uri`, `@authority` and `@path`, and for header fields without component
//!   parameters.
//!
//! Nothing here verifies or signs; the verifier and the minter build on it.

use crate::base64url;

/// The `tag` every signature of this specification carries.
pub const SIGNATURE_TAG: &str = "vnd.elide.cloud";

/// The longest `Signature-Input` value accepted, all field lines together, in bytes.
pub const MAX_SIGNATURE_INPUT_LEN: usize = 2048;

/// The longest `Signature` value accepted, all field lines together, in bytes: room for two
/// composite signatures in base64 (6,256 characters each for `ES256+ML-DSA-87`), so a
/// signature another party added beside this specification's still fits.
pub const MAX_SIGNATURE_FIELD_LEN: usize = 16 * 1024;

/// The most covered components one signature may list.
pub const MAX_COVERED_COMPONENTS: usize = 16;

/// The most digits of a Structured Fields Integer (RFC 9651 section 3.3.1).
const MAX_INTEGER_DIGITS: usize = 15;

/// Why a signature field or signature base is not acceptable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HttpSignatureError {
  /// A field value is longer than its limit.
  #[error("signature field too large")]
  TooLarge,
  /// Not valid Structured Fields syntax, or a label used twice.
  #[error("malformed signature field")]
  Malformed,
  /// Valid Structured Fields that this implementation does not accept: another item type, a
  /// component parameter, or a derived component it does not implement.
  #[error("unsupported signature field construct")]
  Unsupported,
  /// A covered component cannot be given a value: a header field that is absent, a value that
  /// is not printable ASCII, a component listed twice, or too many components.
  #[error("covered component unavailable")]
  Component,
}

/// The value of a signature parameter.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ParamValue {
  /// A Structured Fields Integer, such as `created`.
  Integer(i64),
  /// A Structured Fields String, such as `keyid` or `tag`.
  String(String),
}

/// The covered components and parameters of one signature: one `Signature-Input` member, and
/// the value of its `@signature-params` line (RFC 9421 section 2.3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureParams {
  components: Vec<String>,
  params: Vec<(String, ParamValue)>,
}

impl SignatureParams {
  /// Covered components, by component name (such as `@method` or `authorization`), in order.
  #[must_use]
  pub fn new<I, S>(components: I) -> Self
  where
    I: IntoIterator<Item = S>,
    S: Into<String>,
  {
    Self {
      components: components.into_iter().map(Into::into).collect(),
      params: Vec::new(),
    }
  }

  /// Appends an Integer parameter. Parameters serialize in the order they are added.
  #[must_use]
  pub fn integer(mut self, name: &str, value: i64) -> Self {
    self.params.push((name.to_owned(), ParamValue::Integer(value)));
    self
  }

  /// Appends a String parameter.
  #[must_use]
  pub fn string(mut self, name: &str, value: &str) -> Self {
    self
      .params
      .push((name.to_owned(), ParamValue::String(value.to_owned())));
    self
  }

  /// The covered component names, in order.
  #[must_use]
  pub fn components(&self) -> &[String] {
    &self.components
  }

  /// The parameters, in order.
  #[must_use]
  pub fn params(&self) -> &[(String, ParamValue)] {
    &self.params
  }

  /// The parameter `name`, if present.
  #[must_use]
  pub fn param(&self, name: &str) -> Option<&ParamValue> {
    self.params.iter().find(|(key, _)| key == name).map(|(_, value)| value)
  }

  /// The Integer parameter `name`; `None` when absent or not an Integer.
  #[must_use]
  pub fn integer_param(&self, name: &str) -> Option<i64> {
    match self.param(name) {
      Some(ParamValue::Integer(value)) => Some(*value),
      _ => None,
    }
  }

  /// The String parameter `name`; `None` when absent or not a String.
  #[must_use]
  pub fn string_param(&self, name: &str) -> Option<&str> {
    match self.param(name) {
      Some(ParamValue::String(value)) => Some(value),
      _ => None,
    }
  }

  /// The parameterized Inner List, as `Signature-Input` carries it after the label and as the
  /// `@signature-params` line ends (RFC 9651 sections 4.1.1.1 and 4.1.1.2).
  ///
  /// # Errors
  ///
  /// Returns [`HttpSignatureError::Malformed`] when a name or value cannot be serialized: a
  /// String that is not printable ASCII, a parameter name that is not a key, or an Integer of
  /// more than 15 digits.
  pub fn serialize(&self) -> Result<String, HttpSignatureError> {
    let mut out = String::from("(");
    for (index, component) in self.components.iter().enumerate() {
      if index > 0 {
        out.push(' ');
      }
      write_string(&mut out, component)?;
    }
    out.push(')');
    for (name, value) in &self.params {
      if !is_key(name) {
        return Err(HttpSignatureError::Malformed);
      }
      out.push(';');
      out.push_str(name);
      out.push('=');
      match value {
        ParamValue::Integer(value) => {
          if value.unsigned_abs() > 999_999_999_999_999 {
            return Err(HttpSignatureError::Malformed);
          }
          out.push_str(&value.to_string());
        }
        ParamValue::String(value) => write_string(&mut out, value)?,
      }
    }
    Ok(out)
  }
}

/// The `Signature-Input` value for one signature: `label=<inner list>`.
///
/// # Errors
///
/// As [`SignatureParams::serialize`], and [`HttpSignatureError::Malformed`] when `label` is not
/// a Structured Fields key.
pub fn signature_input_field(label: &str, params: &SignatureParams) -> Result<String, HttpSignatureError> {
  if !is_key(label) {
    return Err(HttpSignatureError::Malformed);
  }
  Ok(format!("{label}={}", params.serialize()?))
}

/// The `Signature` value for one signature: `label=:<base64>:`.
///
/// # Errors
///
/// Returns [`HttpSignatureError::Malformed`] when `label` is not a Structured Fields key.
pub fn signature_field(label: &str, signature: &[u8]) -> Result<String, HttpSignatureError> {
  if !is_key(label) {
    return Err(HttpSignatureError::Malformed);
  }
  Ok(format!("{label}=:{}:", base64url::encode_std(signature)))
}

/// Parses the `Signature-Input` field lines of a message (RFC 9421 section 4.1): each member's
/// label with its covered components and parameters, in order. Several field lines are combined
/// as one Dictionary; a label used twice is refused.
///
/// # Errors
///
/// Returns the [`HttpSignatureError`] of the first problem.
pub fn parse_signature_input(lines: &[&str]) -> Result<Vec<(String, SignatureParams)>, HttpSignatureError> {
  parse_dictionary(&combined(lines, MAX_SIGNATURE_INPUT_LEN)?)?
    .into_iter()
    .map(|(label, value)| match value {
      Member::InnerList(params) => Ok((label, params)),
      Member::Bytes(_) => Err(HttpSignatureError::Unsupported),
    })
    .collect()
}

/// Parses the `Signature` field lines of a message (RFC 9421 section 4.2): each member's label
/// with its signature bytes, in order.
///
/// # Errors
///
/// Returns the [`HttpSignatureError`] of the first problem.
pub fn parse_signature(lines: &[&str]) -> Result<Vec<(String, Vec<u8>)>, HttpSignatureError> {
  parse_dictionary(&combined(lines, MAX_SIGNATURE_FIELD_LEN)?)?
    .into_iter()
    .map(|(label, value)| match value {
      Member::Bytes(bytes) => Ok((label, bytes)),
      Member::InnerList(_) => Err(HttpSignatureError::Unsupported),
    })
    .collect()
}

/// The parts of a request a signature base is built from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpMessage<'a> {
  /// The method, as sent.
  pub method: &'a str,
  /// The absolute target URI, `scheme://authority/path?query`.
  pub target_uri: &'a str,
  /// Every header field line, name and value, in message order. Names are matched without
  /// regard to case.
  pub headers: &'a [(&'a str, &'a str)],
}

/// The signature base for `params` over `message` (RFC 9421 section 2.5), with no trailing
/// newline.
///
/// # Errors
///
/// Returns [`HttpSignatureError::Unsupported`] for a derived component other than `@method`,
/// `@target-uri`, `@authority` and `@path`, and [`HttpSignatureError::Component`] when a
/// component cannot be given a value.
pub fn signature_base(message: &HttpMessage<'_>, params: &SignatureParams) -> Result<String, HttpSignatureError> {
  if params.components.len() > MAX_COVERED_COMPONENTS {
    return Err(HttpSignatureError::Component);
  }
  let mut out = String::new();
  for (index, name) in params.components.iter().enumerate() {
    if params.components.iter().take(index).any(|earlier| earlier == name) || name == "@signature-params" {
      return Err(HttpSignatureError::Component);
    }
    let value = component_value(message, name)?;
    write_string(&mut out, name)?;
    out.push_str(": ");
    out.push_str(&value);
    out.push('\n');
  }
  out.push_str("\"@signature-params\": ");
  out.push_str(&params.serialize()?);
  if out.is_ascii() {
    Ok(out)
  } else {
    Err(HttpSignatureError::Component)
  }
}

fn component_value(message: &HttpMessage<'_>, name: &str) -> Result<String, HttpSignatureError> {
  let derived = |value: &str| {
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic()) {
      Ok(value.to_owned())
    } else {
      Err(HttpSignatureError::Component)
    }
  };
  match name {
    "@method" => derived(message.method),
    "@target-uri" => derived(message.target_uri),
    "@authority" => derived(&Uri::parse(message.target_uri)?.authority()),
    "@path" => derived(Uri::parse(message.target_uri)?.path),
    _ if name.starts_with('@') => Err(HttpSignatureError::Unsupported),
    _ => field_value(message.headers, name),
  }
}

/// A header field's component value (RFC 9421 section 2.1): every line with that name, each
/// stripped of surrounding whitespace, joined by `", "`.
fn field_value(headers: &[(&str, &str)], name: &str) -> Result<String, HttpSignatureError> {
  if name.is_empty() || !name.bytes().all(|b| is_tchar(b) && !b.is_ascii_uppercase()) {
    return Err(HttpSignatureError::Unsupported);
  }
  let values: Vec<&str> = headers
    .iter()
    .filter(|(field, _)| field.eq_ignore_ascii_case(name))
    .map(|(_, value)| value.trim_matches([' ', '\t']))
    .collect();
  if values.is_empty()
    || values
      .iter()
      .any(|value| !value.bytes().all(|b| b == b' ' || b == b'\t' || b.is_ascii_graphic()))
  {
    return Err(HttpSignatureError::Component);
  }
  Ok(values.join(", "))
}

/// The scheme, authority and path of an absolute `http` or `https` URI.
struct Uri<'a> {
  scheme: &'a str,
  host_port: &'a str,
  path: &'a str,
}

impl<'a> Uri<'a> {
  fn parse(uri: &'a str) -> Result<Self, HttpSignatureError> {
    let (scheme, rest) = uri.split_once("://").ok_or(HttpSignatureError::Component)?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host_port, rest) = rest.split_at_checked(end).ok_or(HttpSignatureError::Component)?;
    let path_end = rest.find(['?', '#']).unwrap_or(rest.len());
    let (path, _) = rest.split_at_checked(path_end).ok_or(HttpSignatureError::Component)?;
    if !matches!(scheme, "http" | "https") || host_port.is_empty() || host_port.contains('@') {
      return Err(HttpSignatureError::Component);
    }
    Ok(Self {
      scheme,
      host_port,
      path: if path.is_empty() { "/" } else { path },
    })
  }

  /// The authority, host lowercased and the scheme's default port omitted (RFC 9110 section
  /// 4.2.3).
  fn authority(&self) -> String {
    let default = if self.scheme == "https" { ":443" } else { ":80" };
    self
      .host_port
      .strip_suffix(default)
      .unwrap_or(self.host_port)
      .to_ascii_lowercase()
  }
}

/// A Dictionary member value this implementation accepts.
enum Member {
  InnerList(SignatureParams),
  Bytes(Vec<u8>),
}

/// Field lines combined as RFC 9110 section 5.3 does, after the size check.
fn combined(lines: &[&str], max: usize) -> Result<String, HttpSignatureError> {
  let total = lines
    .iter()
    .fold(0_usize, |sum, line| sum.saturating_add(line.len()).saturating_add(2));
  if total > max.saturating_add(2) {
    return Err(HttpSignatureError::TooLarge);
  }
  if lines.is_empty() {
    return Err(HttpSignatureError::Malformed);
  }
  Ok(lines.join(", "))
}

/// A cursor over a field value, parsing as RFC 9651 section 4.2 does.
struct Parser<'a> {
  input: &'a [u8],
  at: usize,
}

impl Parser<'_> {
  fn peek(&self) -> Option<u8> {
    self.input.get(self.at).copied()
  }

  fn bump(&mut self) {
    self.at = self.at.saturating_add(1);
  }

  fn eat(&mut self, byte: u8) -> bool {
    if self.peek() == Some(byte) {
      self.bump();
      true
    } else {
      false
    }
  }

  fn expect(&mut self, byte: u8) -> Result<(), HttpSignatureError> {
    if self.eat(byte) {
      Ok(())
    } else {
      Err(HttpSignatureError::Malformed)
    }
  }

  fn skip_sp(&mut self) {
    while self.eat(b' ') {}
  }

  fn skip_ows(&mut self) {
    while self.eat(b' ') || self.eat(b'\t') {}
  }

  fn key(&mut self) -> Result<String, HttpSignatureError> {
    let start = self.at;
    match self.peek() {
      Some(b) if b.is_ascii_lowercase() || b == b'*' => self.bump(),
      _ => return Err(HttpSignatureError::Malformed),
    }
    while self.peek().is_some_and(is_key_char) {
      self.bump();
    }
    self.text(start)
  }

  fn text(&self, start: usize) -> Result<String, HttpSignatureError> {
    let bytes = self.input.get(start..self.at).ok_or(HttpSignatureError::Malformed)?;
    String::from_utf8(bytes.to_vec()).map_err(|_| HttpSignatureError::Malformed)
  }

  /// A String (RFC 9651 section 4.2.5).
  fn string(&mut self) -> Result<String, HttpSignatureError> {
    self.expect(b'"')?;
    let mut out = String::new();
    loop {
      let byte = self.peek().ok_or(HttpSignatureError::Malformed)?;
      self.bump();
      match byte {
        b'"' => return Ok(out),
        b'\\' => {
          let escaped = self.peek().ok_or(HttpSignatureError::Malformed)?;
          if escaped != b'"' && escaped != b'\\' {
            return Err(HttpSignatureError::Malformed);
          }
          self.bump();
          out.push(char::from(escaped));
        }
        0x20..=0x7e => out.push(char::from(byte)),
        _ => return Err(HttpSignatureError::Malformed),
      }
    }
  }

  /// An Integer (RFC 9651 section 4.2.4); a Decimal is refused as unsupported.
  fn integer(&mut self) -> Result<i64, HttpSignatureError> {
    let negative = self.eat(b'-');
    let start = self.at;
    while self.peek().is_some_and(|b| b.is_ascii_digit()) {
      self.bump();
    }
    let digits = self.text(start)?;
    if digits.is_empty() || digits.len() > MAX_INTEGER_DIGITS {
      return Err(HttpSignatureError::Malformed);
    }
    if self.peek() == Some(b'.') {
      return Err(HttpSignatureError::Unsupported);
    }
    let value: i64 = digits.parse().map_err(|_| HttpSignatureError::Malformed)?;
    Ok(if negative { value.saturating_neg() } else { value })
  }

  /// A Byte Sequence (RFC 9651 section 4.2.7), in canonical padded base64.
  fn bytes(&mut self) -> Result<Vec<u8>, HttpSignatureError> {
    self.expect(b':')?;
    let start = self.at;
    while self.peek().is_some_and(|b| b != b':') {
      self.bump();
    }
    let encoded = self.text(start)?;
    self.expect(b':')?;
    base64url::decode_std(&encoded).map_err(|_| HttpSignatureError::Malformed)
  }

  /// The parameters after an Inner List: Integer and String values only, each key once.
  fn params(&mut self) -> Result<Vec<(String, ParamValue)>, HttpSignatureError> {
    let mut params: Vec<(String, ParamValue)> = Vec::new();
    while self.eat(b';') {
      self.skip_sp();
      let key = self.key()?;
      if !self.eat(b'=') {
        // A Boolean `true` parameter.
        return Err(HttpSignatureError::Unsupported);
      }
      let value = match self.peek() {
        Some(b'"') => ParamValue::String(self.string()?),
        Some(b) if b == b'-' || b.is_ascii_digit() => ParamValue::Integer(self.integer()?),
        Some(_) => return Err(HttpSignatureError::Unsupported),
        None => return Err(HttpSignatureError::Malformed),
      };
      if params.iter().any(|(existing, _)| *existing == key) {
        return Err(HttpSignatureError::Malformed);
      }
      params.push((key, value));
    }
    Ok(params)
  }

  /// An Inner List of Strings without parameters, then its parameters (RFC 9651 section 4.2.1.2).
  fn inner_list(&mut self) -> Result<SignatureParams, HttpSignatureError> {
    self.expect(b'(')?;
    let mut components = Vec::new();
    loop {
      self.skip_sp();
      if self.eat(b')') {
        break;
      }
      match self.peek() {
        Some(b'"') => components.push(self.string()?),
        Some(_) => return Err(HttpSignatureError::Unsupported),
        None => return Err(HttpSignatureError::Malformed),
      }
      if self.peek() == Some(b';') {
        // Component parameters (`sf`, `key`, `bs`, `req`, `tr`) are not implemented.
        return Err(HttpSignatureError::Unsupported);
      }
      if !matches!(self.peek(), Some(b' ' | b')')) {
        return Err(HttpSignatureError::Malformed);
      }
    }
    Ok(SignatureParams {
      components,
      params: self.params()?,
    })
  }
}

/// Parses a Dictionary whose members are parameterized Inner Lists or bare Byte Sequences
/// (RFC 9651 section 4.2.2). A key used twice is refused.
fn parse_dictionary(input: &str) -> Result<Vec<(String, Member)>, HttpSignatureError> {
  let mut parser = Parser {
    input: input.as_bytes(),
    at: 0,
  };
  parser.skip_sp();
  let mut members: Vec<(String, Member)> = Vec::new();
  loop {
    let key = parser.key()?;
    if !parser.eat(b'=') {
      return Err(HttpSignatureError::Unsupported);
    }
    let value = match parser.peek() {
      Some(b'(') => Member::InnerList(parser.inner_list()?),
      Some(b':') => {
        let bytes = parser.bytes()?;
        if parser.peek() == Some(b';') {
          return Err(HttpSignatureError::Unsupported);
        }
        Member::Bytes(bytes)
      }
      Some(_) => return Err(HttpSignatureError::Unsupported),
      None => return Err(HttpSignatureError::Malformed),
    };
    if members.iter().any(|(existing, _)| *existing == key) {
      return Err(HttpSignatureError::Malformed);
    }
    members.push((key, value));
    parser.skip_ows();
    if parser.peek().is_none() {
      return Ok(members);
    }
    parser.expect(b',')?;
    parser.skip_ows();
    if parser.peek().is_none() {
      return Err(HttpSignatureError::Malformed);
    }
  }
}

/// Writes a String (RFC 9651 section 4.1.6).
fn write_string(out: &mut String, value: &str) -> Result<(), HttpSignatureError> {
  out.push('"');
  for byte in value.bytes() {
    match byte {
      b'"' | b'\\' => {
        out.push('\\');
        out.push(char::from(byte));
      }
      0x20..=0x7e => out.push(char::from(byte)),
      _ => return Err(HttpSignatureError::Malformed),
    }
  }
  out.push('"');
  Ok(())
}

const fn is_key_char(b: u8) -> bool {
  b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'*')
}

fn is_key(s: &str) -> bool {
  let mut bytes = s.bytes();
  bytes
    .next()
    .is_some_and(|first| first.is_ascii_lowercase() || first == b'*')
    && bytes.all(is_key_char)
}

/// A `tchar` of an HTTP field name (RFC 9110 section 5.6.2).
const fn is_tchar(b: u8) -> bool {
  b.is_ascii_alphanumeric()
    || matches!(
      b,
      b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
    )
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  /// The test-request of RFC 9421 appendix B.2, sent over HTTPS.
  const DIGEST: &str =
    "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:";
  const HEADERS: &[(&str, &str)] = &[
    ("Host", "example.com"),
    ("Date", "Tue, 20 Apr 2021 02:07:55 GMT"),
    ("Content-Type", "application/json"),
    ("Content-Digest", DIGEST),
    ("Content-Length", "18"),
  ];
  const REQUEST: HttpMessage<'static> = HttpMessage {
    method: "POST",
    target_uri: "https://example.com/foo?param=Value&Pet=dog",
    headers: HEADERS,
  };

  /// The base RFC 9421 publishes for a `Signature-Input` value, against our construction.
  fn base_for(input: &str) -> Result<String, HttpSignatureError> {
    let parsed = parse_signature_input(&[input])?;
    assert_eq!(parsed.len(), 1);
    signature_base(&REQUEST, &parsed[0].1)
  }

  #[test]
  fn rfc9421_published_signature_bases() {
    // Section 2.5, figure 1.
    let figure_1 = r#"sig1=("@method" "@authority" "@path" "content-digest" "content-length" "content-type");created=1618884473;keyid="test-key-rsa-pss""#;
    assert_eq!(
      base_for(figure_1).unwrap(),
      [
        "\"@method\": POST",
        "\"@authority\": example.com",
        "\"@path\": /foo",
        &format!("\"content-digest\": {DIGEST}"),
        "\"content-length\": 18",
        "\"content-type\": application/json",
        "\"@signature-params\": (\"@method\" \"@authority\" \"@path\" \"content-digest\" \"content-length\" \"content-type\");created=1618884473;keyid=\"test-key-rsa-pss\"",
      ]
      .join("\n")
    );
    // Appendix B.2.1: no covered components.
    let b21 = r#"sig-b21=();created=1618884473;keyid="test-key-rsa-pss";nonce="b3k2pp5k7z-50gnwp.yemd""#;
    assert_eq!(
      base_for(b21).unwrap(),
      r#""@signature-params": ();created=1618884473;keyid="test-key-rsa-pss";nonce="b3k2pp5k7z-50gnwp.yemd""#
    );
    // Appendix B.2.5.
    let b25 = r#"sig-b25=("date" "@authority" "content-type");created=1618884473;keyid="test-shared-secret""#;
    assert_eq!(
      base_for(b25).unwrap(),
      "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n\"@authority\": example.com\n\"content-type\": application/json\n\"@signature-params\": (\"date\" \"@authority\" \"content-type\");created=1618884473;keyid=\"test-shared-secret\""
    );
    // Appendix B.2.6.
    let b26 = r#"sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519""#;
    assert_eq!(
      base_for(b26).unwrap(),
      "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n\"@method\": POST\n\"@path\": /foo\n\"@authority\": example.com\n\"content-type\": application/json\n\"content-length\": 18\n\"@signature-params\": (\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\");created=1618884473;keyid=\"test-key-ed25519\""
    );
    // The serialization of a parsed value is the value itself.
    for input in [figure_1, b21, b25, b26] {
      let (label, params) = parse_signature_input(&[input]).unwrap().remove(0);
      assert_eq!(signature_input_field(&label, &params).unwrap(), input);
    }
  }

  #[test]
  fn rfc9421_components_this_implementation_refuses() {
    // B.2.2: a component parameter (`@query-param;name=`).
    let b22 = r#"sig-b22=("@authority" "content-digest" "@query-param";name="Pet");created=1618884473;keyid="test-key-rsa-pss";tag="header-example""#;
    assert_eq!(base_for(b22), Err(HttpSignatureError::Unsupported));
    // B.2.3 and B.2.4: `@query` and `@status`.
    for input in [
      r#"sig-b23=("date" "@method" "@path" "@query" "@authority" "content-type" "content-digest" "content-length");created=1618884473;keyid="test-key-rsa-pss""#,
      r#"sig-b24=("@status" "content-type" "content-digest" "content-length");created=1618884473;keyid="test-key-ecc-p256""#,
    ] {
      assert_eq!(base_for(input), Err(HttpSignatureError::Unsupported));
    }
  }

  #[test]
  fn rfc9421_component_values() {
    let message = HttpMessage {
      method: "POST",
      target_uri: "https://www.example.com/path?param=value",
      headers: &[
        ("X-OWS-Header", "   Leading and trailing whitespace.  "),
        ("Cache-Control", "max-age=60"),
        ("Cache-Control", "   must-revalidate"),
        ("Example-Dict", " a=1,    b=2;x=1;y=2,   c=(a   b   c)"),
        ("X-Empty-Header", ""),
      ],
    };
    let base = signature_base(
      &message,
      &SignatureParams::new([
        "@target-uri",
        "@authority",
        "@path",
        "x-ows-header",
        "cache-control",
        "example-dict",
        "x-empty-header",
      ]),
    )
    .unwrap();
    assert_eq!(
      base,
      [
        "\"@target-uri\": https://www.example.com/path?param=value",
        "\"@authority\": www.example.com",
        "\"@path\": /path",
        "\"x-ows-header\": Leading and trailing whitespace.",
        "\"cache-control\": max-age=60, must-revalidate",
        "\"example-dict\": a=1,    b=2;x=1;y=2,   c=(a   b   c)",
        "\"x-empty-header\": ",
        "\"@signature-params\": (\"@target-uri\" \"@authority\" \"@path\" \"x-ows-header\" \"cache-control\" \"example-dict\" \"x-empty-header\")",
      ]
      .join("\n")
    );
    // Authority normalization: lowercase host, default port dropped; an empty path is `/`.
    for (uri, authority, path) in [
      ("https://Example.COM:443", "example.com", "/"),
      ("https://example.com:8443/a/b?c#d", "example.com:8443", "/a/b"),
      ("http://example.com:80?q", "example.com", "/"),
      ("http://example.com:443/", "example.com:443", "/"),
    ] {
      let message = HttpMessage {
        method: "GET",
        target_uri: uri,
        headers: &[],
      };
      let base = signature_base(&message, &SignatureParams::new(["@authority", "@path"])).unwrap();
      assert!(
        base.starts_with(&format!("\"@authority\": {authority}\n\"@path\": {path}\n")),
        "{base}"
      );
    }
  }

  #[test]
  fn components_that_cannot_be_resolved() {
    let base =
      |message: &HttpMessage<'_>, names: &[&str]| signature_base(message, &SignatureParams::new(names.iter().copied()));
    for names in [
      &["authorization"][..],
      &["@method", "@method"],
      &["@signature-params"],
      &[""; MAX_COVERED_COMPONENTS + 1],
    ] {
      assert_eq!(base(&REQUEST, names), Err(HttpSignatureError::Component), "{names:?}");
    }
    assert_eq!(base(&REQUEST, &["Content-Type"]), Err(HttpSignatureError::Unsupported));
    assert_eq!(
      base(&REQUEST, &["@request-target"]),
      Err(HttpSignatureError::Unsupported)
    );
    for (method, uri, headers) in [
      ("", "https://example.com/", &[][..]),
      ("PO ST", "https://example.com/", &[]),
      ("POST", "ftp://example.com/", &[]),
      ("POST", "https://user@example.com/", &[]),
      ("POST", "https:///x", &[]),
      ("POST", "example.com/x", &[]),
      ("POST", "https://example.com/", &[("date", "line\nfold")]),
      ("POST", "https://example.com/", &[("date", "x\u{e9}")]),
    ] {
      let message = HttpMessage {
        method,
        target_uri: uri,
        headers,
      };
      assert_eq!(
        base(&message, &["@method", "@authority", "date"]),
        Err(HttpSignatureError::Component),
        "{method} {uri} {headers:?}"
      );
    }
  }

  #[test]
  fn structured_fields_subset() {
    // Whitespace the grammar allows, several field lines, and several members.
    let parsed = parse_signature_input(&[
      r#"  a=( "@method"  "x" );created=-5;keyid="k\"\\" ,	b=()"#,
      r#"c=("y");tag="t""#,
    ])
    .unwrap();
    assert_eq!(parsed.len(), 3);
    let (label, params) = &parsed[0];
    assert_eq!(label, "a");
    assert_eq!(params.components(), ["@method", "x"]);
    assert_eq!(params.integer_param("created"), Some(-5));
    assert_eq!(params.string_param("keyid"), Some("k\"\\"));
    assert_eq!(params.integer_param("keyid"), None);
    assert_eq!(params.string_param("created"), None);
    assert_eq!(params.param("nonce"), None);
    assert_eq!(
      params.serialize().unwrap(),
      r#"("@method" "x");created=-5;keyid="k\"\\""#
    );
    assert_eq!(
      parsed[2].1.params(),
      [("tag".to_owned(), ParamValue::String("t".to_owned()))]
    );
    let signatures = parse_signature(&["sig1=:AQID:, sig2=::"]).unwrap();
    assert_eq!(
      signatures,
      [("sig1".to_owned(), vec![1, 2, 3]), ("sig2".to_owned(), Vec::new())]
    );
    assert_eq!(signature_field("sig1", &[1, 2, 3]).unwrap(), "sig1=:AQID:");
    for bad in [
      "",
      "Sig1=()",
      "1sig=()",
      "sig1=(",
      r#"sig1=("a""b")"#,
      r#"sig1=("a" "b"#,
      "sig1=();created=1;created=2",
      "sig1=(), sig1=()",
      "sig1=(),",
      "sig1=() ,, sig2=()",
      "sig1=() x",
      r#"sig1=("\q")"#,
      "sig1=(\"\u{e9}\")",
      "sig1=(\"tab\there\")",
      "sig1=();created=1234567890123456",
      "sig1=();created=-",
      "sig1=();=1",
    ] {
      assert_eq!(
        parse_signature_input(&[bad]),
        Err(HttpSignatureError::Malformed),
        "{bad}"
      );
    }
    for unsupported in [
      "sig1",
      "sig1=?1",
      "sig1=token",
      "sig1=(token)",
      "sig1=(1)",
      r#"sig1=("a";sf)"#,
      "sig1=();created=1.5",
      "sig1=();created",
      "sig1=();alg=token",
      "sig1=();created=?1",
      "sig1=();created=@1618884473",
      r#"sig1=();keyid=%"x""#,
      "sig1=:AQID:",
    ] {
      let result = parse_signature_input(&[unsupported]);
      assert!(
        matches!(
          result,
          Err(HttpSignatureError::Unsupported | HttpSignatureError::Malformed)
        ),
        "{unsupported}"
      );
    }
    for bad in ["sig1=:AQI:", "sig1=:AQID", "sig1=:AQ=D:", "sig1=:AQID:;x=1", "sig1=()"] {
      assert!(parse_signature(&[bad]).is_err(), "{bad}");
    }
    assert_eq!(parse_signature(&[]), Err(HttpSignatureError::Malformed));
    let long = format!("sig1=:{}:", "A".repeat(MAX_SIGNATURE_FIELD_LEN));
    assert_eq!(parse_signature(&[&long]), Err(HttpSignatureError::TooLarge));
    let long = format!("sig1=(\"{}\")", "a".repeat(MAX_SIGNATURE_INPUT_LEN));
    assert_eq!(parse_signature_input(&[&long]), Err(HttpSignatureError::TooLarge));
  }

  #[test]
  fn serialization_refuses_what_it_cannot_write() {
    for params in [
      SignatureParams::new(["x\u{e9}"]),
      SignatureParams::new(["a"]).string("keyid", "line\n"),
      SignatureParams::new(["a"]).string("Keyid", "x"),
      SignatureParams::new(["a"]).integer("created", 1_000_000_000_000_000),
    ] {
      assert_eq!(params.serialize(), Err(HttpSignatureError::Malformed), "{params:?}");
    }
    assert_eq!(
      SignatureParams::new(["a"])
        .integer("created", -999_999_999_999_999)
        .serialize()
        .unwrap(),
      r#"("a");created=-999999999999999"#
    );
    assert_eq!(
      signature_input_field("Sig", &SignatureParams::default()),
      Err(HttpSignatureError::Malformed)
    );
    assert_eq!(signature_field("", &[]), Err(HttpSignatureError::Malformed));
  }
}
