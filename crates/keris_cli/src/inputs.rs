//! The files the commands read in place of the services a real deployment asks: the GitHub
//! account (its SSH keys and login), the pin store, the signed key set, client certificates.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use keris_core::{
  CompositeKeyId, CompositePublicKey, DeviceSecret, EcPublicJwk, MlDsa87PublicJwk, RootKey, SshPublicKey, Subject,
  base64url, parse_client_cert_field,
};
use keris_issuer::PinRecord;
use keris_verifier::{ClientCertificate, KeySetDocument, PinnedKey, RootKeys, VerifiedKeySet};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::error::{CliError, CliResult};
use crate::files;
use crate::keys::json_of;

/// The time to check against: `--now`, for reproducible runs, or the system clock.
pub(crate) fn now(now: Option<u64>) -> CliResult<u64> {
  match now {
    Some(now) => Ok(now),
    None => SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .map(|elapsed| elapsed.as_secs())
      .map_err(|error| CliError::input("system clock", error)),
  }
}

/// The header and claims of a compact JWS, as JSON, for output. Only for a token that verified,
/// or one the CLI just made.
pub(crate) fn token_parts(token: &str) -> CliResult<(Value, Value)> {
  let mut segments = token.split('.');
  let mut segment = || -> CliResult<Value> {
    let bytes = segments
      .next()
      .and_then(|segment| base64url::decode(segment).ok())
      .ok_or_else(|| CliError::Input("token: not a compact JWS".to_owned()))?;
    serde_json::from_slice(&bytes).map_err(|error| CliError::input("token", error))
  };
  Ok((segment()?, segment()?))
}

/// A GitHub account as `--account` gives it: `{"sub": "github:<id>", "login": "<login>",
/// "keys": ["<authorized_keys line>", …]}`, standing in for GitHub's API.
#[derive(Debug)]
pub(crate) struct Account {
  pub(crate) sub: Subject,
  pub(crate) login: String,
  pub(crate) keys: Vec<SshPublicKey>,
}

impl Account {
  pub(crate) fn read(path: &Path) -> CliResult<Self> {
    let value = files::read_json(path)?;
    let bad = |what: &str| CliError::Input(format!("{}: {what}", path.display()));
    let sub = value
      .get("sub")
      .and_then(Value::as_str)
      .and_then(|sub| sub.parse().ok())
      .ok_or_else(|| bad("`sub` is not github:<id>"))?;
    let login = value
      .get("login")
      .and_then(Value::as_str)
      .ok_or_else(|| bad("no `login`"))?
      .to_owned();
    // Lines that are not keys of a supported type are skipped, as a verifier skips them in
    // GitHub's list.
    let keys = value
      .get("keys")
      .and_then(Value::as_array)
      .ok_or_else(|| bad("no `keys` array"))?
      .iter()
      .filter_map(|line| line.as_str()?.parse().ok())
      .collect();
    Ok(Self { sub, login, keys })
  }
}

/// A pin record, as `keris issue enroll` writes it and the verifier and issuer read it: the pin
/// store of a real deployment. It holds the device secret when the enrollment has one, so it is
/// written owner-only and refused when it is not.
pub(crate) struct Pin {
  pub(crate) sub: Subject,
  pub(crate) login: String,
  pub(crate) dk: CompositeKeyId,
  pub(crate) sk: CompositeKeyId,
  pub(crate) device_key: CompositePublicKey,
  pub(crate) sudo_key: CompositePublicKey,
  pub(crate) expires_at: u64,
  pub(crate) revoked: bool,
  pub(crate) generation: Option<String>,
  pub(crate) psk_id: Option<String>,
  pub(crate) secret: Option<DeviceSecret>,
}

impl core::fmt::Debug for Pin {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Pin")
      .field("sub", &self.sub)
      .field("dk", &self.dk)
      .field("sk", &self.sk)
      .field("expires_at", &self.expires_at)
      .field("revoked", &self.revoked)
      .finish_non_exhaustive()
  }
}

impl Pin {
  pub(crate) fn read(path: &Path) -> CliResult<Self> {
    let value = files::read_secret_json(path)?;
    let bad = |what: &str| CliError::Input(format!("{}: {what}", path.display()));
    if value.get("keris_pin").and_then(Value::as_u64) != Some(1) {
      return Err(bad("not a keris pin record"));
    }
    let text = |name: &str| value.get(name).and_then(Value::as_str);
    let key = |name: &str| -> CliResult<CompositePublicKey> {
      let member = value.get(name).ok_or_else(|| bad("missing key"))?;
      CompositePublicKey::from_json(member.to_string().as_bytes()).map_err(|_| bad("malformed key"))
    };
    let secret = match text("device_secret") {
      Some(encoded) => {
        let bytes = Zeroizing::new(base64url::decode(encoded).map_err(|_| bad("malformed device secret"))?);
        Some(DeviceSecret::from_slice(&bytes).map_err(|_| bad("malformed device secret"))?)
      }
      None => None,
    };
    Ok(Self {
      sub: text("sub")
        .and_then(|sub| sub.parse().ok())
        .ok_or_else(|| bad("bad `sub`"))?,
      login: text("login").ok_or_else(|| bad("no `login`"))?.to_owned(),
      dk: text("dk")
        .and_then(|kid| kid.parse().ok())
        .ok_or_else(|| bad("bad `dk`"))?,
      sk: text("sk")
        .and_then(|kid| kid.parse().ok())
        .ok_or_else(|| bad("bad `sk`"))?,
      device_key: key("device_key")?,
      sudo_key: key("sudo_key")?,
      expires_at: value
        .get("expires_at")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("bad `expires_at`"))?,
      generation: text("generation").map(str::to_owned),
      revoked: value
        .get("revoked")
        .and_then(Value::as_bool)
        .ok_or_else(|| bad("bad revoked flag"))?
        || !activated(&value)?,
      psk_id: text("psk_id").map(str::to_owned),
      secret,
    })
  }

  /// The device key's pin.
  pub(crate) const fn device_pin(&self) -> PinnedKey<'_> {
    PinnedKey {
      key: &self.device_key,
      sub: self.sub,
      expires_at: self.expires_at,
      revoked: self.revoked,
    }
  }

  /// The sudo key's pin.
  pub(crate) const fn sudo_pin(&self) -> PinnedKey<'_> {
    PinnedKey {
      key: &self.sudo_key,
      sub: self.sub,
      expires_at: self.expires_at,
      revoked: self.revoked,
    }
  }

  /// The JSON of `record`, as [`Pin::read`] reads it.
  pub(crate) fn record_json(record: &PinRecord) -> CliResult<Zeroizing<String>> {
    let replaces = record.replaces().map(ToString::to_string);
    let value = json!({
      "keris_pin": 1,
      "sub": record.sub().to_string(),
      "login": record.login(),
      "dk": record.dk().to_string(),
      "sk": record.sk().to_string(),
      "device_key": json_of(&record.device_key().to_json())?,
      "sudo_key": json_of(&record.sudo_key().to_json())?,
      "enrolled_at": record.enrolled_at(),
      "expires_at": record.expires_at(),
      "replaces": replaces,
      "revoked": false,
      "psk_id": record.psk_id(),
      "device_secret": record
        .secret_for_envelope_encryption()
        .map(|secret| base64url::encode(secret.expose())),
    });
    Ok(Zeroizing::new(value.to_string()))
  }
}

// A managed pin is live only while both IDs select its generation.
fn activated(value: &Value) -> CliResult<bool> {
  let Some(path) = value.get("index") else {
    return Ok(value.get("generation").is_none());
  };
  let path = path
    .as_str()
    .ok_or_else(|| CliError::Input("malformed pin index path".into()))?;
  let index = files::read_secret_json(Path::new(path))?;
  let generation = value
    .get("generation")
    .and_then(Value::as_str)
    .ok_or_else(|| CliError::Input("missing pin generation".into()))?;
  Ok(["dk", "sk"].iter().all(|name| {
    value
      .get(name)
      .and_then(Value::as_str)
      .and_then(|id| index.get(id))
      .and_then(Value::as_str)
      == Some(generation)
  }))
}

/// A client certificate, DER or PEM: its DER bytes and what the verifier needs of it.
pub(crate) fn client_certificate(path: &Path) -> CliResult<(Vec<u8>, ClientCertificate)> {
  let bytes = files::read_bytes(path)?;
  let der = match std::str::from_utf8(&bytes) {
    Ok(text) if text.trim_start().starts_with("-----BEGIN CERTIFICATE-----") => {
      let body: String = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("-----"))
        .collect();
      parse_client_cert_field(&format!(":{body}:"))
        .map_err(|error| CliError::input(&path.display().to_string(), error))?
    }
    _ => bytes,
  };
  let certificate =
    ClientCertificate::from_der(&der).map_err(|error| CliError::input(&path.display().to_string(), error))?;
  Ok((der, certificate))
}

/// A root public key: a JWK, or `keris keys create`'s output (`{"kid":…,"jwk":…}`).
pub(crate) fn root_public(path: &Path) -> CliResult<RootKey> {
  let value = files::read_json(path)?;
  let jwk = value.get("jwk").unwrap_or(&value);
  let bytes = jwk.to_string();
  let bad = |error: &dyn core::fmt::Display| CliError::Input(format!("{}: {error}", path.display()));
  match jwk.get("kty").and_then(Value::as_str) {
    Some("EC") => {
      let key = EcPublicJwk::from_json(bytes.as_bytes()).map_err(|error| bad(&error))?;
      RootKey::es384(key).map_err(|error| bad(&error))
    }
    Some("AKP") => Ok(RootKey::MlDsa87(
      MlDsa87PublicJwk::from_json(bytes.as_bytes()).map_err(|error| bad(&error))?,
    )),
    _ => Err(bad(&"not an EC or AKP JWK")),
  }
}

/// The signed key set at `document`, verified against `roots` at `now`.
pub(crate) fn verified_key_set(document: &Path, roots: &[PathBuf], now: u64) -> CliResult<VerifiedKeySet> {
  let roots = roots
    .iter()
    .map(|path| root_public(path))
    .collect::<CliResult<Vec<_>>>()?;
  let roots = RootKeys::new(roots).map_err(|error| CliError::Usage(format!("--root: {error}")))?;
  let bytes = files::read_bytes(document)?;
  KeySetDocument::parse(&bytes)
    .and_then(|document| document.verify(&roots, now, None))
    .map_err(|error| CliError::Rejected(format!("key set rejected: {error:?}")))
}

/// `Name: value` header lines.
pub(crate) fn headers(lines: &[String]) -> CliResult<Vec<(String, String)>> {
  lines
    .iter()
    .map(|line| {
      let (name, value) = line
        .split_once(':')
        .ok_or_else(|| CliError::Usage(format!("--header `{line}`: expected `Name: value`")))?;
      Ok((name.trim().to_ascii_lowercase(), value.trim().to_owned()))
    })
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn header_lines_split_at_the_first_colon() {
    let parsed = headers(&["Content-Type: application/json".to_owned(), "X-A:b:c".to_owned()]).unwrap();
    assert_eq!(
      parsed,
      [
        ("content-type".to_owned(), "application/json".to_owned()),
        ("x-a".to_owned(), "b:c".to_owned())
      ]
    );
    assert!(headers(&["no colon".to_owned()]).is_err());
  }

  #[test]
  fn token_parts_decode_header_and_claims() {
    let token = format!(
      "{}.{}.sig",
      base64url::encode(br#"{"typ":"x"}"#),
      base64url::encode(br#"{"sub":"y"}"#)
    );
    let (header, claims) = token_parts(&token).unwrap();
    assert_eq!(header["typ"], "x");
    assert_eq!(claims["sub"], "y");
    assert!(token_parts("@@.@@").is_err());
  }

  #[test]
  fn now_prefers_the_override() {
    assert_eq!(now(Some(5)).unwrap(), 5);
    assert!(now(None).unwrap() > 1_700_000_000);
  }
}
