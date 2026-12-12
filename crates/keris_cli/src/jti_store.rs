//! The replay record: the `jti` values a verifier or the issuer has accepted, each kept until the
//! token could no longer verify (section "Replay protection").
//!
//! A JSON file, `{"entries":[{"typ":…,"jti":…,"until":…}]}`, rewritten atomically and owner-only
//! on each insert. Entries whose `until` has passed are dropped as the file is rewritten.
//!
//! The file is not locked: two `keris` processes recording into the same file at the same moment
//! can each see the other's `jti` as fresh. A server needs an atomic insert-if-absent; this
//! record serves one operator's scripted runs.

use std::path::Path;

use keris_core::TokenType;
use serde_json::{Value, json};

use crate::error::{CliError, CliResult};
use crate::files::{self, Access};

/// One recorded `jti`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
  typ: String,
  jti: String,
  until: u64,
}

/// The record, read from its file (empty when the file does not exist yet).
#[derive(Debug)]
pub(crate) struct JtiStore<'a> {
  path: &'a Path,
  entries: Vec<Entry>,
}

impl<'a> JtiStore<'a> {
  /// Reads the record at `path`. A missing file is an empty record; a file others may read is
  /// refused, as a secret would be, since the record says what was accepted and when.
  pub(crate) fn open(path: &'a Path) -> CliResult<Self> {
    if !path.exists() {
      return Ok(Self {
        path,
        entries: Vec::new(),
      });
    }
    let value = files::read_secret_json(path)?;
    let malformed = || CliError::Input(format!("{}: not a keris replay record", path.display()));
    let entries = value
      .get("entries")
      .and_then(Value::as_array)
      .ok_or_else(malformed)?
      .iter()
      .map(|entry| {
        Some(Entry {
          typ: entry.get("typ")?.as_str()?.to_owned(),
          jti: entry.get("jti")?.as_str()?.to_owned(),
          until: entry.get("until")?.as_u64()?,
        })
      })
      .collect::<Option<Vec<_>>>()
      .ok_or_else(malformed)?;
    Ok(Self { path, entries })
  }

  /// Records each of `keys` (`typ`, `jti`, until when) that is not recorded yet, and writes the
  /// record once. Returns, for each key, whether it was fresh. Entries past `now` are dropped
  /// first, so a `jti` whose record expired counts as fresh, as the specification allows: the
  /// token it came from can no longer verify.
  pub(crate) fn insert_all(&mut self, now: u64, keys: &[(TokenType, &str, u64)]) -> CliResult<Vec<bool>> {
    self.entries.retain(|entry| entry.until >= now);
    let mut fresh = Vec::with_capacity(keys.len());
    for &(typ, jti, until) in keys {
      let typ = typ.to_string();
      let seen = self
        .entries
        .iter()
        .any(|entry| entry.typ == typ && entry.jti == jti);
      if !seen {
        self.entries.push(Entry {
          typ,
          jti: jti.to_owned(),
          until,
        });
      }
      fresh.push(!seen);
    }
    self.save()?;
    Ok(fresh)
  }

  /// Records one key; whether it was fresh.
  pub(crate) fn insert(&mut self, now: u64, typ: TokenType, jti: &str, until: u64) -> CliResult<bool> {
    Ok(self.insert_all(now, &[(typ, jti, until)])?.first() == Some(&true))
  }

  fn save(&self) -> CliResult {
    let entries: Vec<Value> = self
      .entries
      .iter()
      .map(|entry| json!({ "typ": entry.typ, "jti": entry.jti, "until": entry.until }))
      .collect();
    let text = json!({ "entries": entries }).to_string();
    files::write_atomic(self.path, text.as_bytes(), Access::OwnerOnly, false)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  #[cfg_attr(miri, ignore = "touches the file system, which Miri isolates")]
  fn records_once_and_forgets_after_expiry() {
    let dir = std::env::temp_dir().join(format!("keris-jti-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("jti.json");

    let mut store = JtiStore::open(&path).unwrap();
    assert!(store.insert(100, TokenType::Device, "a", 200).unwrap());
    let mut store = JtiStore::open(&path).unwrap();
    assert!(!store.insert(150, TokenType::Device, "a", 200).unwrap());
    // The same jti under another type is another record.
    assert!(store.insert(150, TokenType::Sudo, "a", 200).unwrap());
    assert_eq!(
      store
        .insert_all(150, &[(TokenType::Device, "b", 300), (TokenType::Device, "b", 300)])
        .unwrap(),
      [true, false]
    );
    // Past its `until`, the record is dropped.
    let mut store = JtiStore::open(&path).unwrap();
    assert!(store.insert(201, TokenType::Device, "a", 300).unwrap());
    assert_eq!(store.entries.len(), 2);

    std::fs::write(&path, "{}").unwrap();
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(JtiStore::open(&path), Err(CliError::Input(_))));
    let _ = std::fs::remove_dir_all(&dir);
  }
}
