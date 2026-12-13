//! Reading inputs and writing outputs: tokens from an argument or standard input, files that hold
//! secrets (created owner-only and refused when others can read them), and atomic writes.
//!
//! On Unix a secret file is created with mode `0600` and refused when its mode grants any access
//! to the group or others. Windows has no mode bits: there a secret file is created in the
//! directory the caller names and inherits that directory's access control list, which under the
//! user's profile grants access to the user, administrators and SYSTEM only. Nothing is checked
//! when such a file is read on Windows.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::error::{CliError, CliResult};

/// The largest input file or standard input accepted: an enrollment statement is at most 24 KB
/// and a signed key set at most 64 KB, so 1 MiB is generous.
const MAX_INPUT_BYTES: u64 = 1024 * 1024;

/// A token or body given as an argument, or read from standard input when it is not, which keeps
/// it out of shell history and process listings. Surrounding whitespace is removed.
pub(crate) fn arg_or_stdin(value: Option<String>, what: &str) -> CliResult<String> {
  let text = match value {
    Some(value) => value,
    None => {
      let mut input = String::new();
      io::stdin()
        .take(MAX_INPUT_BYTES + 1)
        .read_to_string(&mut input)
        .map_err(|error| CliError::input(&format!("{what} on standard input"), error))?;
      if input.len() as u64 > MAX_INPUT_BYTES {
        return Err(CliError::Input(format!("{what}: input too large")));
      }
      input
    }
  };
  let text = text.trim_ascii();
  if text.is_empty() {
    return Err(CliError::Input(format!("{what}: empty")));
  }
  Ok(text.to_owned())
}

/// A file's bytes.
pub(crate) fn read_bytes(path: &Path) -> CliResult<Vec<u8>> {
  let file = fs::File::open(path).map_err(|error| CliError::input(&path.display().to_string(), error))?;
  let mut bytes = Vec::new();
  file
    .take(MAX_INPUT_BYTES + 1)
    .read_to_end(&mut bytes)
    .map_err(|error| CliError::input(&path.display().to_string(), error))?;
  if bytes.len() as u64 > MAX_INPUT_BYTES {
    return Err(CliError::Input(format!("{}: input too large", path.display())));
  }
  Ok(bytes)
}

/// A file's text, without surrounding whitespace.
pub(crate) fn read_text(path: &Path) -> CliResult<String> {
  let bytes = read_bytes(path)?;
  let text = String::from_utf8(bytes).map_err(|error| CliError::input(&path.display().to_string(), error))?;
  Ok(text.trim_ascii().to_owned())
}

/// A file's JSON.
pub(crate) fn read_json(path: &Path) -> CliResult<serde_json::Value> {
  let bytes = read_bytes(path)?;
  serde_json::from_slice(&bytes).map_err(|error| CliError::input(&path.display().to_string(), error))
}

/// A file that holds a secret, refused when anyone but its owner may read it (Unix).
pub(crate) fn read_secret_json(path: &Path) -> CliResult<serde_json::Value> {
  check_owner_only(path)?;
  read_json(path)
}

#[cfg(unix)]
fn check_owner_only(path: &Path) -> CliResult {
  use std::os::unix::fs::PermissionsExt;
  let metadata = fs::metadata(path).map_err(|error| CliError::input(&path.display().to_string(), error))?;
  if metadata.permissions().mode() & 0o077 != 0 {
    return Err(CliError::Input(format!(
      "{}: holds a secret but the group or others may access it; run `chmod 600` on it",
      path.display()
    )));
  }
  Ok(())
}

#[cfg(not(unix))]
#[expect(clippy::unnecessary_wraps, reason = "the Unix version can fail")]
fn check_owner_only(_path: &Path) -> CliResult {
  Ok(())
}

/// Who may read a file written by [`write_atomic`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
  /// Anyone the directory lets in: public keys, pin records, published documents.
  Public,
  /// The owner only: secrets, and the replay record.
  OwnerOnly,
}

/// Writes `contents` to `path` through a temporary file in the same directory, renamed over it,
/// so a reader sees the old file or the new one and never part of either. With
/// `create_new`, an existing `path` is an error and is left alone.
pub(crate) fn write_atomic(path: &Path, contents: &[u8], access: Access, create_new: bool) -> CliResult {
  let shown = path.display().to_string();
  if create_new && path.exists() {
    return Err(CliError::Input(format!("{shown}: already exists")));
  }
  let temporary = temporary_path(path)?;
  let result = write_new(&temporary, contents, access).and_then(|()| {
    if create_new {
      // Hard-link then remove: fails if `path` appeared meanwhile, where a rename would replace it.
      fs::hard_link(&temporary, path).and_then(|()| fs::remove_file(&temporary))
    } else {
      fs::rename(&temporary, path)
    }
  });
  result.map_err(|error| {
    // The temporary file may be left over; it holds nothing the target would not have.
    let _ = fs::remove_file(&temporary);
    CliError::input(&shown, error)
  })
}

/// Locks a stable sidecar since atomic replacement changes the data file's inode.
pub(crate) fn lock(path: &Path) -> CliResult<fs::File> {
  let mut name = path.as_os_str().to_owned();
  name.push(".lock");
  let file = fs::OpenOptions::new()
    .read(true)
    .write(true)
    .create(true)
    .truncate(false)
    .open(name)
    .map_err(|e| CliError::input("lock file", e))?;
  file.lock().map_err(|e| CliError::input("lock file", e))?;
  Ok(file)
}

fn temporary_path(path: &Path) -> CliResult<PathBuf> {
  let name = path
    .file_name()
    .ok_or_else(|| CliError::Input(format!("{}: not a file name", path.display())))?;
  let mut nonce = [0u8; 8];
  getrandom::fill(&mut nonce).map_err(|error| CliError::input("operating system randomness", error))?;
  let suffix: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
  let mut temporary = name.to_os_string();
  temporary.push(format!(".{suffix}.tmp"));
  Ok(path.with_file_name(temporary))
}

fn write_new(path: &Path, contents: &[u8], access: Access) -> io::Result<()> {
  let mut options = fs::OpenOptions::new();
  options.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(match access {
      Access::Public => 0o644,
      Access::OwnerOnly => 0o600,
    });
  }
  #[cfg(not(unix))]
  let _ = access;
  let mut file = options.open(path)?;
  file.write_all(contents)?;
  file.sync_all()
}

/// Writes JSON and a newline to standard output.
pub(crate) fn print_json(value: &serde_json::Value) -> CliResult {
  print_text(&value.to_string())
}

/// Writes a line to standard output.
pub(crate) fn print_text(text: &str) -> CliResult {
  let mut stdout = io::stdout().lock();
  writeln!(stdout, "{text}")
    .and_then(|()| stdout.flush())
    .map_err(|error| CliError::input("standard output", error))
}

/// Writes a line to standard error; nothing useful can be done if it is closed.
pub(crate) fn warn(text: &str) {
  let _ = writeln!(io::stderr(), "keris: {text}");
}

/// Fresh bytes from the operating system's CSPRNG.
pub(crate) fn random<const N: usize>() -> CliResult<[u8; N]> {
  let mut bytes = [0u8; N];
  getrandom::fill(&mut bytes).map_err(|error| CliError::input("operating system randomness", error))?;
  Ok(bytes)
}

#[cfg(test)]
mod tests {
  use super::*;

  fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("keris-files-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
  }

  #[test]
  #[cfg_attr(miri, ignore = "touches the file system, which Miri isolates")]
  fn writes_atomically_and_refuses_to_overwrite_when_asked() {
    let dir = scratch("atomic");
    let path = dir.join("a.json");
    write_atomic(&path, b"one", Access::Public, true).unwrap();
    assert!(write_atomic(&path, b"two", Access::Public, true).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"one");
    write_atomic(&path, b"three", Access::OwnerOnly, false).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"three");
    // Nothing temporary is left behind.
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    let _ = fs::remove_dir_all(&dir);
  }

  #[cfg(unix)]
  #[test]
  #[cfg_attr(miri, ignore = "touches the file system, which Miri isolates")]
  fn secrets_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("secret");
    let path = dir.join("key.json");
    write_atomic(&path, b"{}", Access::OwnerOnly, true).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(read_secret_json(&path).is_ok());
    for mode in [0o640, 0o604, 0o660] {
      fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
      assert!(matches!(read_secret_json(&path), Err(CliError::Input(_))), "{mode:o}");
    }
    let public = dir.join("public.json");
    write_atomic(&public, b"{}", Access::Public, true).unwrap();
    assert_eq!(fs::metadata(&public).unwrap().permissions().mode() & 0o777, 0o644);
    let _ = fs::remove_dir_all(&dir);
  }
}
