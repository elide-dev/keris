//! SSH signing through `ssh-keygen -Y sign`, so that keris never reads an SSH private key: the
//! key stays with ssh-keygen, or with ssh-agent when the path names a public key the agent holds.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64ct::{Base64, Encoding as _};
use keris_core::SshPublicKey;
use keris_minter::UnsignedSshToken;

use crate::error::{CliError, CliResult};
use crate::files;

/// The public key file for `key`: `key` itself when it ends in `.pub`, otherwise `key.pub`.
fn public_key_path(key: &Path) -> PathBuf {
  if key.extension().is_some_and(|extension| extension == "pub") {
    key.to_path_buf()
  } else {
    let mut path = key.as_os_str().to_os_string();
    path.push(".pub");
    PathBuf::from(path)
  }
}

/// The public half of the SSH key `key` names, read from its `.pub` file.
pub(crate) fn public_key(key: &Path) -> CliResult<SshPublicKey> {
  let path = public_key_path(key);
  let line = files::read_text(&path)?;
  line
    .parse()
    .map_err(|error| CliError::input(&path.display().to_string(), error))
}

/// Signs `unsigned` with `ssh-keygen -Y sign` in its namespace, and finishes the token.
pub(crate) fn sign(ssh_keygen: &str, key: &Path, unsigned: UnsignedSshToken) -> CliResult<String> {
  let namespace = unsigned.namespace().as_str();
  // With no file to sign, ssh-keygen signs standard input and writes the armored signature to
  // standard output.
  let mut child = Command::new(ssh_keygen)
    .args(["-q", "-Y", "sign", "-n", namespace, "-f"])
    .arg(key)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit())
    .spawn()
    .map_err(|error| CliError::input(&format!("cannot run {ssh_keygen}"), error))?;
  let written = child
    .stdin
    .take()
    .ok_or_else(|| CliError::Input(format!("{ssh_keygen}: no standard input")))
    .and_then(|mut stdin| {
      stdin
        .write_all(unsigned.signing_input())
        .map_err(|error| CliError::input(ssh_keygen, error))
    });
  let output = child
    .wait_with_output()
    .map_err(|error| CliError::input(ssh_keygen, error))?;
  written?;
  if !output.status.success() {
    return Err(CliError::Input(format!(
      "{ssh_keygen} -Y sign failed: {}",
      output.status
    )));
  }
  let armored = String::from_utf8(output.stdout).map_err(|error| CliError::input(ssh_keygen, error))?;
  let sshsig = dearmor(&armored)?;
  unsigned
    .finish_sshsig(&sshsig)
    .map_err(|error| CliError::Input(format!("{ssh_keygen} produced an unusable signature: {error}")))
}

/// The binary SSHSIG inside `-----BEGIN SSH SIGNATURE-----` armor.
fn dearmor(armored: &str) -> CliResult<Vec<u8>> {
  let bad = || CliError::Input("ssh-keygen output is not an armored SSH signature".to_owned());
  let body = armored
    .split_once("-----BEGIN SSH SIGNATURE-----")
    .and_then(|(_, rest)| rest.split_once("-----END SSH SIGNATURE-----"))
    .map(|(body, _)| body)
    .ok_or_else(bad)?;
  let joined: String = body.split_ascii_whitespace().collect();
  Base64::decode_vec(&joined).map_err(|_| bad())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn public_key_path_adds_pub_once() {
    assert_eq!(public_key_path(Path::new("id_ed25519")), Path::new("id_ed25519.pub"));
    assert_eq!(
      public_key_path(Path::new("id_ed25519.pub")),
      Path::new("id_ed25519.pub")
    );
  }

  #[test]
  fn dearmor_takes_the_body() {
    let armored = "-----BEGIN SSH SIGNATURE-----\nU1NI\nU0lH\n-----END SSH SIGNATURE-----\n";
    assert_eq!(dearmor(armored).unwrap(), b"SSHSIG");
    assert!(dearmor("SSHSIG").is_err());
    assert!(dearmor("-----BEGIN SSH SIGNATURE-----\n!!\n-----END SSH SIGNATURE-----").is_err());
  }
}
