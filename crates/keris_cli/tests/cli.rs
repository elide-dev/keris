//! End-to-end tests of the `keris` binary.
#![allow(clippy::unwrap_used)]

use assert_cmd::Command;

fn keris() -> Command {
  Command::cargo_bin("keris").unwrap()
}

#[test]
fn version_prints_the_package_version() {
  let output = keris().arg("--version").assert().success().get_output().stdout.clone();
  assert!(String::from_utf8(output).unwrap().contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn help_lists_every_subcommand() {
  let output = keris().arg("--help").assert().success().get_output().stdout.clone();
  let help = String::from_utf8(output).unwrap();
  assert!(help.contains("verify"), "{help}");
  assert!(help.contains("mint"), "{help}");
  assert!(help.contains("issue"), "{help}");
}

#[test]
fn no_arguments_is_a_usage_error() {
  keris().assert().code(2);
}

#[test]
fn verify_refuses_malformed_input() {
  keris()
    .args(["verify", "--aud", "https://example.com"])
    .write_stdin("a.b.c")
    .assert()
    .code(1);
}
#[test]
fn issue_and_mint_require_a_subcommand() {
  for cmd in ["issue", "mint", "keys"] {
    keris().arg(cmd).assert().code(2);
  }
}

#[test]
fn key_set_accepts_hyphen_prefixed_signature_values() {
  // Both are base64url values. The incomplete key set reaches validation (exit 1).
  keris()
    .args(["issue", "key-set", "--signature", "-AAA", "--signature", "--AA"])
    .assert()
    .code(1);
}
