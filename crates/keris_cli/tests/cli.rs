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
fn verify_rejects_a_badly_framed_token() {
  let output = keris()
    .args(["verify", "not-a-token"])
    .assert()
    .code(1)
    .get_output()
    .stderr
    .clone();
  assert!(String::from_utf8(output).unwrap().contains("three segments"));
}

#[test]
fn verify_reads_standard_input_and_never_reports_success_yet() {
  let output = keris()
    .arg("verify")
    .write_stdin("a.b.c\n")
    .assert()
    .code(1)
    .get_output()
    .stderr
    .clone();
  assert!(String::from_utf8(output).unwrap().contains("not implemented"));
}

#[test]
fn mint_is_not_implemented() {
  keris().arg("mint").assert().code(1);
}

#[test]
fn issue_rejects_bad_framing_and_never_reports_success_yet() {
  let output = keris()
    .args(["issue", "a.b"])
    .assert()
    .code(1)
    .get_output()
    .stderr
    .clone();
  assert!(String::from_utf8(output).unwrap().contains("three segments"));
  let output = keris()
    .arg("issue")
    .write_stdin("a.b.c")
    .assert()
    .code(1)
    .get_output()
    .stderr
    .clone();
  assert!(String::from_utf8(output).unwrap().contains("not implemented"));
}
