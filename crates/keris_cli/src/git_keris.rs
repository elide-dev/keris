//! Git integration for interactive Engineering SSH certificate renewal.

use std::env;
use std::io::{self, Write};
use std::process::{Command, ExitCode};

const USAGE: &str =
  "Usage: git keris renew [--tenant GITHUB_ORG]\nConfigure once with git config --global keris.githubUser USERNAME";

fn renew(tenant: &str) -> io::Result<()> {
  // Repository configuration must never select a delegate or a signing helper.
  let output = Command::new("git")
    .args(["config", "--global", "--get", "keris.githubUser"])
    .output()?;
  let user = String::from_utf8_lossy(&output.stdout);
  let user = user.trim();
  if !output.status.success() || !valid_login(user) {
    return Err(io::Error::other(USAGE));
  }
  let helper = env::current_exe()?.with_file_name(format!("keris-ssh-renew{}", env::consts::EXE_SUFFIX));
  let mut command = Command::new(&helper);
  command
    .env_remove("ELIDE_CLOUD_ACCESS_TOKEN")
    .args(["--device", user, tenant]);
  #[cfg(unix)]
  {
    use std::os::unix::process::CommandExt;
    Err(io::Error::new(
      command.exec().kind(),
      format!(
        "cannot launch {}. Install the Engineering renewal helper alongside git-keris",
        helper.display()
      ),
    ))
  }
  #[cfg(not(unix))]
  {
    std::process::exit(command.status()?.code().unwrap_or(1))
  }
}

fn valid_login(user: &str) -> bool {
  (1..=39).contains(&user.len())
    && !user.starts_with('-')
    && !user.ends_with('-')
    && !user.contains("--")
    && user.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn main() -> ExitCode {
  let mut args = env::args_os().skip(1);
  let action = args.next();
  let option = args.next();
  let value = args.next();
  let tenant = match (
    action.as_deref().and_then(|v| v.to_str()),
    option.as_deref(),
    value.as_deref(),
    args.next(),
  ) {
    (Some("renew"), None, None, None) => "elide-dev",
    (Some("renew"), Some(flag), Some(name), None) if flag == "--tenant" && name.to_str().is_some_and(valid_login) => {
      name.to_str().unwrap_or_default()
    }
    (Some("-h"), None, None, None) => {
      let _ = writeln!(io::stdout(), "{USAGE}");
      return ExitCode::SUCCESS;
    }
    _ => {
      let _ = writeln!(io::stderr(), "{USAGE}");
      return ExitCode::from(2);
    }
  };
  if let Err(error) = renew(tenant) {
    let _ = writeln!(io::stderr(), "git keris: {error}");
    return ExitCode::FAILURE;
  }
  ExitCode::SUCCESS
}

#[test]
fn delegate_is_a_github_login() {
  assert!(valid_login("dev-01"));
  for invalid in ["", "--help", "a--b", "a b", "a\nb", "name@", &"a".repeat(40)] {
    assert!(!valid_login(invalid));
  }
}
