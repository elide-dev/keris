//! Git integration for interactive Engineering SSH certificate renewal.

use std::env;
use std::io::{self, Write};
use std::process::{Command, ExitCode};

const USAGE: &str = "Usage: git keris renew\nConfigure once with git config --global keris.githubUser USERNAME";

fn renew() -> io::Result<()> {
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
  command.args(["--delegate", user]);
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
  let arg = args.next();
  if args.next().is_none() {
    if arg.as_deref() == Some("renew".as_ref()) {
      if let Err(error) = renew() {
        let _ = writeln!(io::stderr(), "git keris: {error}");
        return ExitCode::FAILURE;
      }
      return ExitCode::SUCCESS;
    }
    if arg.as_deref() == Some("-h".as_ref()) {
      let _ = writeln!(io::stdout(), "{USAGE}");
      return ExitCode::SUCCESS;
    }
  }
  let _ = writeln!(io::stderr(), "{USAGE}");
  ExitCode::from(2)
}

#[test]
fn delegate_is_a_github_login() {
  assert!(valid_login("dev-01"));
  for invalid in ["", "--help", "a--b", "a b", "a\nb", "name@", &"a".repeat(40)] {
    assert!(!valid_login(invalid));
  }
}
