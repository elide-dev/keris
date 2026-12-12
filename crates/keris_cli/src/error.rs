//! What can go wrong, and the exit status each kind maps to.

use std::fmt;
use std::process::ExitCode;

/// A failed command. Each kind has its own exit status, so a script can tell a refused token from
/// a mistyped command line or a missing file.
#[derive(Debug)]
pub(crate) enum CliError {
  /// The token or request was checked and refused (exit 1). The message names the check that
  /// failed: an operator tool may say which, where a server may not.
  Rejected(String),
  /// The command line asks for something this build cannot do, or that does not fit together
  /// (exit 2, the status of a usage error).
  Usage(String),
  /// A file or standard input could not be read or written, or does not hold what it should
  /// (exit 3).
  Input(String),
}

impl CliError {
  /// The process exit status for this error.
  pub(crate) fn exit_code(&self) -> ExitCode {
    match self {
      Self::Rejected(_) => ExitCode::from(1),
      Self::Usage(_) => ExitCode::from(2),
      Self::Input(_) => ExitCode::from(3),
    }
  }

  /// A refusal named after the library error that caused it, such as `rejected: Audience`.
  pub(crate) fn rejected(error: impl fmt::Debug) -> Self {
    Self::Rejected(format!("rejected: {error:?}"))
  }

  /// A malformed input, with what was being read.
  pub(crate) fn input(what: &str, error: impl fmt::Display) -> Self {
    Self::Input(format!("{what}: {error}"))
  }
}

impl fmt::Display for CliError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Rejected(message) | Self::Usage(message) | Self::Input(message) => f.write_str(message),
    }
  }
}

/// The result of a command.
pub(crate) type CliResult<T = ()> = Result<T, CliError>;

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn each_kind_has_its_status() {
    assert_eq!(CliError::Rejected(String::new()).exit_code(), ExitCode::from(1));
    assert_eq!(CliError::Usage(String::new()).exit_code(), ExitCode::from(2));
    assert_eq!(CliError::Input(String::new()).exit_code(), ExitCode::from(3));
    assert_eq!(CliError::rejected("Audience").to_string(), "rejected: \"Audience\"");
  }
}
