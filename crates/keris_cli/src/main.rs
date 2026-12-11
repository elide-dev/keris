//! The `keris` command: mint, verify and issue Elide Cloud tokens.

use std::io::{self, Read, Write};
use std::process::ExitCode;

use usage_rs::{Args, Cli, Subcommands};

/// Mint, verify and issue Elide Cloud tokens.
#[derive(Cli, Debug)]
#[usage(bin = "keris", version = env!("CARGO_PKG_VERSION"), arg_required_else_help)]
struct Keris {
  #[usage(subcommand)]
  command: Command,
}

#[derive(Subcommands, Debug)]
enum Command {
  Verify(Verify),
  Mint(Mint),
  Issue(Issue),
}

/// Verify a token
#[derive(Args, Debug)]
struct Verify {
  /// The token to verify; read from standard input when omitted, which keeps it out of
  /// shell history and process listings
  token: Option<String>,
}

/// Mint a token
#[derive(Args, Debug)]
struct Mint {}

/// Carry out the server side of a request: accept an enrollment statement, or exchange a
/// sudo token for an access token
#[derive(Args, Debug)]
struct Issue {
  /// The enrollment statement or sudo token; read from standard input when omitted
  token: Option<String>,
}

fn main() -> ExitCode {
  // Prints help, the version or a usage error itself, and exits with the matching status.
  let cli = Keris::parse();
  let result = match cli.command {
    Command::Verify(verify) => run_verify(verify),
    Command::Mint(Mint {}) => Err("mint is not implemented yet".to_owned()),
    Command::Issue(issue) => run_issue(issue),
  };
  match result {
    Ok(()) => ExitCode::SUCCESS,
    Err(message) => {
      // Nothing useful can be done if standard error is closed.
      let _ = writeln!(io::stderr(), "keris: {message}");
      ExitCode::FAILURE
    }
  }
}

fn run_verify(verify: Verify) -> Result<(), String> {
  let token = token_or_stdin(verify.token)?;
  keris_verifier::frame(token.trim_ascii()).map_err(|error| error.to_string())?;
  // Framing passed, but that proves nothing about who signed the token.
  Err("well-framed, but signature verification is not implemented yet".to_owned())
}

fn run_issue(issue: Issue) -> Result<(), String> {
  let token = token_or_stdin(issue.token)?;
  keris_issuer::Compact::split(token.trim_ascii()).map_err(|error| error.to_string())?;
  Err("well-framed, but issuance is not implemented yet".to_owned())
}

/// Tokens are read from standard input by default, which keeps them out of shell history and
/// process listings.
fn token_or_stdin(token: Option<String>) -> Result<String, String> {
  match token {
    Some(token) => Ok(token),
    None => {
      let mut input = String::new();
      io::stdin()
        .read_to_string(&mut input)
        .map_err(|error| format!("cannot read standard input: {error}"))?;
      Ok(input)
    }
  }
}
