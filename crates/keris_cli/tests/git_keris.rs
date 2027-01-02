//! Exercise the real Git extension with a disposable global config and helper.
#![cfg(all(unix, not(miri)))]
#[cfg(test)]
mod tests {

  use std::fs;
  use std::os::unix::fs::PermissionsExt;
  use std::process::Command;

  #[test]
  fn renewal_uses_only_the_configured_identity_and_sibling_helper() {
    let dir = std::env::temp_dir().join(format!("keris-git-{}", getrandom::u64().unwrap()));
    fs::create_dir(&dir).unwrap();
    let bin = dir.join("git-keris");
    fs::copy(env!("CARGO_BIN_EXE_git-keris"), &bin).unwrap();
    let config = dir.join("gitconfig");
    let run = |args: &[&str]| {
      Command::new(&bin)
        .current_dir(&dir)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", &config)
        .env("ELIDE_CLOUD_ACCESS_TOKEN", "fixture")
        .output()
        .unwrap()
    };
    assert!(run(&["-h"]).status.success());
    assert_eq!(run(&["renew", "--tenant", "-bad"]).status.code(), Some(2));
    assert_eq!(run(&["renew"]).status.code(), Some(1));
    fs::write(&config, "[keris]\n githubUser = dev-01\n").unwrap();
    assert_eq!(run(&["renew"]).status.code(), Some(1));
    let helper = dir.join("keris-ssh-renew");
    fs::write(
      &helper,
      r#"#!/bin/sh
test -z "${ELIDE_CLOUD_ACCESS_TOKEN+x}" || exit 1
echo "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(run(&["renew"]).stdout, b"--device dev-01 elide-dev\n");
    assert_eq!(run(&["renew", "--tenant", "other"]).stdout, b"--device dev-01 other\n");
    fs::remove_dir_all(dir).unwrap();
  }
}
