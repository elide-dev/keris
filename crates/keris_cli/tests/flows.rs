//! Exercise the public commands as a client, issuer and resource server.
#[cfg(test)]
mod tests {
  use assert_cmd::Command;
  use serde_json::{Value, json};
  use std::{
    fs,
    path::{Path, PathBuf},
  };

  struct Run(PathBuf);
  impl Run {
    fn new() -> Self {
      let path = std::env::temp_dir().join(format!("keris-flow-{}", getrandom::u64().unwrap()));
      fs::create_dir(&path).unwrap();
      Self(path)
    }
    fn command(&self, args: &[&str], input: &str) -> Command {
      let mut c = Command::cargo_bin("keris").unwrap();
      c.current_dir(&self.0).args(args).write_stdin(input);
      c
    }
    fn ok(&self, args: &[&str], input: &str) -> String {
      let o = self.command(args, input).assert().success().get_output().stdout.clone();
      String::from_utf8(o).unwrap().trim().to_owned()
    }
    fn json(&self, args: &[&str], input: &str) -> Value {
      serde_json::from_str(&self.ok(args, input)).unwrap()
    }
    fn write(&self, name: &str, text: &str) {
      fs::write(self.0.join(name), text).unwrap();
    }
    fn key(&self, role: &str, extra: &[&str]) {
      let mut args = vec!["keys", "create", "--role", role, "--out", role];
      args.extend_from_slice(extra);
      self.write(&format!("{role}.pub"), &self.ok(&args, ""));
    }
  }
  impl Drop for Run {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  #[test]
  fn enroll_exchange_sign_verify_and_refuse_replay() {
    let r = Run::new();
    for role in ["device", "sudo"] {
      r.key(role, &["--backend", "test"]);
    }
    r.key("issuer", &["--kid", "issuer-1"]);
    r.key("root-es384", &[]);
    r.key("root-ml-dsa-87", &[]);
    let ssh = std::process::Command::new("ssh-keygen")
      .current_dir(&r.0)
      .args(["-q", "-t", "ed25519", "-N", "", "-f", "ssh"])
      .status()
      .unwrap();
    assert!(ssh.success());
    let sub = "github:171284";
    let login = "sgammon";
    let aud = "https://auth.elide.cloud/enroll";
    let endpoint = "https://auth.elide.cloud/token";
    let issuer = "https://auth.elide.cloud";
    let resource = "https://admin.elide.cloud";
    let ssh_pub = fs::read_to_string(r.0.join(Path::new("ssh.pub"))).unwrap();
    r.write(
      "account",
      &json!({"sub":sub,"login":login,"keys":[ssh_pub.trim()]}).to_string(),
    );
    let e = r.json(
      &[
        "mint",
        "enroll",
        "--device-key",
        "test:device",
        "--sudo-key",
        "test:sudo",
        "--ssh-key",
        "ssh",
        "--platform",
        "macos",
        "--device-name",
        "Laptop",
        "--sub",
        sub,
        "--login",
        login,
        "--aud",
        aud,
      ],
      "",
    );
    r.write("proof", e["device_token"].as_str().unwrap());
    r.ok(
      &[
        "issue",
        "enroll",
        "--aud",
        aud,
        "--device-token",
        "proof",
        "--account",
        "account",
        "--pin",
        "pin",
        "--response",
        "response",
        "--jti-store",
        "jtis",
        "--epy",
      ],
      e["statement"].as_str().unwrap(),
    );
    let sudo = r.ok(
      &[
        "mint",
        "sudo",
        "--key",
        "test:sudo",
        "--exchange",
        "--sub",
        sub,
        "--aud",
        endpoint,
        "--scope",
        "admin:cache.purge",
        "--resource",
        resource,
      ],
      "",
    );
    let form = r.ok(&["mint", "exchange"], &sudo);
    r.write(
      "policy",
      r#"{"resource":"https://admin.elide.cloud","sub":"github:171284","resource_scopes":["admin:cache.purge"],"account_scopes":["admin:cache.purge"]}"#,
    );
    let exchange = [
      "issue",
      "exchange",
      "--pin",
      "pin",
      "--aud",
      endpoint,
      "--issuer",
      issuer,
      "--issuer-key",
      "issuer",
      "--policy",
      "policy",
      "--jti-store",
      "jtis",
    ];
    let response = r.json(&exchange, &form);
    r.command(&exchange, &form).assert().code(1);
    let token = response["access_token"].as_str().unwrap();
    let uri = "https://admin.elide.cloud/purge";
    let signed = r.json(
      &[
        "mint",
        "request",
        "--key",
        "test:device",
        "--method",
        "POST",
        "--uri",
        uri,
        "--header",
        "x-request-id: roundtrip",
      ],
      token,
    );
    r.ok(
      &[
        "issue",
        "key-set",
        "--signing",
        "issuer.pub",
        "--root-key",
        "root-es384",
        "--root-key",
        "root-ml-dsa-87",
        "--out",
        "set",
      ],
      "",
    );
    let signature = format!("Signature: {}", signed["signature"].as_str().unwrap());
    let input = format!("Signature-Input: {}", signed["signature_input"].as_str().unwrap());
    let verify = [
      "verify",
      "--aud",
      resource,
      "--issuer",
      issuer,
      "--pin",
      "pin",
      "--method",
      "POST",
      "--uri",
      uri,
      "--header",
      &signature,
      "--header",
      &input,
      "--header",
      "x-request-id: roundtrip",
      "--key-set",
      "set",
      "--root",
      "root-es384.pub",
      "--root",
      "root-ml-dsa-87.pub",
      "--jti-store",
      "jtis",
    ];
    assert!(signed["signature_input"].as_str().unwrap().contains("x-request-id"));
    let mut altered = verify;
    *altered.iter_mut().find(|v| **v == "x-request-id: roundtrip").unwrap() = "x-request-id: changed";
    r.command(&altered, token).assert().code(1);
    std::thread::scope(|scope| {
      let verify_once = || r.command(&verify, token).output().unwrap().status.code().unwrap();
      let first = scope.spawn(verify_once);
      let mut codes = [verify_once(), first.join().unwrap()];
      codes.sort();
      assert_eq!(codes, [0, 1]);
    });

    let renewal = r.json(
      &[
        "mint",
        "enroll",
        "--device-key",
        "test:device",
        "--sudo-key",
        "test:sudo",
        "--current-key",
        "test:device",
        "--sub",
        sub,
        "--login",
        login,
        "--platform",
        "macos",
        "--device-name",
        "Laptop",
        "--aud",
        aud,
      ],
      "",
    );
    r.write("proof", renewal["device_token"].as_str().unwrap());
    r.ok(
      &[
        "issue",
        "enroll",
        "--current",
        "pin",
        "--device-token",
        "proof",
        "--aud",
        aud,
        "--account",
        "account",
        "--pin",
        "renewed",
        "--response",
        "renewed-response",
        "--jti-store",
        "jtis",
      ],
      renewal["statement"].as_str().unwrap(),
    );
    let token = r.ok(
      &[
        "mint",
        "device",
        "--key",
        "test:device",
        "--sub",
        sub,
        "--aud",
        resource,
      ],
      "",
    );
    r.command(&["verify", "--pin", "pin", "--aud", resource], &token)
      .assert()
      .code(1);
    r.ok(
      &["verify", "--pin", "renewed", "--aud", resource, "--jti-store", "jtis"],
      &token,
    );
  }
  #[test]
  fn verify_specification_vectors() {
    let r = Run::new();
    let v: Value = serde_json::from_str(include_str!("../../../vectors/elide-cloud-token-vectors.json")).unwrap();
    let account = |key: &Value| {
      r.write(
        "account",
        &json!({"sub":"github:171284","login":"sgammon","keys":[key]}).to_string(),
      )
    };
    account(&v["ssh_public_key"]);
    let verify = |token: &Value, extra: &[&str]| {
      let time = token["payload"]["iat"].to_string();
      let mut args = vec![
        "verify",
        "--now",
        &time,
        "--aud",
        token["payload"]["aud"].as_str().unwrap(),
      ];
      args.extend_from_slice(extra);
      assert_eq!(r.json(&args, token["token"].as_str().unwrap())["valid"], true);
    };
    verify(&v["tier1_ssh_token"], &["--account", "account"]);
    let pop = &v["enrollment_pop_device_token"]["token"].as_str().unwrap();
    r.write("proof", pop);
    verify(
      &v["enrollment_statement"],
      &["--account", "account", "--device-token", "proof"],
    );
    r.ok(
      &[
        "issue",
        "enroll",
        "--aud",
        "https://auth.elide.cloud/enroll",
        "--now",
        "1797019740",
        "--account",
        "account",
        "--device-token",
        "proof",
        "--pin",
        "pin",
        "--response",
        "response",
        "--jti-store",
        "jtis",
      ],
      v["enrollment_statement"]["token"].as_str().unwrap(),
    );
    verify(&v["tier3_device_token"], &["--pin", "pin"]);
    let mtls = &v["mtls"];
    r.write(
      "cert",
      &format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
        mtls["certificate_der_base64"].as_str().unwrap()
      ),
    );
    verify(&mtls["bound_device_token"], &["--pin", "pin", "--client-cert", "cert"]);
    let sudo = &v["tier4_sudo_token"];
    r.write("body", v["tier4_request"]["body"].as_str().unwrap());
    verify(
      sudo,
      &[
        "--pin",
        "pin",
        "--method",
        "POST",
        "--uri",
        sudo["payload"]["htu"].as_str().unwrap(),
        "--body",
        "body",
        "--header",
        &format!(
          "Content-Digest: {}",
          v["tier4_request"]["content_digest"].as_str().unwrap()
        ),
      ],
    );
    let dpop = &v["tier2_dpop"];
    r.write("proof", dpop["proof"]["token"].as_str().unwrap());
    verify(
      &dpop["bound_ssh_token"],
      &[
        "--scheme",
        "DPoP",
        "--account",
        "account",
        "--dpop",
        "proof",
        "--method",
        "GET",
        "--uri",
        dpop["proof"]["payload"]["htu"].as_str().unwrap(),
      ],
    );
    for token in v["ssh_key_types"]
      .as_object()
      .unwrap()
      .values()
      .filter(|v| v.get("token").is_some())
    {
      account(&token["public_key"]);
      verify(token, &["--account", "account"]);
    }
    let exchange = &v["token_exchange"];
    let request = &exchange["request"];
    let roots = &v["server_key_set"];
    r.write("set", roots["signed_key_set"].as_str().unwrap());
    for root in ["es384", "ml_dsa_87"] {
      r.write(root, &roots["root_keys"][root].to_string());
    }
    r.write("body", request["body"].as_str().unwrap());
    verify(
      &exchange["access_token"],
      &[
        "--issuer",
        "https://auth.elide.cloud",
        "--pin",
        "pin",
        "--key-set",
        "set",
        "--root",
        "es384",
        "--root",
        "ml_dsa_87",
        "--method",
        request["method"].as_str().unwrap(),
        "--uri",
        request["target_uri"].as_str().unwrap(),
        "--body",
        "body",
        "--header",
        &format!("Content-Digest: {}", request["content_digest"].as_str().unwrap()),
        "--header",
        &format!("Signature: {}", request["signature"].as_str().unwrap()),
        "--header",
        &format!("Signature-Input: {}", request["signature_input"].as_str().unwrap()),
      ],
    );
  }
}
