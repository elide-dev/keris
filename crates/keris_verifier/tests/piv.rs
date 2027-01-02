//! Cross-crate PIV proof checks using a deterministic software fixture only.
#![cfg(all(feature = "es384", not(miri)))]
#[cfg(test)]
mod tests {
  use keris_core::{
    Curve, EcPublicJwk,
    piv::{Action, Challenge, parse_field},
  };
  use keris_minter::{PivSigner, SignerError, piv_field};
  use keris_verifier::{
    VerifyError,
    piv::{Pin, verify},
  };
  use p384::ecdsa::{Signature, SigningKey, signature::Signer as _};
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const CHALLENGE: Challenge = Challenge {
    nonce: [7; 32],
    issued_at: 100,
  };

  struct Fixture(u8);
  impl PivSigner for Fixture {
    fn public_jwk(&self) -> EcPublicJwk {
      if self.0 == 0 {
        return EcPublicJwk::new(Curve::P256, &[1; 32], &[2; 32]).unwrap();
      }
      let key = SigningKey::from_slice(&[self.0; 48]).unwrap();
      let point = key.verifying_key().to_sec1_point(false);
      EcPublicJwk::new(Curve::P384, point.x().unwrap(), point.y().unwrap()).unwrap()
    }
    fn sign_es384(&self, input: &[u8]) -> Result<[u8; 96], SignerError> {
      let key = SigningKey::from_slice(&[self.0; 48]).unwrap();
      let signature: Signature = key.sign(input);
      Ok(signature.to_bytes().into())
    }
  }

  fn actions() -> [Action; 4] {
    [
      Action::enroll("statement", "device", b"csr"),
      Action::renew("statement", "device", b"csr"),
      Action::sudo("sudo", b"leaf"),
      Action::access("access", b"request", b"leaf"),
    ]
  }

  #[test]
  fn ceremonies_are_distinct_and_single_use() {
    let pin = Pin {
      key: &Fixture(1).public_jwk(),
      device: &Fixture(0).public_jwk(),
      sudo: &Fixture(2).public_jwk(),
      revoked: false,
      expires_at: 200,
    };
    for action in actions() {
      let field = piv_field(&action, CHALLENGE, &Fixture(1)).unwrap();
      assert_eq!(field.len(), 175);
      let fields = &[field.as_str()];
      for other in actions() {
        if other != action {
          assert_eq!(
            verify(fields, &other, CHALLENGE, &pin, 100, |_| panic!()),
            Err(VerifyError::Signature)
          );
        }
      }
      let mut outstanding = Some(CHALLENGE.nonce);
      let mut attempt = || {
        verify(fields, &action, CHALLENGE, &pin, 159, |nonce| {
          outstanding.take().as_ref() == Some(nonce)
        })
      };
      assert_eq!(attempt(), Ok(()));
      assert_eq!(attempt(), Err(VerifyError::Replay));
    }
  }

  #[test]
  fn exact_inputs_and_active_independent_pin_required() {
    let key = Fixture(1).public_jwk();
    let other = Fixture(2).public_jwk();
    let pin = Pin {
      key: &key,
      device: &Fixture(0).public_jwk(),
      sudo: &other,
      revoked: false,
      expires_at: 200,
    };
    let action = Action::access("access", b"request", b"leaf");
    let value = piv_field(&action, CHALLENGE, &Fixture(1)).unwrap();
    let check = |a: &Action, c: Challenge, p: &Pin<'_>, t| verify(&[&value], a, c, p, t, |_| panic!());
    for invalid in [
      Action::access("other", b"request", b"leaf"),
      Action::access("access", b"changed", b"leaf"),
      Action::access("access", b"request", b"other"),
    ] {
      assert_eq!(check(&invalid, CHALLENGE, &pin, 101), Err(VerifyError::Signature));
    }
    assert_eq!(
      check(
        &action,
        Challenge {
          nonce: [8; 32],
          ..CHALLENGE
        },
        &pin,
        101
      ),
      Err(VerifyError::Binding)
    );
    assert_eq!(
      check(
        &action,
        Challenge {
          issued_at: 101,
          ..CHALLENGE
        },
        &pin,
        101
      ),
      Err(VerifyError::Signature)
    );
    for now in [99, 160] {
      assert_eq!(check(&action, CHALLENGE, &pin, now), Err(VerifyError::Time));
    }
    for bad in [
      Pin { revoked: true, ..pin },
      Pin { expires_at: 101, ..pin },
      Pin { device: &key, ..pin },
      Pin { sudo: &key, ..pin },
    ] {
      assert_eq!(check(&action, CHALLENGE, &bad, 101), Err(VerifyError::UnknownKey));
    }
    let wrong = Pin {
      key: &Fixture(3).public_jwk(),
      ..pin
    };
    assert_eq!(check(&action, CHALLENGE, &wrong, 101), Err(VerifyError::Signature));
    assert!(piv_field(&action, CHALLENGE, &Fixture(0)).is_err());
    for fields in [vec![], vec![value.as_str(), value.as_str()], vec!["bad"]] {
      assert_eq!(
        verify(&fields, &action, CHALLENGE, &pin, 101, |_| panic!()),
        Err(VerifyError::Malformed)
      );
    }
    assert!(parse_field(&[&value.replace("v1.", "v2.")]).is_none());
    assert!(parse_field(&[&value.replace("v1.", "v1=")]).is_none());
    assert!(parse_field(&[&value.replace("v1.B", "v1.!")]).is_none());
  }

  #[test]
  fn cross_language_vectors() {
    use keris_core::base64url;
    let vectors: serde_json::Value =
      serde_json::from_str(include_str!("../../../vectors/enterprise-piv.json")).unwrap();
    let key = EcPublicJwk::from_json(vectors["jwk"].to_string().as_bytes()).unwrap();
    let challenge = Challenge {
      nonce: base64url::decode(vectors["nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap(),
      issued_at: vectors["issued_at"].as_u64().unwrap(),
    };
    let pin = Pin {
      key: &key,
      device: &Fixture(0).public_jwk(),
      sudo: &Fixture(2).public_jwk(),
      revoked: false,
      expires_at: u64::MAX,
    };
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), actions().len());
    for (action, case) in actions().iter().zip(cases) {
      assert_eq!(
        base64url::encode(&action.signing_input(challenge, &key)),
        case["signing_input"]
      );
      assert_eq!(
        verify(
          &[case["field"].as_str().unwrap()],
          action,
          challenge,
          &pin,
          challenge.issued_at,
          |_| true
        ),
        Ok(())
      );
    }
  }
}
