//! The client's HTTP message signature on a request made with an access token (section "Using
//! the access token"; RFC 9421).

use keris_core::{
  Algorithm, CompositeKeyId, CompositeSignature, HTTPSIG_CONTEXT, HttpMessage, KeyRole, SIGNATURE_TAG, SignatureParams,
  signature_base, signature_field, signature_input_field,
};

use crate::{CompositeSigner, MintError};

/// The label this builder gives the signature unless told otherwise, as in the specification's
/// example.
pub const DEFAULT_SIGNATURE_LABEL: &str = "sig1";

/// Builds the signature a request made with an access token carries: covering `@method`,
/// `@target-uri`, `authorization` and, when the request has a `Content-Digest` field,
/// `content-digest`, with the parameters `created`, `keyid`, `tag` and, when the server demanded
/// one, `nonce`. `alg` is never written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestSignatureBuilder {
  label: String,
  created: u64,
  nonce: Option<String>,
  headers: Vec<String>,
}

impl RequestSignatureBuilder {
  /// A signature created at `created`, in seconds since the epoch.
  #[must_use]
  pub fn new(created: u64) -> Self {
    Self {
      label: DEFAULT_SIGNATURE_LABEL.to_owned(),
      created,
      nonce: None,
      headers: Vec::new(),
    }
  }

  /// The signature label, a Structured Fields key such as `sig1`.
  #[must_use]
  pub fn label(mut self, label: &str) -> Self {
    label.clone_into(&mut self.label);
    self
  }

  /// Also cover this request header. Field names are case-insensitive.
  #[must_use]
  pub fn cover_header(mut self, name: &str) -> Self {
    self.headers.push(name.to_ascii_lowercase());
    self
  }

  /// The nonce a server demanded in `Accept-Signature`.
  #[must_use]
  pub fn nonce(mut self, nonce: &str) -> Self {
    self.nonce = Some(nonce.to_owned());
    self
  }

  /// The signature base for `request`, to be signed by the device key `kid` with `alg`.
  /// `request.headers` must already hold the `Authorization` field and, with a body, the
  /// `Content-Digest` field.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::KeyRole`] when `kid` is not a device key ID or `alg` is not a
  /// composite, and [`MintError::HttpSignature`] when the request lacks `Authorization`, has a
  /// component value that is not printable ASCII, or the label or nonce cannot be serialized.
  pub fn build(
    self,
    kid: &CompositeKeyId,
    alg: Algorithm,
    request: &HttpMessage<'_>,
  ) -> Result<UnsignedRequestSignature, MintError> {
    if kid.role() != KeyRole::Device || !alg.is_composite() {
      return Err(MintError::KeyRole);
    }
    let has_digest = request
      .headers
      .iter()
      .any(|(name, _)| name.eq_ignore_ascii_case("content-digest"));
    let mut components = vec!["@method", "@target-uri", "authorization"];
    if has_digest {
      components.push("content-digest");
    }
    for header in &self.headers {
      if !components.contains(&header.as_str()) {
        components.push(header.as_str());
      }
    }
    let created = i64::try_from(self.created).map_err(|_| MintError::HttpSignature)?;
    let mut params = SignatureParams::new(components)
      .integer("created", created)
      .string("keyid", &kid.to_string())
      .string("tag", SIGNATURE_TAG);
    if let Some(nonce) = &self.nonce {
      params = params.string("nonce", nonce);
    }
    let base = signature_base(request, &params).map_err(|_| MintError::HttpSignature)?;
    let signature_input = signature_input_field(&self.label, &params).map_err(|_| MintError::HttpSignature)?;
    Ok(UnsignedRequestSignature {
      label: self.label,
      alg,
      kid: *kid,
      base,
      signature_input,
    })
  }
}

/// A request signature for the device key to sign: the first half of the two-step path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedRequestSignature {
  label: String,
  alg: Algorithm,
  kid: CompositeKeyId,
  base: String,
  signature_input: String,
}

impl UnsignedRequestSignature {
  /// The composite `alg` pinned for the device key.
  #[must_use]
  pub const fn alg(&self) -> Algorithm {
    self.alg
  }

  /// The device key ID, the signature's `keyid`.
  #[must_use]
  pub const fn kid(&self) -> &CompositeKeyId {
    &self.kid
  }

  /// The RFC 9421 signature base both halves sign.
  #[must_use]
  pub fn signature_base(&self) -> &[u8] {
    self.base.as_bytes()
  }

  /// The ML-DSA context string, `vnd.elide.cloud#httpsig`.
  #[must_use]
  pub const fn ml_dsa_context(&self) -> &'static [u8] {
    HTTPSIG_CONTEXT.as_bytes()
  }

  /// The `Signature-Input` field value, which does not depend on the signature.
  #[must_use]
  pub fn signature_input(&self) -> &str {
    &self.signature_input
  }

  /// Finishes with the concatenated composite signature, ECDSA part first.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Signature`] when the signature has the wrong length for `alg`.
  pub fn finish(self, signature: &[u8]) -> Result<RequestSignature, MintError> {
    CompositeSignature::split(self.alg, signature).map_err(|_| MintError::Signature)?;
    let signature = signature_field(&self.label, signature).map_err(|_| MintError::HttpSignature)?;
    Ok(RequestSignature {
      signature_input: self.signature_input,
      signature,
    })
  }

  /// Signs with the device key and finishes.
  ///
  /// # Errors
  ///
  /// Returns [`MintError::Signature`] when the signer's `alg` or `kid` is not this signature's,
  /// [`MintError::Signer`] when it fails, and the errors of [`Self::finish`].
  pub fn sign_with<S: CompositeSigner + ?Sized>(self, signer: &S) -> Result<RequestSignature, MintError> {
    if signer.alg() != self.alg || signer.kid() != self.kid {
      return Err(MintError::Signature);
    }
    let signature = signer.sign(self.signature_base(), self.ml_dsa_context())?;
    self.finish(&signature)
  }
}

/// The two field values to add to the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestSignature {
  /// The `Signature-Input` field value.
  pub signature_input: String,
  /// The `Signature` field value.
  pub signature: String,
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  const DK: &str = "dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg";
  const SK: &str = "sk:melX--GU1RhCBKqF7mIhFLBBI10YOzZvHWur4NmD_No";
  const DIGEST: &str =
    "sha-512=:fcSxdCGgB90A9t9CxcF5+qzjV1+/NppAd+xVFgRE921Pu9IBZhBreN6FLjoG5UrCbbzW3V//b+c9zJyVkqHrsA==:";

  fn message<'a>(headers: &'a [(&'a str, &'a str)]) -> HttpMessage<'a> {
    HttpMessage {
      method: "POST",
      target_uri: "https://admin.elide.cloud/v1/cache/purge",
      headers,
    }
  }

  #[test]
  fn builds_the_specification_example() {
    let headers = [
      (
        "Authorization",
        "Bearer eyJ0eXAiOiJhdCtqd3QiLCJhbGciOiJFUzM4NCtNTC1EU0EtODciLCJraWQiOiJzcnYtc2lnLTIwMjYtMTIifQ...",
      ),
      ("Content-Digest", DIGEST),
    ];
    let unsigned = RequestSignatureBuilder::new(1_797_019_750)
      .build(&DK.parse().unwrap(), Algorithm::Es256MlDsa87, &message(&headers))
      .unwrap();
    assert_eq!(
      unsigned.signature_input(),
      r#"sig1=("@method" "@target-uri" "authorization" "content-digest");created=1797019750;keyid="dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg";tag="vnd.elide.cloud""#
    );
    // The base the specification shows in section "Full: tier 4 with token exchange".
    assert_eq!(
      String::from_utf8(unsigned.signature_base().to_vec()).unwrap(),
      [
        "\"@method\": POST",
        "\"@target-uri\": https://admin.elide.cloud/v1/cache/purge",
        "\"authorization\": Bearer eyJ0eXAiOiJhdCtqd3QiLCJhbGciOiJFUzM4NCtNTC1EU0EtODciLCJraWQiOiJzcnYtc2lnLTIwMjYtMTIifQ...",
        &format!("\"content-digest\": {DIGEST}"),
        "\"@signature-params\": (\"@method\" \"@target-uri\" \"authorization\" \"content-digest\");created=1797019750;keyid=\"dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg\";tag=\"vnd.elide.cloud\"",
      ]
      .join("\n")
    );
    assert_eq!(unsigned.ml_dsa_context(), b"vnd.elide.cloud#httpsig");
    assert_eq!(unsigned.alg(), Algorithm::Es256MlDsa87);
    assert_eq!(unsigned.kid().to_string(), DK);
    let finished = unsigned.finish(&[1; 64 + 4627]).unwrap();
    assert!(finished.signature.starts_with("sig1=:AQEB"));
    assert!(finished.signature.ends_with(":"));
  }

  #[test]
  fn without_a_body_or_with_a_nonce() {
    let headers = [("authorization", "Bearer t")];
    let unsigned = RequestSignatureBuilder::new(5)
      .label("elide")
      .nonce("abc")
      .build(&DK.parse().unwrap(), Algorithm::Es384MlDsa87, &message(&headers))
      .unwrap();
    assert_eq!(
      unsigned.signature_input(),
      r#"elide=("@method" "@target-uri" "authorization");created=5;keyid="dk:AqBjUfWmfd48XV7FcW5hTFhf2pW9Uf7U9Nf42qOW5Wg";tag="vnd.elide.cloud";nonce="abc""#
    );
  }

  #[test]
  fn refusals() {
    let headers = [("Authorization", "Bearer t")];
    let dk = DK.parse().unwrap();
    let build = |builder: RequestSignatureBuilder, kid: &CompositeKeyId, alg, headers: &[(&str, &str)]| {
      builder.build(kid, alg, &message(headers)).map(|_| ())
    };
    let new = || RequestSignatureBuilder::new(5);
    assert!(matches!(
      build(new(), &SK.parse().unwrap(), Algorithm::Es256MlDsa87, &headers),
      Err(MintError::KeyRole)
    ));
    assert!(matches!(
      build(new(), &dk, Algorithm::Es256, &headers),
      Err(MintError::KeyRole)
    ));
    for (builder, headers) in [
      (new(), &[][..]),
      (new(), &[("Authorization", "Bearer x\u{e9}")]),
      (new().label("Sig"), &headers),
      (new().nonce("line\n"), &headers),
      (RequestSignatureBuilder::new(u64::MAX), &headers),
    ] {
      assert!(
        matches!(
          build(builder, &dk, Algorithm::Es256MlDsa87, headers),
          Err(MintError::HttpSignature)
        ),
        "{headers:?}"
      );
    }
    let unsigned = new().build(&dk, Algorithm::Es256MlDsa87, &message(&headers)).unwrap();
    assert!(matches!(unsigned.finish(&[0; 64 + 4626]), Err(MintError::Signature)));
  }
}
