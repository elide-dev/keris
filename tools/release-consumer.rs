//! Link an external Rust consumer against the release archive before publishing it.
fn main() {
  let typ = keris_core::TokenType::Sudo;
  assert!(keris_issuer::Request::for_token(typ).is_some());
  assert!(keris_verifier::classify("Bearer", "invalid").is_err());
  assert!(keris_minter::exchange_request_body("invalid").is_err());
}
