//! YubiKey PIV provider. Only the classical P-384 half of a composite device key.
//!
//! Keris adopts a slot whose key an administrator generated on the token. It never handles
//! the management key, never writes to the token and never sees private key bytes. The
//! protocol runs over any [`Transport`]; `PcscCard` is the system PC/SC one on macOS and
//! Windows.
//!
//! [`PivApprover`] is the [`PivSigner`] of the enterprise PIV approval profile: an
//! independent key whose slot demands the PIN and a touch for every signature.

use std::io;

use keris_core::{Algorithm, Curve, EcPublicJwk, TokenType};
use p384::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier as _};
use sha2::{Digest as _, Sha384};

use crate::{PivSigner, SignerError, UnsignedCompositeToken};

/// PIV algorithm identifier of ECC P-384.
const ECC_P384: u8 = 0x14;
/// Yubico metadata origin of a key generated on the token.
const GENERATED: u8 = 1;

/// Why a PIV operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PivError {
  /// The reader or card could not be reached.
  #[error("smart card transport failed")]
  Transport(#[from] io::Error),
  /// No connected token has the enrolled serial number, or no YubiKey is connected.
  #[error("no matching PIV token is connected")]
  NotFound,
  /// The PIN is malformed or was rejected. Holds the tries left; at zero the PIN is blocked.
  #[error("PIN rejected; {0} tries remain")]
  Pin(u8),
  /// The slot's policy needs a PIN that was not given, or a touch that did not come.
  #[error("the slot requires a PIN or a touch")]
  AuthenticationRequired,
  /// The slot is empty, or its key is not a P-384 key generated on the token.
  #[error("the slot does not hold a P-384 key generated on the token")]
  Key,
  /// The token's key or signature does not match the enrolled public key.
  #[error("the token does not hold the enrolled key")]
  Mismatch,
  /// The token profile is not an ES384 composite device token.
  #[error("not an ES384 composite device token")]
  Token,
  /// The slot does not demand both the PIN and a touch for every signature, as an
  /// enterprise approval key must. Cached policies do not qualify.
  #[error("the slot does not require the PIN and a touch for every signature")]
  Policy,
  /// The token answered outside the PIV protocol.
  #[error("unexpected response from the token")]
  Response,
}

/// One exchange with a smart card.
pub trait Transport {
  /// Sends a command APDU and returns the whole response, status word included.
  ///
  /// # Errors
  /// Fails when the card or reader cannot be reached.
  fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>>;
}

/// A PIV private key slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot(u8);

impl Slot {
  /// Slot 9a, PIV authentication.
  pub const AUTHENTICATION: Self = Self(0x9a);
  /// Slot 9c, digital signature. The token asks for the PIN before every signature.
  pub const SIGNATURE: Self = Self(0x9c);
  /// Slot 9d, key management.
  pub const KEY_MANAGEMENT: Self = Self(0x9d);
  /// Slot 9e, card authentication.
  pub const CARD_AUTHENTICATION: Self = Self(0x9e);

  /// The slot with key reference `id`: 9a, 9c, 9d, 9e or a retired slot, 82 to 95.
  #[must_use]
  pub const fn from_id(id: u8) -> Option<Self> {
    match id {
      0x9a | 0x9c | 0x9d | 0x9e | 0x82..=0x95 => Some(Self(id)),
      _ => None,
    }
  }

  /// The key reference.
  #[must_use]
  pub const fn id(self) -> u8 {
    self.0
  }
}

/// Splits one BER-TLV with a single-byte tag off `input`: the tag, its value and the rest.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
  let (&tag, rest) = input.split_first()?;
  let (&first, rest) = rest.split_first()?;
  let (len, rest) = match first {
    0..=0x7f => (usize::from(first), rest),
    0x81 => {
      let (&len, rest) = rest.split_first()?;
      (usize::from(len), rest)
    }
    0x82 => {
      let (len, rest) = rest.split_first_chunk::<2>()?;
      (usize::from(u16::from_be_bytes(*len)), rest)
    }
    _ => return None,
  };
  let (value, rest) = rest.split_at_checked(len)?;
  Some((tag, value, rest))
}

/// The value of the first TLV tagged `tag` in a sequence of TLVs.
fn find(mut input: &[u8], tag: u8) -> Option<&[u8]> {
  while !input.is_empty() {
    let (found, value, rest) = tlv(input)?;
    if found == tag {
      return Some(value);
    }
    input = rest;
  }
  None
}

/// A DER `ECDSA-Sig-Value` as fixed-width R || S.
fn fixed_signature(der: &[u8]) -> Option<[u8; 96]> {
  let (0x30, body, []) = tlv(der)? else { return None };
  let (0x02, r, rest) = tlv(body)? else { return None };
  let (0x02, s, []) = tlv(rest)? else { return None };
  let mut out = [0u8; 96];
  let (left, right) = out.split_at_mut(48);
  for (target, integer) in [(left, r), (right, s)] {
    let start = integer.iter().position(|&byte| byte != 0)?;
    let digits = integer.get(start..)?;
    let pad = 48usize.checked_sub(digits.len())?;
    target.get_mut(pad..)?.copy_from_slice(digits);
  }
  Some(out)
}

/// Sends one command, chaining long data and collecting a chained response.
fn exchange<T: Transport + ?Sized>(card: &mut T, header: [u8; 4], data: &[u8]) -> Result<(Vec<u8>, u16), PivError> {
  let mut chunks = data.chunks(255).peekable();
  let mut reply = loop {
    let chunk = chunks.next().unwrap_or_default();
    let [cla, ins, p1, p2] = header;
    let cla = if chunks.peek().is_some() { cla | 0x10 } else { cla };
    let len = u8::try_from(chunk.len()).map_err(|_| PivError::Response)?;
    let mut command = vec![cla, ins, p1, p2, len];
    command.extend_from_slice(chunk);
    let reply = card.transmit(&command)?;
    if chunks.peek().is_none() {
      break reply;
    }
    if reply != [0x90, 0x00] {
      return Err(PivError::Response);
    }
  };
  let mut body = Vec::new();
  loop {
    let (payload, status) = reply.split_last_chunk::<2>().ok_or(PivError::Response)?;
    body.extend_from_slice(payload);
    match *status {
      [0x61, more] => reply = card.transmit(&[0x00, 0xc0, 0x00, 0x00, more])?,
      status => return Ok((body, u16::from_be_bytes(status))),
    }
  }
}

/// Sends one command that must succeed and returns its data.
fn expect<T: Transport + ?Sized>(card: &mut T, header: [u8; 4], data: &[u8]) -> Result<Vec<u8>, PivError> {
  match exchange(card, header, data)? {
    (body, 0x9000) => Ok(body),
    _ => Err(PivError::Response),
  }
}

/// Selects the PIV application and returns the token's serial number.
fn select<T: Transport + ?Sized>(card: &mut T) -> Result<u32, PivError> {
  let selected = exchange(card, [0x00, 0xa4, 0x04, 0x00], &[0xa0, 0x00, 0x00, 0x03, 0x08])?;
  let serial = exchange(card, [0x00, 0xf8, 0x00, 0x00], &[])?;
  match (selected, serial) {
    ((_, 0x9000), (serial, 0x9000)) => Ok(u32::from_be_bytes(
      serial.as_slice().try_into().map_err(|_| PivError::Response)?,
    )),
    _ => Err(PivError::NotFound),
  }
}

/// What the token reports about a slot.
struct Metadata {
  public: EcPublicJwk,
  point: Vec<u8>,
  presence: bool,
  approval: bool,
}

/// The slot's key as Yubico metadata reports it, or on firmware before 5.3 as the slot's
/// attestation certificate does. Both exist only for what the token holds, and the token
/// attests only keys it generated.
fn metadata<T: Transport + ?Sized>(card: &mut T, slot: Slot) -> Result<Metadata, PivError> {
  let (body, status) = exchange(card, [0x00, 0xf7, 0x00, slot.0], &[])?;
  let found = match status {
    0x9000 => (|| {
      let (Some([ECC_P384]), Some([GENERATED])) = (find(&body, 0x01), find(&body, 0x03)) else {
        return None;
      };
      let policy = find(&body, 0x02)?.try_into().ok()?;
      Some((find(find(&body, 0x04)?, 0x86)?.to_vec(), policy))
    })(),
    0x6d00 => match exchange(card, [0x00, 0xf9, slot.0, 0x00], &[])? {
      (certificate, 0x9000) => attested(&certificate),
      _ => None,
    },
    _ => None,
  };
  let (point, [pin, touch]): (Vec<u8>, [u8; 2]) = found.ok_or(PivError::Key)?;
  let [4, xy @ ..] = point.as_slice() else {
    return Err(PivError::Key);
  };
  let (x, y) = xy.split_at_checked(48).ok_or(PivError::Key)?;
  Ok(Metadata {
    public: EcPublicJwk::new(Curve::P384, x, y).map_err(|_| PivError::Key)?,
    // PIN policy 3 is "always"; touch policies 2 and 3 are "always" and "cached".
    presence: pin == 3 || matches!(touch, 2 | 3),
    approval: pin == 3 && touch == 2,
    point,
  })
}

/// The P-384 point and the PIN and touch policy in a Yubico attestation certificate.
fn attested(certificate: &[u8]) -> Option<(Vec<u8>, [u8; 2])> {
  /// `id-ecPublicKey` with `secp384r1`.
  const P384: &[u8] = &[
    0x06, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 0x06, 5, 0x2b, 0x81, 4, 0, 0x22,
  ];
  /// The Yubico PIV policy extension, 1.3.6.1.4.1.41482.3.8.
  const POLICY: &[u8] = &[0x2b, 6, 1, 4, 1, 0x82, 0xc4, 0x0a, 3, 8];
  let (0x30, body, []) = tlv(certificate)? else {
    return None;
  };
  let (0x30, mut fields, _) = tlv(body)? else { return None };
  // Version, then serial number, signature algorithm, issuer, validity and subject.
  for tag in [0xa0, 0x02, 0x30, 0x30, 0x30, 0x30] {
    let (found, _, rest) = tlv(fields)?;
    if found == tag {
      fields = rest;
    } else if tag != 0xa0 {
      return None;
    }
  }
  let (0x30, key, _) = tlv(fields)? else { return None };
  let (0x30, P384, key) = tlv(key)? else { return None };
  let (0x03, [0, point @ ..], []) = tlv(key)? else {
    return None;
  };
  let mut extensions = find(find(fields, 0xa3)?, 0x30)?;
  while !extensions.is_empty() {
    let (0x30, extension, rest) = tlv(extensions)? else {
      return None;
    };
    if find(extension, 0x06) == Some(POLICY) {
      return Some((point.to_vec(), find(extension, 0x04)?.try_into().ok()?));
    }
    extensions = rest;
  }
  None
}

fn verify_pin<T: Transport + ?Sized>(card: &mut T, pin: &[u8]) -> Result<(), PivError> {
  let mut padded = [0xffu8; 8];
  if pin.len() < 6 {
    return Err(PivError::Pin(0));
  }
  padded
    .get_mut(..pin.len())
    .ok_or(PivError::Pin(0))?
    .copy_from_slice(pin);
  match exchange(card, [0x00, 0x20, 0x00, 0x80], &padded)?.1 {
    0x9000 => Ok(()),
    0x6983 => Err(PivError::Pin(0)),
    status @ 0x63c0..=0x63cf => Err(PivError::Pin(status.to_be_bytes()[1] & 0x0f)),
    _ => Err(PivError::Response),
  }
}

/// A P-384 key in a YubiKey PIV slot. Persist the serial number, slot and public JWK with
/// the enrollment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PivDevice {
  serial: u32,
  slot: Slot,
  public: EcPublicJwk,
}

impl PivDevice {
  /// Adopt the key in `slot` during enrollment. The key must be P-384 and generated on the
  /// token, and must sign a challenge built from the fresh random `nonce`. Pass the PIN
  /// unless the slot's PIN policy is "never".
  ///
  /// # Errors
  /// Fails on a missing token, an empty slot, an imported or non-P-384 key, a rejected PIN
  /// or an invalid proof of possession.
  pub fn adopt<T: Transport + ?Sized>(
    card: &mut T,
    slot: Slot,
    pin: Option<&[u8]>,
    nonce: u128,
  ) -> Result<Self, PivError> {
    let serial = select(card)?;
    let public = metadata(card, slot)?.public;
    let device = Self { serial, slot, public };
    device.sign(card, pin, format!("Keris PIV adopt {nonce:032x}").as_bytes())?;
    Ok(device)
  }

  /// Restore a key from trusted enrollment state.
  #[must_use]
  pub const fn restore(serial: u32, slot: Slot, public: EcPublicJwk) -> Self {
    Self { serial, slot, public }
  }

  /// Serial number of the token that holds the key.
  #[must_use]
  pub const fn serial(&self) -> u32 {
    self.serial
  }

  /// Slot that holds the key.
  #[must_use]
  pub const fn slot(&self) -> Slot {
    self.slot
  }

  /// Public half to include in the composite JWK.
  #[must_use]
  pub const fn public_key(&self) -> &EcPublicJwk {
    &self.public
  }

  /// Whether the token asks for a PIN or a touch on every signature, as a sudo key needs.
  ///
  /// # Errors
  /// Fails when the token is not the enrolled one or the slot changed.
  pub fn enforces_presence<T: Transport + ?Sized>(&self, card: &mut T) -> Result<bool, PivError> {
    Ok(self.checked(card)?.presence)
  }

  /// The slot's Yubico attestation certificate, in DER: evidence for an issuer that the key
  /// was generated on the token. Verifying its chain is the issuer's task.
  ///
  /// # Errors
  /// Fails when the token is not the enrolled one or cannot attest the slot.
  pub fn attestation<T: Transport + ?Sized>(&self, card: &mut T) -> Result<Vec<u8>, PivError> {
    self.checked(card)?;
    expect(card, [0x00, 0xf9, self.slot.0, 0x00], &[])
  }

  /// Sign `message` with ECDSA P-384 and SHA-384, returning fixed-width R || S. The
  /// signature is verified against the enrolled public key before it is returned.
  ///
  /// # Errors
  /// Fails on a different token or key, a rejected or missing PIN, a missing touch or an
  /// invalid signature.
  pub fn sign<T: Transport + ?Sized>(
    &self,
    card: &mut T,
    pin: Option<&[u8]>,
    message: &[u8],
  ) -> Result<[u8; 96], PivError> {
    let point = self.checked(card)?.point;
    if let Some(pin) = pin {
      verify_pin(card, pin)?;
    }
    let digest = Sha384::digest(message);
    let request = [&[0x7c, 0x34, 0x82, 0x00, 0x81, 0x30][..], digest.as_slice()].concat();
    let body = match exchange(card, [0x00, 0x87, ECC_P384, self.slot.0], &request)? {
      (body, 0x9000) => body,
      (_, 0x6982) => return Err(PivError::AuthenticationRequired),
      _ => return Err(PivError::Response),
    };
    let signature = find(&body, 0x7c)
      .and_then(|template| find(template, 0x82))
      .and_then(fixed_signature)
      .ok_or(PivError::Response)?;
    let verifier = VerifyingKey::from_sec1_bytes(&point).map_err(|_| PivError::Key)?;
    let parsed = Signature::from_slice(&signature).map_err(|_| PivError::Mismatch)?;
    verifier
      .verify_prehash(digest.as_slice(), &parsed)
      .map_err(|_| PivError::Mismatch)?;
    Ok(signature)
  }

  /// Produce the ES384 half for an unsigned device token. Pass this and the independent
  /// ML-DSA-87 signature to `UnsignedCompositeToken::finish`.
  ///
  /// # Errors
  /// Rejects a different token profile, and fails as [`PivDevice::sign`] does.
  pub fn sign_device<T: Transport + ?Sized>(
    &self,
    card: &mut T,
    pin: Option<&[u8]>,
    token: &UnsignedCompositeToken,
  ) -> Result<[u8; 96], PivError> {
    if token.alg() != Algorithm::Es384MlDsa87 || token.typ() != TokenType::Device {
      return Err(PivError::Token);
    }
    self.sign(card, pin, token.signing_input())
  }

  /// Selects the PIV application and checks the token and slot still hold the enrolled key.
  fn checked<T: Transport + ?Sized>(&self, card: &mut T) -> Result<Metadata, PivError> {
    if select(card)? != self.serial {
      return Err(PivError::NotFound);
    }
    let found = metadata(card, self.slot)?;
    if found.public != self.public {
      return Err(PivError::Mismatch);
    }
    Ok(found)
  }
}

/// The enterprise PIV approval key: a [`PivDevice`] whose slot has PIN policy "always" and
/// touch policy "always", on hardware independent of the device and sudo keys. Every
/// signature asks `pin` for the PIN and waits for a touch.
pub struct PivApprover<T, P> {
  device: PivDevice,
  card: std::cell::RefCell<T>,
  pin: P,
}

impl<T, P> std::fmt::Debug for PivApprover<T, P> {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("PivApprover")
      .field("device", &self.device)
      .finish_non_exhaustive()
  }
}

impl<T: Transport, P: Fn() -> io::Result<Vec<u8>>> PivApprover<T, P> {
  /// Use `device` over `card` for approvals. `pin` obtains the PIN for one signature, and
  /// fails when the user cancels. Nothing is signed here.
  ///
  /// # Errors
  /// Fails when the token or key is not the enrolled one, or with [`PivError::Policy`] when
  /// the slot does not demand the PIN and a touch for every signature.
  pub fn new(device: PivDevice, mut card: T, pin: P) -> Result<Self, PivError> {
    if !device.checked(&mut card)?.approval {
      return Err(PivError::Policy);
    }
    let card = std::cell::RefCell::new(card);
    Ok(Self { device, card, pin })
  }

  /// The approval key.
  pub const fn device(&self) -> &PivDevice {
    &self.device
  }
}

impl<T: Transport, P: Fn() -> io::Result<Vec<u8>>> PivSigner for PivApprover<T, P> {
  fn public_jwk(&self) -> EcPublicJwk {
    self.device.public.clone()
  }

  fn sign_es384(&self, input: &[u8]) -> Result<[u8; 96], SignerError> {
    let mut card = self.card.try_borrow_mut().map_err(SignerError::new)?;
    // The policy is read again with the key: a slot regenerated with a weaker one is refused.
    if !self.device.checked(&mut *card).map_err(SignerError::new)?.approval {
      return Err(SignerError::new(PivError::Policy));
    }
    let pin = (self.pin)().map_err(SignerError::new)?;
    self
      .device
      .sign(&mut *card, Some(&pin), input)
      .map_err(SignerError::new)
  }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub use system::{PcscCard, PcscSession};

#[cfg(any(target_os = "macos", target_os = "windows"))]
mod system {
  use super::{PivError, Transport, select};
  use std::{fmt, io};

  /// A YubiKey reached through the system PC/SC service.
  pub struct PcscCard {
    card: pcsc::Card,
    serial: u32,
  }

  impl fmt::Debug for PcscCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("PcscCard")
        .field("serial", &self.serial)
        .finish_non_exhaustive()
    }
  }

  impl PcscCard {
    /// Connect to the YubiKey with serial number `serial`, or to the first one found.
    ///
    /// # Errors
    /// Fails when the PC/SC service is unavailable or no such token is connected.
    pub fn open(serial: Option<u32>) -> Result<Self, PivError> {
      let context = pcsc::Context::establish(pcsc::Scope::User).map_err(io::Error::other)?;
      let mut failure = None;
      // Another program, such as the system's own PIV driver, may hold the card for a moment.
      for _ in 0..15 {
        failure = None;
        for reader in context.list_readers_owned().map_err(io::Error::other)? {
          let card = match context.connect(&reader, pcsc::ShareMode::Shared, pcsc::Protocols::ANY) {
            Ok(card) => card,
            Err(error) => {
              failure = Some(io::Error::other(error));
              continue;
            }
          };
          let mut found = Self { card, serial: 0 };
          match found.session().and_then(|mut session| select(&mut session)) {
            Ok(number) if serial.is_none_or(|wanted| wanted == number) => {
              found.serial = number;
              return Ok(found);
            }
            Err(PivError::Transport(error)) => failure = Some(error),
            _ => {}
          }
        }
        if failure.is_none() {
          break;
        }
        std::thread::sleep(PAUSE);
      }
      Err(failure.map_or(PivError::NotFound, PivError::Transport))
    }

    /// Serial number of the connected token.
    #[must_use]
    pub const fn serial(&self) -> u32 {
      self.serial
    }

    /// Lock the card for one operation. Other programs wait until the session is dropped.
    /// A session that presented a PIN resets the card when it ends, so that the PIN does not
    /// stay verified for other programs.
    ///
    /// # Errors
    /// Fails when the card was removed or the lock cannot be taken.
    pub fn session(&mut self) -> Result<PcscSession<'_>, PivError> {
      let transaction = begin(&mut self.card, 15).map_err(io::Error::other)?;
      Ok(PcscSession {
        transaction: Some(transaction),
        verified: false,
      })
    }
  }

  const PAUSE: std::time::Duration = std::time::Duration::from_millis(200);

  /// Starts a transaction, waiting out a card that another program holds or has just reset.
  fn begin(card: &mut pcsc::Card, tries: u8) -> Result<pcsc::Transaction<'_>, pcsc::Error> {
    // A reset, by a session that ended here or by another program, must be acknowledged.
    let _ = card.reconnect(
      pcsc::ShareMode::Shared,
      pcsc::Protocols::ANY,
      pcsc::Disposition::LeaveCard,
    );
    match (card.transaction2(), tries.checked_sub(1)) {
      (Ok(transaction), _) => Ok(transaction),
      (Err((card, _)), Some(tries)) => {
        std::thread::sleep(PAUSE);
        begin(card, tries)
      }
      (Err((_, error)), None) => Err(error),
    }
  }

  /// An exclusive transaction with a [`PcscCard`].
  pub struct PcscSession<'a> {
    transaction: Option<pcsc::Transaction<'a>>,
    verified: bool,
  }

  impl Drop for PcscSession<'_> {
    fn drop(&mut self) {
      if let Some(transaction) = self.transaction.take() {
        // A PIN was presented: reset the card so that it does not stay verified.
        let disposition = if self.verified {
          pcsc::Disposition::ResetCard
        } else {
          pcsc::Disposition::LeaveCard
        };
        // On failure the transaction is dropped, which still ends it.
        let _ = transaction.end(disposition);
      }
    }
  }

  impl fmt::Debug for PcscSession<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("PcscSession").finish_non_exhaustive()
    }
  }

  impl Transport for PcscSession<'_> {
    fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
      let mut buffer = [0u8; pcsc::MAX_BUFFER_SIZE];
      // VERIFY carries the PIN.
      self.verified |= command.get(1) == Some(&0x20);
      let transaction = self
        .transaction
        .as_ref()
        .ok_or_else(|| io::Error::other("session ended"))?;
      let reply = transaction.transmit(command, &mut buffer).map_err(io::Error::other)?;
      Ok(reply.to_vec())
    }
  }
}

#[cfg(test)]
// Miri skips the signing tests, which are the only users of the software card.
#[cfg_attr(miri, allow(dead_code, unused_imports))]
mod tests {
  use super::*;
  use p384::ecdsa::{SigningKey, signature::hazmat::PrehashSigner as _};

  /// A software PIV application, answering as a YubiKey does.
  struct Card {
    key: SigningKey,
    serial: u32,
    algorithm: u8,
    origin: u8,
    policy: [u8; 2],
    verified: bool,
    tries: u8,
    pending: Vec<u8>,
    corrupt: bool,
    legacy: bool,
  }

  impl Card {
    fn new(seed: u8) -> Self {
      Self {
        key: SigningKey::from_slice(&[seed; 48]).unwrap(),
        serial: 7,
        algorithm: ECC_P384,
        origin: GENERATED,
        policy: [2, 1],
        verified: false,
        tries: 3,
        pending: Vec::new(),
        corrupt: false,
        legacy: false,
      }
    }

    fn respond(&mut self, mut body: Vec<u8>) -> Vec<u8> {
      self.pending = body.split_off(body.len().min(40));
      match self.pending.len().min(255) {
        0 => body.extend([0x90, 0x00]),
        more => body.extend([0x61, u8::try_from(more).unwrap()]),
      }
      body
    }
  }

  fn der_integer(value: &[u8]) -> Vec<u8> {
    let start = value
      .iter()
      .position(|&byte| byte != 0)
      .unwrap_or(value.len().saturating_sub(1));
    let mut digits = value[start..].to_vec();
    if digits[0] >= 0x80 {
      digits.insert(0, 0);
    }
    [&[0x02, u8::try_from(digits.len()).unwrap()][..], &digits].concat()
  }

  fn wrap(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = u16::try_from(value.len()).unwrap().to_be_bytes();
    let head = match len {
      [0, short @ ..0x80] => vec![tag, short],
      [0, long] => vec![tag, 0x81, long],
      [high, low] => vec![tag, 0x82, high, low],
    };
    [head, value.to_vec()].concat()
  }

  /// A certificate shaped like a Yubico attestation, unsigned.
  fn certificate(point: &[u8], policy: [u8; 2], curve: u8) -> Vec<u8> {
    let algorithm = [
      0x06, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 0x06, 5, 0x2b, 0x81, 4, 0, curve,
    ];
    let key = [wrap(0x30, &algorithm), wrap(0x03, &[&[0][..], point].concat())].concat();
    let other = wrap(
      0x30,
      &[&[0x06, 3, 0x55, 0x1d, 0x0f][..], &wrap(0x04, &[1; 200])].concat(),
    );
    let oid = [0x06, 10, 0x2b, 6, 1, 4, 1, 0x82, 0xc4, 0x0a, 3, 8];
    let extension = wrap(0x30, &[&oid[..], &[0x04, 2], &policy].concat());
    let fields = [
      &[0xa0, 3, 2, 1, 2, 0x02, 1, 1][..],
      &[0x30, 0].repeat(4),
      &wrap(0x30, &key),
      &wrap(0xa3, &wrap(0x30, &[other, extension].concat())),
    ];
    wrap(
      0x30,
      &[wrap(0x30, &fields.concat()), vec![0x30, 0, 0x03, 1, 0]].concat(),
    )
  }

  impl Transport for Card {
    fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
      let (header, rest) = command.split_first_chunk::<5>().unwrap();
      assert!(header[1] == 0xc0 || usize::from(header[4]) == rest.len());
      Ok(match (header[1], header[2], header[3]) {
        (0xa4, 0x04, 0x00) if rest == [0xa0, 0x00, 0x00, 0x03, 0x08] => self.respond(vec![0x61; 3]),
        (0xf8, 0, 0) => self.respond(self.serial.to_be_bytes().to_vec()),
        (0xf7, 0, _) if self.legacy => vec![0x6d, 0x00],
        (0xf7, 0, 0x9a) => {
          let point = self.key.verifying_key().to_sec1_point(false);
          let key = wrap(0x04, &wrap(0x86, point.as_bytes()));
          let body = [
            &[0x01, 1, self.algorithm, 0x02, 2][..],
            &self.policy,
            &[0x03, 1, self.origin],
            &key,
          ]
          .concat();
          self.respond(body)
        }
        (0x20, 0, 0x80) if rest == b"123456\xff\xff" => {
          self.verified = true;
          vec![0x90, 0x00]
        }
        (0x20, 0, 0x80) => {
          self.tries = self.tries.saturating_sub(1);
          if self.tries == 0 {
            vec![0x69, 0x83]
          } else {
            vec![0x63, 0xc0 | self.tries]
          }
        }
        (0x87, ECC_P384, 0x9a) if !self.verified => vec![0x69, 0x82],
        (0x87, ECC_P384, 0x9a) => {
          let digest = rest.strip_prefix(&[0x7c, 0x34, 0x82, 0x00, 0x81, 0x30]).unwrap();
          let mut digest = digest.to_vec();
          digest[0] ^= u8::from(self.corrupt);
          let signature: Signature = self.key.sign_prehash(&digest).unwrap();
          let bytes = signature.to_bytes();
          let sequence = wrap(0x30, &[der_integer(&bytes[..48]), der_integer(&bytes[48..])].concat());
          self.respond(wrap(0x7c, &wrap(0x82, &sequence)))
        }
        (0xf9, 0x9a, 0) if self.origin == GENERATED => {
          let point = self.key.verifying_key().to_sec1_point(false);
          let curve = if self.algorithm == ECC_P384 { 0x22 } else { 0x23 };
          self.respond(certificate(point.as_bytes(), self.policy, curve))
        }
        (0xc0, 0, 0) => {
          let body = std::mem::take(&mut self.pending);
          self.respond(body)
        }
        _ => vec![0x6a, 0x80],
      })
    }
  }

  #[test]
  fn encodings() {
    assert_eq!(tlv(&[1, 0x81, 1, 9, 7]), Some((1, &[9][..], &[7][..])));
    assert_eq!(tlv(&[1, 0x82, 0, 1, 9]), Some((1, &[9][..], &[][..])));
    for bad in [
      &[][..],
      &[1],
      &[1, 2, 0],
      &[1, 0x80],
      &[1, 0x83, 0, 0, 0],
      &[1, 0x82, 0],
    ] {
      assert_eq!(tlv(bad), None);
    }
    assert_eq!(find(&[1, 1, 5, 2, 1, 6], 2), Some(&[6][..]));
    assert_eq!(find(&[1, 1, 5, 2], 2), None);
    let fixed = fixed_signature(&[0x30, 7, 2, 2, 0, 0x80, 2, 1, 1]).unwrap();
    assert_eq!((fixed[47], fixed[95], fixed[46]), (0x80, 1, 0));
    let long = [&[0x30, 0x81, 54, 2, 50, 0, 1][..], &[0; 48], &[2, 1, 1]].concat();
    for bad in [
      &[0x30, 3, 2, 1, 1][..],
      &[0x30, 6, 2, 1, 0, 2, 1, 1],
      &[0x31, 6, 2, 1, 1, 2, 1, 1],
      &long,
    ] {
      assert_eq!(fixed_signature(bad), None);
    }
    assert_eq!(Slot::from_id(0x95).map(Slot::id), Some(0x95));
    assert_eq!(Slot::from_id(0x9c), Some(Slot::SIGNATURE));
    for bad in [0x81, 0x96, 0x9b, 0xf9] {
      assert_eq!(Slot::from_id(bad), None);
    }
  }

  #[test]
  #[cfg(not(miri))]
  fn protocol_and_pin_binding() {
    use keris_core::{CompositeKeyId, KeyRole};
    let pin = Some(&b"123456"[..]);
    let slot = Slot::AUTHENTICATION;
    let mut card = Card::new(7);
    assert!(matches!(
      PivDevice::adopt(&mut card, slot, None, 1),
      Err(PivError::AuthenticationRequired)
    ));
    assert!(matches!(
      PivDevice::adopt(&mut card, slot, Some(b"123"), 1),
      Err(PivError::Pin(0))
    ));
    assert!(matches!(
      PivDevice::adopt(&mut card, slot, Some(b"123457"), 1),
      Err(PivError::Pin(2))
    ));
    assert!(matches!(
      PivDevice::adopt(&mut card, Slot::SIGNATURE, pin, 1),
      Err(PivError::Key)
    ));
    let enrolled = PivDevice::adopt(&mut card, slot, pin, 1).unwrap();
    assert_eq!((enrolled.serial(), enrolled.slot()), (7, slot));
    let device = PivDevice::restore(7, slot, enrolled.public_key().clone());
    assert_eq!(device, enrolled);
    assert!(!device.enforces_presence(&mut card).unwrap());
    let evidence = device.attestation(&mut card).unwrap();
    assert!(evidence.len() > 255);
    assert_eq!(attested(&evidence).unwrap().1, [2, 1]);
    assert_eq!(attested(&evidence[..evidence.len() - 1]), None);

    let make = |typ, alg| {
      let kid = CompositeKeyId::new(KeyRole::Device, [0; 32]);
      UnsignedCompositeToken::new(typ, alg, kid, "header.payload".into())
    };
    let token = make(TokenType::Device, Algorithm::Es384MlDsa87);
    let signature = device.sign_device(&mut card, pin, &token).unwrap();
    assert_eq!(signature.len(), 96);
    for other in [
      make(TokenType::Device, Algorithm::Es256MlDsa87),
      make(TokenType::Sudo, Algorithm::Es384MlDsa87),
    ] {
      assert!(matches!(
        device.sign_device(&mut card, pin, &other),
        Err(PivError::Token)
      ));
    }

    card.corrupt = true;
    assert!(matches!(device.sign(&mut card, pin, b"m"), Err(PivError::Mismatch)));
    card.corrupt = false;
    card.policy = [3, 1];
    assert!(device.enforces_presence(&mut card).unwrap());
    card.policy = [1, 3];
    assert!(device.enforces_presence(&mut card).unwrap());
    card.serial = 8;
    assert!(matches!(device.sign(&mut card, pin, b"m"), Err(PivError::NotFound)));
    assert!(matches!(
      device.sign(&mut Card::new(9), pin, b"m"),
      Err(PivError::Mismatch)
    ));
    let other = EcPublicJwk::new(Curve::P384, &[1; 48], &[2; 48]).unwrap();
    assert!(matches!(
      PivDevice::restore(7, slot, other).sign(&mut Card::new(7), pin, b"m"),
      Err(PivError::Mismatch)
    ));

    // Enterprise approval: only PIN always with touch always qualifies.
    let challenge = keris_core::piv::Challenge {
      nonce: [9; 32],
      issued_at: 1,
    };
    let action = keris_core::piv::Action::sudo("token", b"leaf");
    let ask = || Ok(b"123456".to_vec());
    for policy in [[3, 1], [3, 3], [2, 2], [1, 2]] {
      let mut card = Card::new(7);
      card.policy = policy;
      assert!(matches!(
        PivApprover::new(device.clone(), card, ask),
        Err(PivError::Policy)
      ));
    }
    for legacy in [false, true] {
      let mut card = Card::new(7);
      (card.policy, card.legacy) = ([3, 2], legacy);
      let approver = PivApprover::new(device.clone(), card, ask).unwrap();
      let field = crate::piv_field(&action, challenge, &approver).unwrap();
      let (nonce, signature) = keris_core::piv::parse_field(&[&field]).unwrap();
      let point = [&[4u8][..], device.public_key().x(), device.public_key().y()].concat();
      let input = action.signing_input(challenge, approver.device().public_key());
      let signature = Signature::from_slice(&signature).unwrap();
      let verifier = VerifyingKey::from_sec1_bytes(&point).unwrap();
      verifier.verify_prehash(&Sha384::digest(&input), &signature).unwrap();
      assert_eq!(nonce, challenge.nonce);
      approver.card.borrow_mut().policy = [3, 3];
      assert!(crate::piv_field(&action, challenge, &approver).is_err());
    }
    let mut card = Card::new(7);
    card.policy = [3, 2];
    let cancelled = PivApprover::new(device.clone(), card, || Err(io::Error::other("cancelled"))).unwrap();
    assert!(crate::piv_field(&action, challenge, &cancelled).is_err());
    let mut card = Card::new(7);
    card.policy = [3, 2];
    let wrong = PivApprover::new(device.clone(), card, || Ok(b"000000".to_vec())).unwrap();
    assert!(crate::piv_field(&action, challenge, &wrong).is_err());
    assert_eq!(wrong.card.borrow().tries, 2);

    for (algorithm, origin, legacy) in [
      (0x11, GENERATED, false),
      (ECC_P384, 2, false),
      (0x11, GENERATED, true),
      (ECC_P384, 2, true),
    ] {
      let mut card = Card::new(7);
      (card.algorithm, card.origin, card.legacy) = (algorithm, origin, legacy);
      assert!(matches!(PivDevice::adopt(&mut card, slot, pin, 1), Err(PivError::Key)));
    }
    // Firmware before 5.3 has no metadata: the attestation certificate stands in.
    let mut card = Card::new(7);
    (card.legacy, card.policy) = (true, [2, 2]);
    assert_eq!(PivDevice::adopt(&mut card, slot, pin, 1).unwrap(), device);
    assert!(device.enforces_presence(&mut card).unwrap());
    device.sign(&mut card, pin, b"m").unwrap();
    let mut card = Card::new(7);
    for tries in [2, 1, 0] {
      assert!(matches!(device.sign(&mut card, Some(b"000000"), b"m"), Err(PivError::Pin(left)) if left == tries));
    }
  }

  /// Signs with a real YubiKey. Generate a P-384 key in the slot first, for example with
  /// `ykman piv keys generate --algorithm ECCP384 95 -`. Never writes to the token.
  #[test]
  #[ignore = "requires a YubiKey with a generated P-384 key; set KERIS_PIV_SLOT and KERIS_PIV_PIN"]
  #[cfg(any(target_os = "macos", target_os = "windows"))]
  fn yubikey() {
    let slot = std::env::var("KERIS_PIV_SLOT").expect("KERIS_PIV_SLOT, such as 95");
    let slot = Slot::from_id(u8::from_str_radix(&slot, 16).unwrap()).unwrap();
    let pin = std::env::var("KERIS_PIV_PIN").ok();
    let pin = pin.as_deref().map(str::as_bytes);
    let mut card = PcscCard::open(None).unwrap();
    let serial = card.serial();
    let mut session = card.session().unwrap();
    let device = PivDevice::adopt(&mut session, slot, pin, 1).unwrap();
    assert_eq!(device.serial(), serial);
    let restored = PivDevice::restore(serial, slot, device.public_key().clone());
    restored.sign(&mut session, pin, b"Keris PIV hardware test").unwrap();
    assert_eq!(restored.attestation(&mut session).unwrap()[0], 0x30);
    println!(
      "presence enforced: {}",
      restored.enforces_presence(&mut session).unwrap()
    );
    // A slot with PIN policy always and touch policy always also mints an approval: touch it.
    let ask = || Ok(std::env::var("KERIS_PIV_PIN").unwrap_or_default().into_bytes());
    match PivApprover::new(restored, session, ask) {
      Ok(approver) => {
        let challenge = keris_core::piv::Challenge {
          nonce: [9; 32],
          issued_at: 1,
        };
        let action = keris_core::piv::Action::sudo("token", b"leaf");
        assert_eq!(crate::piv_field(&action, challenge, &approver).unwrap().len(), 175);
        println!("enterprise approval: signed");
      }
      Err(error) => println!("enterprise approval: {error}"),
    }
  }
}
