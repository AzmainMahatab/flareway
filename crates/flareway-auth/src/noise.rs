//! Optional Noise (`Noise_NK_25519_ChaChaPoly_SHA256`) end-to-end encryption for TCP carrier streams.

use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use snow::params::DHChoice;
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::{Builder, HandshakeState, TransportState};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::AuthError;
use crate::carrier::{CarrierRoute, CarrierSigningKey, decode_pkcs8_pem, encode_pkcs8_pem};

pub const E2E_SUBPROTOCOL: &str = "flareway-e2e-noise-nk-v1";
pub const NOISE_PARAMS: &str = "Noise_NK_25519_ChaChaPoly_SHA256";
pub const HANDSHAKE_MESSAGE_BYTES: usize = 48;
pub const AEAD_TAG_BYTES: usize = 16;
pub const MAX_NOISE_MESSAGE_BYTES: usize = 65_535;
pub const MAX_NOISE_PLAINTEXT_BYTES: usize = MAX_NOISE_MESSAGE_BYTES - AEAD_TAG_BYTES;

const X25519_KEY_BYTES: usize = 32;
const KEY_ID_HASH_BYTES: usize = 8;
const PROLOGUE_PREFIX: &[u8] = b"flareway-e2e-v1\0";
const OID_X25519: &[u8] = &[0x2b, 0x65, 0x6e];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const X25519_PKCS8_V1_PREFIX: [u8; 16] =
    [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20];
// Why: arbitrary non-zero clamped scalar used to reject small-subgroup X25519 points producing an all-zero DH output.
const LOW_ORDER_CHECK_SCALAR: [u8; X25519_KEY_BYTES] = [0x48; X25519_KEY_BYTES];
const ALL_ZERO_SHARED_SECRET: [u8; X25519_KEY_BYTES] = [0u8; X25519_KEY_BYTES];

fn resolve_x25519() -> Box<dyn snow::types::Dh> {
    DefaultResolver.resolve_dh(&DHChoice::Curve25519).expect("invariant: snow default resolver provides Curve25519 DH")
}

/// Static or ephemeral X25519 public key formatted as `x25519:<43-char base64url>`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NoisePublicKey([u8; X25519_KEY_BYTES]);

impl NoisePublicKey {
    /// Constructs an X25519 public key after rejecting known small-subgroup / zero shared-secret points.
    pub fn from_raw_bytes(raw: [u8; X25519_KEY_BYTES]) -> Result<Self, AuthError> {
        let mut dh = resolve_x25519();
        dh.set(&LOW_ORDER_CHECK_SCALAR);
        let mut shared = [0u8; X25519_KEY_BYTES];
        dh.dh(&raw, &mut shared).map_err(|_| AuthError::Crypto("invalid X25519 public key"))?;
        let is_zero = bool::from(shared.ct_eq(&ALL_ZERO_SHARED_SECRET));
        shared.zeroize();
        if is_zero {
            return Err(AuthError::Crypto("low-order X25519 public key rejected"));
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn raw_bytes(&self) -> &[u8; X25519_KEY_BYTES] {
        &self.0
    }

    /// Deterministic 11-character key identifier derived from the first 8 bytes of `SHA-256(raw_pubkey)`.
    #[must_use]
    pub fn key_id(&self) -> String {
        let digest = Sha256::digest(self.0);
        URL_SAFE_NO_PAD.encode(&digest[..KEY_ID_HASH_BYTES])
    }
}

impl FromStr for NoisePublicKey {
    type Err = AuthError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let encoded =
            input.strip_prefix("x25519:").ok_or(AuthError::Invalid("X25519 public key must start with x25519:"))?;
        let bytes =
            URL_SAFE_NO_PAD.decode(encoded).map_err(|_| AuthError::Invalid("invalid X25519 public key encoding"))?;
        let raw: [u8; X25519_KEY_BYTES] =
            bytes.try_into().map_err(|_| AuthError::Invalid("x25519 public key must decode to 32 bytes"))?;
        if URL_SAFE_NO_PAD.encode(raw) != encoded {
            return Err(AuthError::Invalid("non-canonical base64url in x25519 public key"));
        }
        Self::from_raw_bytes(raw)
    }
}

impl fmt::Display for NoisePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "x25519:{}", URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl fmt::Debug for NoisePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NoisePublicKey({self})")
    }
}

impl Serialize for NoisePublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for NoisePublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

/// Private X25519 static key stored in RFC 8410 PKCS#8 PEM files or private state and zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct NoisePrivateKey([u8; X25519_KEY_BYTES]);

impl Drop for NoisePrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for NoisePrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NoisePrivateKey([redacted])")
    }
}

impl NoisePrivateKey {
    pub fn generate() -> Result<Self, AuthError> {
        let mut raw = [0u8; X25519_KEY_BYTES];
        getrandom::fill(&mut raw)?;
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn from_raw_bytes(raw: [u8; X25519_KEY_BYTES]) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw_bytes(&self) -> &[u8; X25519_KEY_BYTES] {
        &self.0
    }

    /// Derives the clamped X25519 public key matching this private scalar.
    ///
    /// # Panics
    /// Never in practice: derived Curve25519 base-point multiplication yields a valid 32-byte key.
    #[must_use]
    pub fn public_key(&self) -> NoisePublicKey {
        let mut dh = resolve_x25519();
        dh.set(&self.0);
        let raw: [u8; X25519_KEY_BYTES] =
            dh.pubkey().try_into().expect("invariant: X25519 public key is always 32 bytes");
        NoisePublicKey::from_raw_bytes(raw).expect("invariant: generated X25519 key is non-trivial")
    }

    #[must_use]
    pub fn pkcs8_der(&self) -> [u8; 48] {
        let mut der = [0u8; 48];
        der[..16].copy_from_slice(&X25519_PKCS8_V1_PREFIX);
        der[16..].copy_from_slice(&self.0);
        der
    }

    #[must_use]
    pub fn to_pem(&self) -> String {
        encode_pkcs8_pem(&self.pkcs8_der())
    }

    pub fn from_pem(text: &str) -> Result<Self, AuthError> {
        let der = decode_pkcs8_pem(text)?;
        Self::from_pkcs8_der(&der)
    }

    pub(crate) fn from_pkcs8_der(der: &[u8]) -> Result<Self, AuthError> {
        let info = parse_pkcs8_der(der)?;
        if info.oid != OID_X25519 {
            return Err(AuthError::Invalid("PKCS#8 private key is not an X25519 key"));
        }
        let inner = DerReader::new(info.private_key);
        let (scalar, inner) = inner.read_tlv(0x04)?;
        inner.finish()?;
        let raw: [u8; X25519_KEY_BYTES] =
            scalar.try_into().map_err(|_| AuthError::Invalid("X25519 PKCS#8 private key must be 32 bytes"))?;
        let key = Self(raw);
        if let Some(expected_pub) = info.public_key {
            let derived = key.public_key();
            if !bool::from(expected_pub.ct_eq(derived.raw_bytes())) {
                return Err(AuthError::Invalid("X25519 PKCS#8 public key does not match private key"));
            }
        }
        Ok(key)
    }
}

impl Serialize for NoisePrivateKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl<'de> Deserialize<'de> for NoisePrivateKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        let bytes = URL_SAFE_NO_PAD.decode(&encoded).map_err(|_| serde::de::Error::custom("invalid X25519 key"))?;
        let raw: [u8; X25519_KEY_BYTES] =
            bytes.try_into().map_err(|_| serde::de::Error::custom("X25519 private key must decode to 32 bytes"))?;
        if URL_SAFE_NO_PAD.encode(raw) != encoded {
            return Err(serde::de::Error::custom("non-canonical base64url in X25519 private key"));
        }
        Ok(Self(raw))
    }
}

/// Auto-detected PKCS#8 private key returned by `parse_private_key_pem`.
pub enum ParsedPrivateKey {
    Ed25519(CarrierSigningKey),
    X25519(NoisePrivateKey),
}

/// Decodes a PKCS#8 PEM file once and parses either an Ed25519 or X25519 private key by its OID.
pub fn parse_private_key_pem(text: &str) -> Result<ParsedPrivateKey, AuthError> {
    let der = decode_pkcs8_pem(text)?;
    let info = parse_pkcs8_der(&der)?;
    if info.oid == OID_ED25519 {
        return Ok(ParsedPrivateKey::Ed25519(CarrierSigningKey::from_pkcs8_der(&der)?));
    }
    if info.oid == OID_X25519 {
        return Ok(ParsedPrivateKey::X25519(NoisePrivateKey::from_pkcs8_der(&der)?));
    }
    Err(AuthError::Invalid("PKCS#8 private key algorithm must be Ed25519 or X25519"))
}

struct Pkcs8Info<'a> {
    oid: &'a [u8],
    private_key: &'a [u8],
    public_key: Option<&'a [u8; X25519_KEY_BYTES]>,
}

fn parse_pkcs8_der(der: &[u8]) -> Result<Pkcs8Info<'_>, AuthError> {
    let outer = DerReader::new(der);
    let (seq, outer) = outer.read_tlv(0x30)?;
    outer.finish()?;
    let body = DerReader::new(seq);
    let (version, body) = body.read_tlv(0x02)?;
    let allow_public = match version {
        [0x00] => false,
        [0x01] => true,
        _ => return Err(AuthError::Invalid("unsupported PKCS#8 private key version")),
    };
    let (alg_seq, body) = body.read_tlv(0x30)?;
    let alg = DerReader::new(alg_seq);
    let (oid, alg) = alg.read_tlv(0x06)?;
    alg.finish()?;
    let (private_key, mut tail) = body.read_tlv(0x04)?;
    if !tail.is_empty() && !allow_public {
        return Err(AuthError::Invalid("unexpected trailing data in PKCS#8 v1 private key"));
    }
    if tail.peek_tag() == Some(0xa0) {
        let (_, next) = tail.read_tlv(0xa0)?;
        tail = next;
    }
    let public_key = if tail.peek_tag() == Some(0x81) {
        let (bits, next) = tail.read_tlv(0x81)?;
        tail = next;
        let (&0x00, key_bytes) = bits.split_first().ok_or(AuthError::Invalid("invalid PKCS#8 publicKey bit string"))?
        else {
            return Err(AuthError::Invalid("invalid unused bit count in PKCS#8 publicKey"));
        };
        let key: &[u8; X25519_KEY_BYTES] =
            key_bytes.try_into().map_err(|_| AuthError::Invalid("unexpected PKCS#8 publicKey length"))?;
        Some(key)
    } else {
        None
    };
    tail.finish()?;
    Ok(Pkcs8Info { oid, private_key, public_key })
}

struct DerReader<'a>(&'a [u8]);

impl<'a> DerReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.0.first().copied()
    }

    fn finish(self) -> Result<(), AuthError> {
        if self.0.is_empty() { Ok(()) } else { Err(AuthError::Invalid("trailing bytes in PKCS#8 DER")) }
    }

    fn read_tlv(self, expected_tag: u8) -> Result<(&'a [u8], Self), AuthError> {
        let (&tag, rest) = self.0.split_first().ok_or(AuthError::Invalid("truncated PKCS#8 DER"))?;
        if tag != expected_tag {
            return Err(AuthError::Invalid("unexpected ASN.1 tag in PKCS#8 DER"));
        }
        let (&first_len, rest) = rest.split_first().ok_or(AuthError::Invalid("truncated PKCS#8 DER length"))?;
        let (len, rest) = if first_len < 0x80 {
            (usize::from(first_len), rest)
        } else {
            let count = usize::from(first_len & 0x7f);
            if count == 0 || count > 2 || rest.len() < count {
                return Err(AuthError::Invalid("invalid PKCS#8 DER length encoding"));
            }
            let (len_bytes, rest) = rest.split_at(count);
            if len_bytes[0] == 0 {
                return Err(AuthError::Invalid("non-minimal PKCS#8 DER length"));
            }
            let len = len_bytes.iter().fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
            if len < 0x80 {
                return Err(AuthError::Invalid("non-canonical PKCS#8 DER long length"));
            }
            (len, rest)
        };
        if rest.len() < len {
            return Err(AuthError::Invalid("truncated PKCS#8 DER value"));
        }
        let (value, next) = rest.split_at(len);
        Ok((value, Self(next)))
    }
}

/// Builds the Noise prologue binding each handshake to protocol version v1 and the exact carrier route.
#[must_use]
pub fn noise_prologue(route: &CarrierRoute) -> Vec<u8> {
    let label = route.label();
    let mut prologue = Vec::with_capacity(PROLOGUE_PREFIX.len() + label.len());
    prologue.extend_from_slice(PROLOGUE_PREFIX);
    prologue.extend_from_slice(label.as_bytes());
    prologue
}

fn noise_params() -> snow::params::NoiseParams {
    NOISE_PARAMS.parse().expect("invariant: NOISE_PARAMS is valid")
}

fn read_handshake_frame(handshake: &mut HandshakeState, msg: &[u8]) -> Result<(), AuthError> {
    if msg.len() != HANDSHAKE_MESSAGE_BYTES {
        return Err(AuthError::Crypto("invalid Noise NK handshake message length"));
    }
    let eph_slice = msg.get(..X25519_KEY_BYTES).ok_or(AuthError::Crypto("invalid Noise NK handshake length"))?;
    let eph: [u8; X25519_KEY_BYTES] =
        eph_slice.try_into().map_err(|_| AuthError::Crypto("invalid Noise NK ephemeral key length"))?;
    let _ = NoisePublicKey::from_raw_bytes(eph)?;
    let mut payload = [0u8; HANDSHAKE_MESSAGE_BYTES];
    let payload_len = handshake
        .read_message(msg, &mut payload)
        .map_err(|_| AuthError::Crypto("Noise NK handshake authentication failed"))?;
    if payload_len != 0 {
        return Err(AuthError::Crypto("unexpected non-empty Noise NK handshake payload"));
    }
    Ok(())
}

/// Initiator side of `Noise_NK_25519_ChaChaPoly_SHA256` (`flareway forward`).
pub struct NoiseInitiator {
    handshake: HandshakeState,
}

impl NoiseInitiator {
    pub fn new(server_pubkey: &NoisePublicKey, route: &CarrierRoute) -> Result<Self, AuthError> {
        let prologue = noise_prologue(route);
        let handshake = Builder::new(noise_params())
            .prologue(&prologue)
            .map_err(|_| AuthError::Crypto("failed to set Noise prologue"))?
            .remote_public_key(server_pubkey.raw_bytes())
            .map_err(|_| AuthError::Crypto("invalid remote X25519 public key"))?
            .build_initiator()
            .map_err(|_| AuthError::Crypto("failed to initialize Noise NK initiator"))?;
        Ok(Self { handshake })
    }

    /// Produces message 1 (`-> e, es`, 48 bytes).
    pub fn write_handshake_message(&mut self) -> Result<[u8; HANDSHAKE_MESSAGE_BYTES], AuthError> {
        let mut msg = [0u8; HANDSHAKE_MESSAGE_BYTES];
        let written = self
            .handshake
            .write_message(&[], &mut msg)
            .map_err(|_| AuthError::Crypto("failed to write Noise NK message 1"))?;
        if written != HANDSHAKE_MESSAGE_BYTES {
            return Err(AuthError::Crypto("unexpected Noise NK message 1 length"));
        }
        Ok(msg)
    }

    /// Consumes message 2 (`<- e, ee`, 48 bytes) and transitions into encrypted transport mode.
    pub fn read_handshake_response(mut self, msg: &[u8]) -> Result<NoiseTransport, AuthError> {
        read_handshake_frame(&mut self.handshake, msg)?;
        let transport = self
            .handshake
            .into_transport_mode()
            .map_err(|_| AuthError::Crypto("Noise NK initiator failed to enter transport mode"))?;
        Ok(NoiseTransport(transport))
    }
}

/// Responder side of `Noise_NK_25519_ChaChaPoly_SHA256` (`TcpOrigin`).
pub struct NoiseResponder {
    handshake: HandshakeState,
}

impl NoiseResponder {
    pub fn new(server_key: &NoisePrivateKey, route: &CarrierRoute) -> Result<Self, AuthError> {
        let prologue = noise_prologue(route);
        let handshake = Builder::new(noise_params())
            .prologue(&prologue)
            .map_err(|_| AuthError::Crypto("failed to set Noise prologue"))?
            .local_private_key(server_key.raw_bytes())
            .map_err(|_| AuthError::Crypto("invalid local X25519 private key"))?
            .build_responder()
            .map_err(|_| AuthError::Crypto("failed to initialize Noise NK responder"))?;
        Ok(Self { handshake })
    }

    /// Validates message 1 (`-> e, es`), emits message 2 (`<- e, ee`), and enters transport mode.
    pub fn respond(mut self, msg: &[u8]) -> Result<([u8; HANDSHAKE_MESSAGE_BYTES], NoiseTransport), AuthError> {
        read_handshake_frame(&mut self.handshake, msg)?;
        let mut reply = [0u8; HANDSHAKE_MESSAGE_BYTES];
        let reply_len = self
            .handshake
            .write_message(&[], &mut reply)
            .map_err(|_| AuthError::Crypto("failed to write Noise NK response"))?;
        if reply_len != HANDSHAKE_MESSAGE_BYTES {
            return Err(AuthError::Crypto("unexpected Noise NK response length"));
        }
        let transport = self
            .handshake
            .into_transport_mode()
            .map_err(|_| AuthError::Crypto("Noise NK responder failed to enter transport mode"))?;
        Ok((reply, NoiseTransport(transport)))
    }
}

/// Encrypted post-handshake Noise transport session.
pub struct NoiseTransport(TransportState);

impl NoiseTransport {
    /// Encrypts a non-empty TCP chunk up to `MAX_NOISE_PLAINTEXT_BYTES` into one Noise frame.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, AuthError> {
        if plaintext.is_empty() || plaintext.len() > MAX_NOISE_PLAINTEXT_BYTES {
            return Err(AuthError::Invalid("plaintext chunk exceeds Noise frame limits"));
        }
        let mut out = vec![0u8; plaintext.len() + AEAD_TAG_BYTES];
        let len = self
            .0
            .write_message(plaintext, &mut out)
            .map_err(|_| AuthError::Crypto("Noise transport encryption failed"))?;
        out.truncate(len);
        Ok(out)
    }

    /// Decrypts and authenticates a Noise transport frame back into plaintext bytes.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, AuthError> {
        if ciphertext.len() < AEAD_TAG_BYTES || ciphertext.len() > MAX_NOISE_MESSAGE_BYTES {
            return Err(AuthError::Crypto("Noise frame size out of bounds"));
        }
        let mut out = vec![0u8; ciphertext.len() - AEAD_TAG_BYTES];
        let len = self
            .0
            .read_message(ciphertext, &mut out)
            .map_err(|_| AuthError::Crypto("Noise frame authentication failed"))?;
        out.truncate(len);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8410_x25519_pkcs8_vectors_and_v2_validation() {
        // RFC 8410 §7 X25519 PKCS#8 v1 vector.
        let rfc8410_pem = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VuBCIEIHcHbQpzGKV91oh+6G+y2bH6Q9R8N4gW9P8U3K7l/8iB
-----END PRIVATE KEY-----
";
        let key = NoisePrivateKey::from_pem(rfc8410_pem).expect("rfc8410 v1 pem");
        assert!(format!("{key:?}").contains("[redacted]"));
        let roundtrip = NoisePrivateKey::from_pem(&key.to_pem()).expect("roundtrip pem");
        assert_eq!(key.public_key(), roundtrip.public_key());
        assert!(matches!(
            parse_private_key_pem(&key.to_pem()).expect("auto parse x25519"),
            ParsedPrivateKey::X25519(_)
        ));

        let ed = CarrierSigningKey::generate().expect("ed25519");
        let ed_pem = ed.to_pem().expect("ed pem");
        assert!(NoisePrivateKey::from_pem(&ed_pem).is_err(), "X25519 parser must reject Ed25519 PEM");
        assert!(matches!(parse_private_key_pem(&ed_pem).expect("auto parse ed25519"), ParsedPrivateKey::Ed25519(_)));

        // Construct RFC 8410 v2 OneAsymmetricKey with matching publicKey [1] BIT STRING.
        let pub_bytes = key.public_key().raw_bytes().to_owned();
        let mut v2_der = Vec::new();
        v2_der.extend_from_slice(&[0x30, 0x51]);
        v2_der.extend_from_slice(&[0x02, 0x01, 0x01]);
        v2_der.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e]);
        v2_der.extend_from_slice(&[0x04, 0x22, 0x04, 0x20]);
        v2_der.extend_from_slice(key.raw_bytes());
        v2_der.extend_from_slice(&[0x81, 0x21, 0x00]);
        v2_der.extend_from_slice(&pub_bytes);
        let parsed_v2 = NoisePrivateKey::from_pkcs8_der(&v2_der).expect("valid v2 der");
        assert_eq!(parsed_v2.public_key(), key.public_key());

        // Flip one bit in publicKey [1] and verify rejection.
        let mut bad_v2 = v2_der;
        let last = bad_v2.len() - 1;
        bad_v2[last] ^= 0x01;
        assert!(NoisePrivateKey::from_pkcs8_der(&bad_v2).is_err());
    }

    #[test]
    fn rejects_low_order_x25519_points_and_bad_pubkey_encodings() {
        let low_order_points: &[[u8; 32]] = &[
            [0u8; 32],
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda,
                0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
            ],
        ];
        for point in low_order_points {
            assert!(NoisePublicKey::from_raw_bytes(*point).is_err(), "low-order point must be rejected");
        }
        let valid = NoisePrivateKey::generate().expect("gen").public_key();
        let text = valid.to_string();
        assert!(text.starts_with("x25519:") && text.len() == 7 + 43);
        assert_eq!(text.parse::<NoisePublicKey>().expect("roundtrip"), valid);
        assert_eq!(valid.key_id().len(), 11);

        let mut non_canon = text.clone();
        let last = non_canon.pop().expect("43 chars") as u8;
        // Every canonical 43-char base64url string ends on an index divisible by 4; +1 ASCII sets an unused trailing bit.
        non_canon.push(char::from(last + 1));
        for bad in ["", "ed25519:aaaa", "x25519:short", &format!("{text}="), &non_canon] {
            assert!(bad.parse::<NoisePublicKey>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn noise_nk_handshake_transport_and_failure_modes() {
        let server_key = NoisePrivateKey::generate().expect("server key");
        let wrong_key = NoisePrivateKey::generate().expect("wrong key");
        let route_pg = CarrierRoute::Tcp("pg".into());
        let route_redis = CarrierRoute::Tcp("redis".into());

        // Successful handshake + bidirectional encryption/decryption.
        let mut client = NoiseInitiator::new(&server_key.public_key(), &route_pg).expect("init");
        let msg1 = client.write_handshake_message().expect("msg1");
        let responder = NoiseResponder::new(&server_key, &route_pg).expect("resp");
        let (msg2, mut server_tx) = responder.respond(&msg1).expect("respond");
        let mut client_tx = client.read_handshake_response(&msg2).expect("complete");

        let c1 = client_tx.encrypt(b"hello server").expect("enc 1");
        assert!(!c1.windows(12).any(|w| w == b"hello server"));
        assert_eq!(server_tx.decrypt(&c1).expect("dec 1"), b"hello server");

        let c2 = server_tx.encrypt(b"hello client").expect("enc 2");
        assert_eq!(client_tx.decrypt(&c2).expect("dec 2"), b"hello client");

        // Replay of earlier ciphertext frame fails AEAD nonce check.
        assert!(server_tx.decrypt(&c1).is_err(), "replayed Noise frame must fail");

        // 1-bit tamper fails AEAD authentication cleanly.
        let mut c3 = client_tx.encrypt(b"tamper check").expect("enc 3");
        c3[0] ^= 0x01;
        assert!(server_tx.decrypt(&c3).is_err());

        // Frame size boundary validation.
        assert!(client_tx.encrypt(&[]).is_err());
        assert!(client_tx.encrypt(&vec![0u8; MAX_NOISE_PLAINTEXT_BYTES + 1]).is_err());
        assert!(server_tx.decrypt(&[0u8; AEAD_TAG_BYTES - 1]).is_err());

        // Wrong server public key fails at responder.
        let mut bad_client = NoiseInitiator::new(&wrong_key.public_key(), &route_pg).expect("bad init");
        let bad_msg1 = bad_client.write_handshake_message().expect("bad msg1");
        assert!(NoiseResponder::new(&server_key, &route_pg).expect("resp").respond(&bad_msg1).is_err());

        // Route swap fails at prologue binding.
        let mut pg_client = NoiseInitiator::new(&server_key.public_key(), &route_pg).expect("pg init");
        let pg_msg1 = pg_client.write_handshake_message().expect("pg msg1");
        assert!(NoiseResponder::new(&server_key, &route_redis).expect("redis resp").respond(&pg_msg1).is_err());
    }
}
