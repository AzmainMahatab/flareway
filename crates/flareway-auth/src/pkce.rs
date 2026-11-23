//! RFC 7636 S256 PKCE challenges and CLI loopback exchange payloads.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::carrier::{CarrierScope, CarrierToken, Subject};
use crate::{AuthError, Secret};

// Why: prevent browser redirects onto privileged ports on multi-user hosts or loopback services.
pub const MIN_LOOPBACK_PORT: u16 = 1024;
// Why: matches TICKET_TTL so an intercepted loopback authorization code expires quickly after use.
pub const CLI_CODE_TTL: Duration = Duration::from_secs(60);

const VERIFIER_RANDOM_BYTES: usize = 32;
const MIN_VERIFIER_BYTES: usize = 43;
const MAX_VERIFIER_BYTES: usize = 128;
const SHA256_BYTES: usize = 32;

/// Redacted RFC 7636 PKCE `code_verifier`.
#[derive(Clone)]
pub struct CodeVerifier(String);

impl CodeVerifier {
    pub fn generate() -> Result<Self, AuthError> {
        let mut bytes = [0u8; VERIFIER_RANDOM_BYTES];
        getrandom::fill(&mut bytes)?;
        Ok(Self(URL_SAFE_NO_PAD.encode(bytes)))
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn challenge(&self) -> CodeChallenge {
        let digest = Sha256::digest(self.0.as_bytes());
        CodeChallenge(URL_SAFE_NO_PAD.encode(digest))
    }
}

impl FromStr for CodeVerifier {
    type Err = AuthError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let valid = (MIN_VERIFIER_BYTES..=MAX_VERIFIER_BYTES).contains(&input.len())
            && input.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
        if !valid {
            return Err(AuthError::Invalid("PKCE code verifier must be 43 to 128 unreserved URL ASCII characters"));
        }
        Ok(Self(input.to_owned()))
    }
}

impl fmt::Debug for CodeVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CodeVerifier([redacted])")
    }
}

/// Canonical unpadded base64url `S256` PKCE `code_challenge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeChallenge(String);

impl CodeChallenge {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn matches_verifier(&self, verifier: &CodeVerifier) -> bool {
        let derived = verifier.challenge();
        derived.0.as_bytes().ct_eq(self.0.as_bytes()).into()
    }
}

impl FromStr for CodeChallenge {
    type Err = AuthError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let bytes =
            URL_SAFE_NO_PAD.decode(input).map_err(|_| AuthError::Invalid("invalid PKCE code challenge encoding"))?;
        if bytes.len() != SHA256_BYTES || URL_SAFE_NO_PAD.encode(&bytes) != input {
            return Err(AuthError::Invalid("PKCE code challenge must be a canonical 256-bit base64url digest"));
        }
        Ok(Self(input.to_owned()))
    }
}

/// Parameters registered on `GET /.flareway/auth/cli/start`.
#[derive(Debug, Clone)]
pub struct CliLoginRequest {
    pub loopback_port: u16,
    pub code_challenge: CodeChallenge,
    pub cli_state: Secret,
    pub scope: CarrierScope,
}

impl CliLoginRequest {
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.loopback_port < MIN_LOOPBACK_PORT {
            return Err(AuthError::Invalid("CLI loopback port must be 1024 or higher"));
        }
        Ok(())
    }
}

/// JSON request body posted to `POST /.flareway/auth/cli/exchange`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliExchangeRequest {
    pub code: String,
    pub code_verifier: String,
}

/// JSON response returned by `POST /.flareway/auth/cli/exchange`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliExchangeResponse {
    pub token: CarrierToken,
    pub sub: Subject,
    pub exp: u64,
    pub scopes: Vec<CarrierScope>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7636_appendix_b_vector_and_verification() {
        // RFC 7636 Appendix B test vector.
        let verifier: CodeVerifier =
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".parse().expect("valid rfc7636 verifier");
        let challenge = verifier.challenge();
        assert_eq!(challenge.as_str(), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let parsed: CodeChallenge = challenge.as_str().parse().expect("parse canonical challenge");
        assert!(parsed.matches_verifier(&verifier));
        assert!(format!("{verifier:?}").contains("[redacted]"));

        let generated = CodeVerifier::generate().expect("generate");
        assert!(generated.challenge().matches_verifier(&generated));
        assert!(!parsed.matches_verifier(&generated));
    }

    #[test]
    fn rejects_invalid_verifiers_non_canonical_challenges_and_privileged_ports() {
        for bad_verifier in ["short", &"x".repeat(42), &"x".repeat(129), &"a ".repeat(22), &"a+".repeat(22)] {
            assert!(bad_verifier.parse::<CodeVerifier>().is_err(), "{bad_verifier:?}");
        }
        let valid_challenge = CodeVerifier::generate().expect("v").challenge();
        // Mutate an unused trailing bit on a 32-byte (43-char) canonical base64url digest ('M'=12 -> 'N'=13).
        let non_canonical = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN";
        for bad_challenge in [
            "",
            "short",
            &format!("{}=", valid_challenge.as_str()),
            non_canonical,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa+",
        ] {
            assert!(bad_challenge.parse::<CodeChallenge>().is_err(), "{bad_challenge:?}");
        }

        let challenge = valid_challenge;
        let state = Secret::random().expect("state");
        for port in [0, 80, 443, 1023] {
            let req = CliLoginRequest {
                loopback_port: port,
                code_challenge: challenge.clone(),
                cli_state: state.clone(),
                scope: CarrierScope::All,
            };
            assert!(req.validate().is_err(), "port={port}");
        }
        let valid_req = CliLoginRequest {
            loopback_port: 1024,
            code_challenge: challenge,
            cli_state: state,
            scope: CarrierScope::Ssh,
        };
        valid_req.validate().expect("1024 is allowed");
    }
}
