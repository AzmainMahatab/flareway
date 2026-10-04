use std::str::FromStr;

use email_address::{EmailAddress, Options};

use crate::AuthError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailRule {
    Address(EmailAddress),
    Domain(String),
}

impl FromStr for MailRule {
    type Err = AuthError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let normalized = input.trim().to_ascii_lowercase();
        // Why: the broker policy contract caps each normalized rule at 320 bytes.
        if normalized.len() > 320 {
            return Err(AuthError::Invalid("email rule exceeds 320 bytes"));
        }
        if let Some(domain) = normalized.strip_prefix("*@") {
            let address = parse_address(&format!("recipient@{domain}"))?;
            if address.domain() != domain {
                return Err(AuthError::Invalid("invalid email domain rule"));
            }
            return Ok(Self::Domain(domain.to_owned()));
        }
        Ok(Self::Address(parse_address(&normalized)?))
    }
}

impl MailRule {
    #[must_use]
    pub fn allows(&self, address: &EmailAddress) -> bool {
        match self {
            Self::Address(allowed) => allowed == address,
            Self::Domain(domain) => address.domain() == domain,
        }
    }
}

pub fn parse_address(input: &str) -> Result<EmailAddress, AuthError> {
    if !input.is_ascii() || input.contains('*') {
        return Err(AuthError::Invalid("expected a bare ASCII email address"));
    }
    let options = Options::default().without_display_text().without_domain_literal();
    let address =
        EmailAddress::parse_with_options(input, options).map_err(|_| AuthError::Invalid("invalid email address"))?;
    if address.as_str() != input || address.domain().starts_with('[') {
        return Err(AuthError::Invalid("expected a bare email address with a DNS domain"));
    }
    Ok(address)
}
