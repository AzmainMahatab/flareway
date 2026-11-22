use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use clap::{Args, Subcommand};
use flareway_auth::carrier::{
    CarrierScope, MAX_TOKEN_TTL_SECS, Subject, TOKEN_ISSUER, TokenClaims, TokenId, mint_token, normalize_authority,
};

use crate::{auth_options, platform};

#[derive(Args)]
pub struct TokenArgs {
    #[command(subcommand)]
    command: TokenCommand,
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Mint a signed Ed25519 capability token (`x-flareway-carrier-token`).
    Mint(MintArgs),
}

#[derive(Args)]
struct MintArgs {
    /// Issuer PKCS#8 PEM private key file.
    #[arg(long, value_name = "PATH")]
    key_file: PathBuf,
    /// Relay hostname (optionally `host:port`) authorized by this token (`aud` claim).
    #[arg(long, value_name = "HOST")]
    host: String,
    /// Subject label written to `sub` (logged in audit events and matched by revocations).
    #[arg(long, value_name = "SUBJECT")]
    sub: Subject,
    /// Granted route scope (`ssh`, `tcp:<name>`, `tcp:*`, or `*`); repeat for multiple scopes.
    #[arg(long = "scope", value_name = "SCOPE", required = true)]
    scopes: Vec<CarrierScope>,
    /// Token lifetime (e.g. `300s`, `15m`, `4h`, `7d`; defaults to `24h`, max `365d`).
    #[arg(long, value_name = "DURATION", default_value = "24h", value_parser = parse_ttl)]
    ttl: Duration,
    /// Write the token atomically with private permissions instead of printing to stdout.
    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,
}

/// Mints scoped carrier capability tokens from an issuer signing key.
pub fn run(args: TokenArgs) -> anyhow::Result<()> {
    match args.command {
        TokenCommand::Mint(mint) => run_mint(&mint),
    }
}

fn run_mint(args: &MintArgs) -> anyhow::Result<()> {
    let key = auth_options::read_signing_key(&args.key_file)?;
    let aud = normalize_authority(&args.host)?;
    let iat = SystemTime::now().duration_since(UNIX_EPOCH).context("system clock predates the Unix epoch")?.as_secs();
    let exp = iat.checked_add(args.ttl.as_secs()).context("token expiry overflows Unix time")?;
    let scopes: Vec<CarrierScope> = args.scopes.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect();
    let jti = TokenId::random()?;
    let claims =
        TokenClaims { iss: TOKEN_ISSUER.to_owned(), aud, sub: args.sub.clone(), jti: jti.clone(), scopes, iat, exp };
    let token = mint_token(&key, &claims)?;
    if let Some(out) = &args.out {
        platform::write_atomic(out, format!("{}\n", token.expose()).as_bytes(), true)?;
        tracing::info!(sub = %args.sub, jti = %jti, exp, path = %out.display(), "minted carrier capability token");
    } else {
        tracing::info!(sub = %args.sub, jti = %jti, exp, "minted carrier capability token");
        // Why: without --out, the signed token is the command's stdout data output.
        println!("{}", token.expose());
    }
    Ok(())
}

fn parse_ttl(input: &str) -> anyhow::Result<Duration> {
    let trimmed = input.trim();
    anyhow::ensure!(trimmed.len() >= 2, "duration must end with s, m, h or d (e.g. 4h)");
    let (digits, unit) = trimmed.split_at(trimmed.len() - 1);
    let value: u64 = digits.parse().context("duration count must be a non-negative integer")?;
    let multiplier = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        _ => anyhow::bail!("duration unit must be s, m, h or d"),
    };
    let secs = value.checked_mul(multiplier).context("duration overflows")?;
    anyhow::ensure!(
        (1..=MAX_TOKEN_TTL_SECS).contains(&secs),
        "token TTL must be between 1s and 365d ({MAX_TOKEN_TTL_SECS}s)"
    );
    Ok(Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flareway_auth::carrier::{AccessPolicy, CarrierRoute, CarrierSigningKey, verify_token};

    #[test]
    fn parses_durations_and_rejects_zero_or_overlong_ttls() {
        assert_eq!(parse_ttl("45s").expect("s").as_secs(), 45);
        assert_eq!(parse_ttl("15m").expect("m").as_secs(), 900);
        assert_eq!(parse_ttl("4h").expect("h").as_secs(), 14_400);
        assert_eq!(parse_ttl("365d").expect("d").as_secs(), MAX_TOKEN_TTL_SECS);
        for bad in ["", "s", "0s", "366d", "-1h", "2w", "4.5h"] {
            assert!(parse_ttl(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn mint_writes_verifiable_token_file() {
        let dir = tempfile::tempdir().expect("dir");
        let issuer = CarrierSigningKey::generate().expect("issuer");
        let key_path = dir.path().join("issuer.key");
        platform::write_atomic(&key_path, issuer.to_pem().expect("pem").as_bytes(), true).expect("write key");
        let token_path = dir.path().join("alice.token");

        run_mint(&MintArgs {
            key_file: key_path,
            host: "Box.Example.Workers.Dev:443".into(),
            sub: "alice".parse().expect("sub"),
            scopes: vec![CarrierScope::Tcp("pg".into()), CarrierScope::Tcp("pg".into())],
            ttl: Duration::from_secs(3600),
            out: Some(token_path.clone()),
        })
        .expect("mint");

        let token = auth_options::read_carrier_token(&token_path).expect("read token");
        let mut policy = AccessPolicy::empty();
        policy.add_issuer(issuer.public_key()).expect("add issuer");
        let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_secs();
        let id = verify_token(token.expose(), "box.example.workers.dev", &CarrierRoute::Tcp("pg".into()), &policy, now)
            .expect("verify");
        assert_eq!(id.sub.as_ref().map(Subject::as_str), Some("alice"));
    }
}
