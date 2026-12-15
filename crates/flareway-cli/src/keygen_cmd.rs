use std::path::PathBuf;

use anyhow::ensure;
use clap::{Args, ValueEnum};
use flareway_auth::carrier::CarrierSigningKey;
use flareway_auth::noise::{NoisePrivateKey, ParsedPrivateKey};

use crate::{auth_options, platform};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
enum KeyType {
    #[default]
    Ed25519,
    X25519,
}

#[derive(Args)]
pub struct KeygenArgs {
    /// Write a new PKCS#8 PEM private key to PATH.
    #[arg(long, value_name = "PATH", required_unless_present = "public_key", conflicts_with = "public_key")]
    out: Option<PathBuf>,
    /// Algorithm of the key written by --out (`ed25519` for carrier auth/signing, `x25519` for `--tcp` Noise E2E).
    #[arg(long = "type", value_enum, default_value_t = KeyType::Ed25519, requires = "out")]
    key_type: KeyType,
    /// Overwrite an existing private key file when used with --out.
    #[arg(long, requires = "out")]
    force: bool,
    /// Print the `ed25519:...` or `x25519:...` public key for an existing PKCS#8 PEM private key file.
    #[arg(long, value_name = "PATH")]
    public_key: Option<PathBuf>,
}

/// Generates an Ed25519 or X25519 key pair or prints the public key of an existing PEM private key.
pub fn run(args: &KeygenArgs) -> anyhow::Result<()> {
    if let Some(path) = &args.public_key {
        let formatted = match auth_options::read_private_key_auto(path)? {
            ParsedPrivateKey::Ed25519(key) => key.public_key().to_string(),
            ParsedPrivateKey::X25519(key) => key.public_key().to_string(),
        };
        // Why: the formatted public key is the command's stdout data output.
        println!("{formatted}");
        return Ok(());
    }
    let out = args.out.as_deref().expect("invariant: clap requires --out or --public-key");
    if !args.force {
        ensure!(
            !out.try_exists()?,
            "refusing to overwrite existing key file {}; pass --force to replace it",
            out.display()
        );
    }
    let formatted = match args.key_type {
        KeyType::Ed25519 => {
            let key = CarrierSigningKey::generate()?;
            let pem = key.to_pem()?;
            platform::write_atomic(out, pem.as_bytes(), true)?;
            let pubkey = key.public_key();
            tracing::info!(path = %out.display(), kid = %pubkey.key_id(), "generated Ed25519 signing key");
            pubkey.to_string()
        }
        KeyType::X25519 => {
            let key = NoisePrivateKey::generate()?;
            let pem = key.to_pem();
            platform::write_atomic(out, pem.as_bytes(), true)?;
            let pubkey = key.public_key();
            tracing::info!(path = %out.display(), kid = %pubkey.key_id(), "generated X25519 E2E encryption key");
            pubkey.to_string()
        }
    };
    // Why: the formatted public key is the command's stdout data output.
    println!("{formatted}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_writes_private_pem_refuses_clobber_and_extracts_matching_pubkey() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("nested").join("issuer.key");

        run(&KeygenArgs { out: Some(path.clone()), key_type: KeyType::Ed25519, force: false, public_key: None })
            .expect("keygen");
        let first = auth_options::read_signing_key(&path).expect("read");
        assert!(
            run(&KeygenArgs { out: Some(path.clone()), key_type: KeyType::Ed25519, force: false, public_key: None })
                .is_err()
        );

        run(&KeygenArgs { out: None, key_type: KeyType::Ed25519, force: false, public_key: Some(path.clone()) })
            .expect("show pub");

        run(&KeygenArgs { out: Some(path.clone()), key_type: KeyType::Ed25519, force: true, public_key: None })
            .expect("force replace");
        let second = auth_options::read_signing_key(&path).expect("read replaced");
        assert_ne!(first.public_key(), second.public_key());

        let x25519_path = dir.path().join("e2e.key");
        run(&KeygenArgs { out: Some(x25519_path.clone()), key_type: KeyType::X25519, force: false, public_key: None })
            .expect("x25519 keygen");
        let loaded = auth_options::read_noise_private_key(&x25519_path).expect("read x25519");
        assert!(loaded.public_key().to_string().starts_with("x25519:"));
        assert!(auth_options::read_signing_key(&x25519_path).is_err());
        run(&KeygenArgs { out: None, key_type: KeyType::Ed25519, force: false, public_key: Some(x25519_path) })
            .expect("auto detect x25519 pubkey");
    }
}
