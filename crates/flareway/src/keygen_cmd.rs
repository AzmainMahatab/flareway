use std::path::PathBuf;

use anyhow::ensure;
use clap::Args;
use flareway_auth::carrier::CarrierSigningKey;

use crate::{auth_options, platform};

#[derive(Args)]
pub struct KeygenArgs {
    /// Write a new Ed25519 PKCS#8 PEM private key to PATH.
    #[arg(long, value_name = "PATH", required_unless_present = "public_key", conflicts_with = "public_key")]
    out: Option<PathBuf>,
    /// Overwrite an existing private key file when used with --out.
    #[arg(long, requires = "out")]
    force: bool,
    /// Print the `ed25519:...` public key for an existing PKCS#8 PEM private key file.
    #[arg(long, value_name = "PATH")]
    public_key: Option<PathBuf>,
}

/// Generates an Ed25519 key pair or prints the public key of an existing PEM private key.
pub fn run(args: &KeygenArgs) -> anyhow::Result<()> {
    if let Some(path) = &args.public_key {
        let key = auth_options::read_signing_key(path)?;
        // Why: the formatted public key is the command's stdout data output.
        println!("{}", key.public_key());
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
    let key = CarrierSigningKey::generate()?;
    let pem = key.to_pem()?;
    platform::write_atomic(out, pem.as_bytes(), true)?;
    let pubkey = key.public_key();
    tracing::info!(path = %out.display(), kid = %pubkey.key_id(), "generated Ed25519 signing key");
    // Why: the formatted public key is the command's stdout data output.
    println!("{pubkey}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_writes_private_pem_refuses_clobber_and_extracts_matching_pubkey() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("nested").join("issuer.key");

        run(&KeygenArgs { out: Some(path.clone()), force: false, public_key: None }).expect("keygen");
        let first = auth_options::read_signing_key(&path).expect("read");
        assert!(run(&KeygenArgs { out: Some(path.clone()), force: false, public_key: None }).is_err());

        run(&KeygenArgs { out: None, force: false, public_key: Some(path.clone()) }).expect("show pub");

        run(&KeygenArgs { out: Some(path.clone()), force: true, public_key: None }).expect("force replace");
        let second = auth_options::read_signing_key(&path).expect("read replaced");
        assert_ne!(first.public_key(), second.public_key());
    }
}
