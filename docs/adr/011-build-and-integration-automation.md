# ADR 011: Build gates, upstream drift and native release artifacts

**Status:** accepted design (2026-10-05); workflow execution pending.

## Decision

Provide four GitHub Actions workflows as local repository assets. Ordinary CI checks native Rust behavior on
Linux, Windows and macOS, the existing workerd runtime tests, Python formatting/lint and workflow syntax.
Pin Rust 1.98.1 and full action revisions, and consume the committed Cargo/Bun lockfiles.

Keep network-dependent work in separate weekly/manual workflows. Source drift compares selected current
cloudflared protocol, discovery, roots, configuration and broker files against reviewed commit `059f86a`.
Differences and network failures fail visibly; the baseline advances through a reviewed change rather than
automatic acknowledgement. Account-free edge tests exercise both protocols and fallback without account secrets
or email delivery. Serial test commands preserve their exit status through explicit Bash pipefail.

Release builds call the ordinary CI gates, then build on native x64/ARM64 Linux, Windows x64 and macOS ARM64
runners. Linux targets musl with the native compiler selected explicitly. Structured Cargo metadata supplies
the version; tag builds require an exact `v<version>` match. Native smoke tests precede archive/checksum uploads.
Artifact names include the run attempt so retried jobs preserve earlier output. Publishing remains a separate action.

## Consequences and limits

- The repository can contain all automation definitions before a GitHub remote is configured.
- Native runner builds avoid a new Docker/cross-compilation framework and exercise each executable on its host.
- Drift is a conservative source-change signal; it is neither a semantic compatibility proof nor a hosted-broker test.
- Scheduled checks require actual edge connectivity. Their failures are not converted into synthetic successes.
- Release archives include product documentation and the existing vendored notice. No project license is selected.
- No workflow, release matrix or new lint gate has been executed yet; verification was explicitly deferred.
  No GitHub upload, WSL/Docker build or release publication was performed.

## References

- [GitHub hosted runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
- [Rustup toolchain overrides](https://rust-lang.github.io/rustup/overrides.html)
- [Checkout v7.0.1](https://github.com/actions/checkout/tree/3d3c42e5aac5ba805825da76410c181273ba90b1)
- [Upload-artifact v7.0.1](https://github.com/actions/upload-artifact/tree/043fb46d1a93c77aae656e7c1c64a875d1fc6a0a)
- [Automation operations and pending checks](../CI.md)

## Superseded decisions (2026-11-23)

Adopting the `trusted-repo` baseline ([R28](../roadmap/R28.md#r28-adopt-trusted-repo-baseline)) updated three parts of this design while retaining native-runner builds, `--locked` / `--frozen-lockfile` reproducibility, and the separate weekly drift/live-edge checks:

- **License and packaging:** Adopted `MPL-2.0` (`LICENSE`, workspace `Cargo.toml` with `publish = false`), replacing the undecided license state (`R1`) and adding `cargo-deny` supply-chain enforcement (`deny.toml`).
- **Action references and compiler pin:** Moved toolchain pin to Rust `1.100.0`, added `windows-11-arm` to CI and `aarch64-pc-windows-msvc` to releases, and switched workflow `uses:` references from commit SHAs to current major tags (`@vN`) managed alongside daily grouped `.github/dependabot.yml` updates.
- **Attested release publication:** Replaced `release-builds.yml` with `release.yml`, adding `github-tag-action@v7` changelog/tagging driven by `Cargo.toml`, per-architecture smoke scripts (`.github/scripts/smoke-release.ps1` and `smoke-scenario.ps1`), Sigstore build-provenance attestations verified before publishing, and LF-guarded `SHA256SUMS.txt` verification (`sha256sum -c`).
