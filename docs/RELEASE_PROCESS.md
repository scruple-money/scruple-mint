# Release Process

`scruple-mint` releases follow the same verifiable engineering standards as [`scruple`](https://github.com/scruple-money/scruple/blob/master/docs/RELEASE_PROCESS.md): GPG-signed annotated Git tags, locked dependency trees, pinned toolchains and cryptographic primitives, Linux-only server builds (`x86_64` and `aarch64`), SHA-256 checksums, GitHub build provenance attestations, and maintainer GPG signatures before publication.

---

## 1. Versioning & SDK Pinning Policy

`scruple-mint` follows [Semantic Versioning](https://semver.org/):

- All six Rust workspace crates (`scruple-cash-core`, `scruple-cash-zk`, `scruple-mint-fed`, `scruple-mint-api`, `scruple-cash-wallet`, `scruple-cash-ffi`) and the Kotlin/Android SDK (`sdk/kotlin/build.gradle.kts`, publishing `money.scruple:scruple-cash-core` and `money.scruple:scruple-cash-android`) share the exact same version number in lockstep with the `vX.Y.Z` Git tag.
- Consensus- and interoperability-critical dependencies are pinned in [`Cargo.toml`](../Cargo.toml) (`sqisign-rs = "=0.6.1"`, `sqisign-verify = "=0.6.1"`, `winterfell = "=0.13.1"`, `winter-prover = "=0.13.1"`, `uniffi = "=0.29.5"`, `fips204 >= 0.5.2`) alongside a committed [`Cargo.lock`](../Cargo.lock) and [`rust-toolchain.toml`](../rust-toolchain.toml).
- Downstream Rust SDK consumers should pin to a GPG-verified release tag (e.g., `tag = "v0.2.0"`); Kotlin/Android SDK consumers should check out and verify the same signed Git tag (`git tag -v v0.2.0`) before running `./sdk/kotlin/scripts/build-native.sh` (which runs Cargo with `--locked`).

---

## 2. Pre-Release Checklist

Before tagging a release:

1. **Version Alignment:** Confirm `[workspace.package].version`, `[workspace.dependencies]` internal crate versions in [`Cargo.toml`](../Cargo.toml), `allprojects.version` in [`sdk/kotlin/build.gradle.kts`](../sdk/kotlin/build.gradle.kts), and SDK version examples in [`sdk/kotlin/README.md`](../sdk/kotlin/README.md) and [`docs/WALLET_INTEGRATION.md`](WALLET_INTEGRATION.md) all match `X.Y.Z`, and refresh [`Cargo.lock`](../Cargo.lock) (`cargo check --workspace --all-targets`).
2. **Changelog:** Move items from `[Unreleased]` in [`CHANGELOG.md`](../CHANGELOG.md) into a dated `[X.Y.Z]` section and update comparison links.
3. **Full Verification:**
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace --release --locked
   cargo deny check --hide-inclusion-graph
   ./sdk/kotlin/scripts/build-native.sh jvm
   git diff --exit-code -- sdk/kotlin/scruple-cash-core/src/generated
   (cd sdk/kotlin && ./gradlew :scruple-cash-core:test)
   ```
4. **Clean Working Tree:** Verify `git status` is clean and CI on `master` is green.

---

## 3. Tagging & Automated Draft Release

Create a GPG-signed annotated Git tag:

```bash
git tag -s v0.2.0 -m "Release v0.2.0"
git push origin master
git push origin v0.2.0
```

Pushing a `v*` tag triggers [`.github/workflows/release.yml`](../.github/workflows/release.yml), which:

1. Builds `scruple-mint` and `scruple-cash` in `--release --locked` mode for **Linux `x86_64`** and **Linux `aarch64`** inside pinned `ubuntu:22.04` (`glibc <= 2.35`).
2. Verifies `GLIBC <= 2.35` (no `GLIBC_PRIVATE`) via `readelf -V` and smoke-tests both binaries inside pinned `debian:bookworm`.
3. Packages portable `.tar.gz` archives and Debian/Ubuntu `.deb` server packages for both `amd64` and `arm64`.
4. Generates unified `SHA256SUMS.txt` across all Linux release artifacts.
5. Generates **GitHub Build Provenance Attestations** (`actions/attest-build-provenance`) for every artifact and `SHA256SUMS.txt`.
6. Creates a **draft** GitHub Release so maintainers can inspect, GPG-sign, and verify before publishing.

---

## 4. Maintainer Signing & Publication

Before publishing the draft release:

1. Download the release artifacts and `SHA256SUMS.txt` from the draft release.
2. Verify `sha256sum -c SHA256SUMS.txt` and inspect the provenance attestations and binaries built from the signed Git tag.
3. Sign `SHA256SUMS.txt` with the maintainer GPG key (detached ASCII-armored signature):
   ```bash
   gpg --armor --detach-sign --output SHA256SUMS.txt.asc SHA256SUMS.txt
   ```
4. Upload `SHA256SUMS.txt.asc` to the draft release, review the release notes, and publish the release.

---

## 5. How Users Verify a Release

Operators downloading prebuilt Linux server binaries should verify the SHA-256 checksum, GitHub build provenance attestation, and maintainer GPG signature:

```bash
# 1. Verify SHA-256 checksum
sha256sum --ignore-missing -c SHA256SUMS.txt

# 2. Verify GitHub Build Provenance Attestation (requires GitHub CLI `gh`)
gh attestation verify scruple-mint-v0.2.0-*.tar.gz --repo scruple-money/scruple-mint
gh attestation verify scruple-mint_0.2.0_*.deb --repo scruple-money/scruple-mint

# 3. Verify maintainer GPG signature
#    Expected fingerprint: 5D25 3CCE 56A9 C4D7 71F0 7181 017B 5EE0 BF31 899A
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
```
