# Changelog

All notable changes to `scruple-mint` (SIP-0002 Post-Quantum Federated Scruple eCash Mint & SDKs) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1] - 2026-12-30

### Added
- **Zero-Downtime Scheduled Policy Updates (`scruple-mint-fed`, `scruple-mint-api`, PR #44):**
  - Added `scheduled_policy_updates` in `federation.json` and the `scruple-mint schedule-policy` CLI (`--at <YYYY-MM-DDTHH:MM:SSZ | UNIX>`, `--hot-cap`, `--max-total-deposits` / `--clear-max-total-deposits`, `--hourly-limit`, `--daily-limit`, `--refill-threshold`, `--min-mint`/`--max-mint`, `--min-melt`/`--max-melt`, `--enable-sha256-htlc`/`--disable-sha256-htlc`, `--list`, `--remove-at`, `--clear`, `--replace`, `--dry-run`) so multi-timezone operators can stage limit and feature-flag changes asynchronously and have all guardians activate them atomically on the exact BFT consensus clock (`state.epoch_timestamp >= activate_at_unix`) with zero downtime, identical `federation_id`, committed `policy_fingerprint`, proactive idle-mint `AdvanceClock` activation, and deterministic BFT log catch-up replay.

## [0.2.0] - 2026-12-27

First official GPG-verified release of `scruple-mint`, shipping lockstep `0.2.0` versions across all six Rust workspace crates (`scruple-cash-core`, `scruple-cash-zk`, `scruple-mint-fed`, `scruple-mint-api`, `scruple-cash-wallet`, `scruple-cash-ffi`) and the Kotlin/Android SDK (`money.scruple:scruple-cash-{core,android}:0.2.0`), with attested Linux `x86_64` and `aarch64` server packages (`.tar.gz` and `.deb`).

### Added
- **Multi-Server Distributed BFT Federation (`scruple-mint-fed`, `scruple-mint-api`):**
  - True multi-server `3M > 2N` BFT consensus (`init-guardian` -> `assemble-federation` -> `serve --peer-bind ...`) using NIST FIPS-204 ML-DSA-65 `Prepare`/`Commit`/`CommitQc` voting, durable equivocation locks, view-change failover, `/internal/v1/bft/log` catch-up, independent per-guardian L1 deposit/confirmation consensus, and distributed `M-of-N` partial SQIsign `xsl2:` melt signing.
  - Operator tooling for distributed governance CLI (`sign-governance`, `combine-governance`, `submit-governance`), deposit caps, policy fingerprinting, safe air-gapped Cold-to-Hot `xsl2:` refills with output verification, proof-of-reserves `/v1/reserves`, and bounded BFT/epoch pruning.
- **Pure-Rust Post-Quantum STARK Privacy (`scruple-cash-core`, `scruple-cash-zk`):**
  - `suite_id = 0x01` (`PQ-STARK-BLAKE3`) full-BLAKE3-in-circuit Winterfell FRI STARK prover and verifier (`<= 64 KiB` proof cap, `>= 100`-bit conjectured FRI security, depth-28 Merkle trees with 75% auto-rotation, `cm`-bound nullifiers, and `bind_digest` binding).
  - Conditional locks: SQIsign L1 P2PK (`0x01`), post-quantum BLAKE3 HTLC (`0x02`), and Lightning-compatible SHA-256 HTLC (`0x03`) with non-interactive claimed preimage disclosure via `/v1/checkstate` (PR #34, #37, #39).
  - Context-bound secrets (SIP-0002 §3.7), note `cm`/`nf` token inspection, and zero `refund_pk` irrevocable P2PK (PR #9).
- **Multi-Federation Wallet SDK & CLI (`scruple-cash-wallet`, `scruple-cash`):**
  - 24-word BIP-39 deterministic HD wallet with Argon2id + ChaCha20-Poly1305 encrypted persistence, cross-process wallet folder locking (`WalletStore::try_lock_wallet_dir`), multi-guardian failover, mandatory swap-on-receipt, write-ahead crash recovery, confirmation-gated atomic melts (Path A & Path B), and deterministic sent-token recovery (PR #26, #30).
  - **SIP-0003 Isolated Sub-Seed Wallets (`xslsubA...`):** One-way sub-seed derivation, primary-only slot provisioning, isolated device/agent wallets without storing the master 24-word phrase, and targeted recovery (PR #41).
  - **SIP-0002 §3.6 Prepared Receive Secrets:** Seedless bearer receive (`PreparedReceiveStore` / `ScruplePreparedReceiver`) with dead-WAL cleanup, restore recovery, and verified import on unlock (PR #42).
- **UniFFI & Kotlin / Android SDK (`scruple-cash-ffi`, `sdk/kotlin`):**
  - Coroutine-native Kotlin JVM (`money.scruple:scruple-cash-core:0.2.0`) and Android AAR (`money.scruple:scruple-cash-android:0.2.0`) SDKs with reactive `StateFlow<WalletSnapshot>`, Keystore-backed `ScrupleAndroidWallet`, SIP-0003 sub-seed wallets, prepared receive secrets, SHA-256 HTLCs, and claimed HTLC preimage lookup (PR #7, #21, #36, #38, #39, #41, #42).
- **Hardened Linux Server Release Pipeline & Supply-Chain Pinning:**
  - Added [`.github/workflows/release.yml`](.github/workflows/release.yml) building Linux `x86_64` and `aarch64` `.tar.gz` and `.deb` server releases inside pinned Ubuntu 22.04 (`glibc <= 2.35`), smoke-tested on Debian 12, with GitHub Build Provenance Attestations, unified `SHA256SUMS.txt`, and maintainer GPG signatures.
  - Added `rust-toolchain.toml` (`1.100.1`), `deny.toml` (`cargo-deny` advisory/license/ban/source CI job), SHA-pinned GitHub Actions, exact cryptographic & UniFFI dependency pins (`sqisign-rs`/`sqisign-verify = "=0.6.1"`, `winterfell`/`winter-prover = "=0.13.1"`, `uniffi = "=0.29.5"`, `fips204 >= 0.5.2`), `--locked` Kotlin native builds, and [`docs/RELEASE_PROCESS.md`](docs/RELEASE_PROCESS.md).

### Security
- **ML-DSA-65 Advisory Remediation (`RUSTSEC-2026-0707`):** Upgraded `fips204` from `0.5.0` to `0.5.2` (enforced as minimum `0.5.2` in workspace `Cargo.toml` so downstream SDK consumers cannot resolve vulnerable `0.5.0`/`0.5.1`).
- **Legacy Pre-SIP-0003 Wallet Slot Confirmation (#43):** Defaulted missing `subseed_allocation_confirmed` on pre-SIP-0003 `wallet.json` files to `false` and always serialize `true` explicitly for fresh `Wallet::init` wallets, preventing previously imported multi-device wallets from handing out colliding slot `1` sub-seeds without one-time confirmation.
- **Four Rounds of Pre-Mainnet & Adversarial Pen-Test Hardening:** Remediated findings across Rounds 1–4 including SQIsign mint-quote owner authentication (`scruple-ecash-mint-claim-v1`), distributed melt batch dispatch, smart hot-pool UTXO selection & relay fees, BFT determinism, `--force` key preservation, and wallet lock/overwrite guards (PR #1–#5, #8, #20, #22–#23, #27–#29, #31–#33).

[Unreleased]: https://github.com/scruple-money/scruple-mint/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/scruple-money/scruple-mint/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/scruple-money/scruple-mint/releases/tag/v0.2.0
