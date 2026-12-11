# Contributing to `scruple-mint`

Thank you for your interest in contributing to **`scruple-mint`**, the 100% pure-Rust, 100% post-quantum reference implementation of [SIP-0002](https://github.com/scruple-money/sips/blob/master/sip-0002.md) for Scruple (`XSL` / `℈`).

> [!NOTE]
> `scruple-mint` is available for Mainnet, Testnet, and Devnet, but remains **experimental and unaudited**. Adversarial reviews, STARK circuit audits, fuzzing, and state-machine hardening contributions are especially welcome.

---

## Non-Negotiable Engineering Policies

1. **Pure-Rust Protocol & Server Crates — Minimal Native Footprint:**
   - Core protocol and server crates (`scruple-cash-core`, `scruple-cash-zk`, `scruple-mint-fed`, `scruple-mint-api`) MUST remain **100% pure Rust** with zero `ring`, `openssl`, `aws-lc-sys`, `cmake`, `bindgen`, `libsqlite3-sys`, or C/C++ FFI dependencies.
   - `blake3` MUST retain the `pure` feature so zero C/assembly files are compiled.
   - `scruple-cash-wallet` enables `reqwest` with `rustls-tls-webpki-roots` strictly for HTTPS (TLS 1.3) transport (`ring` is scoped solely to `rustls` TLS transport in the wallet client, never protocol cryptography).
2. **100% Post-Quantum — Zero Classical Elliptic Curves or Pairings:**
   - Do **not** introduce `secp256k1`, `k256`, `p256`, `curve25519`, `ed25519`, `blstrs`, `ark-bls*`, or any Shor-vulnerable primitive anywhere in the dependency graph (enforced in CI via `cargo tree`).
   - Permitted primitives: BLAKE3, Winterfell FRI STARKs, SQIsign Round-3 Level 1 (`sqisign-rs = "=0.6.1"`), NIST FIPS-204 ML-DSA-65 (`fips204`), and ChaCha20-Poly1305.
3. **Strict SIP-0002 v1.1 Alignment & `3M > 2N` Safety:**
   - All domain separation tags, `cm`-bound nullifiers, `bind_digest` in-circuit/Fiat-Shamir constraints, `scashA` checksums, and `3M > 2N` BFT quorum-intersection rules must match [`sip-0002.md`](https://github.com/scruple-money/sips/blob/master/sip-0002.md) bit-for-bit.
4. **Zero Panics on Untrusted Input:**
   - No HTTP request, `scashA` token, STARK proof, Merkle path, L1 RPC response, or persisted config may panic (`unwrap()` / `expect()` / unchecked indexing / integer overflow) on untrusted input.

---

## Workspace Map

| Crate | Scope | Sensitivity |
| --- | --- | --- |
| [`crates/scruple-cash-core`](crates/scruple-cash-core) | Network params, Bech32m, `3M > 2N` quorum validation, SQIsign L1, BLAKE3 primitives, depth-28 Merkle tree, P2PK/HTLC locks, `scashA` codec, BIP-39 hints, shared API types | **Protocol-critical** |
| [`crates/scruple-cash-zk`](crates/scruple-cash-zk) | Full-BLAKE3-in-circuit Winterfell FRI STARK AIR, trace builder, prover & verifier | **Soundness-critical** |
| [`crates/scruple-mint-fed`](crates/scruple-mint-fed) | ACID `redb` persistence, Hot/Cold `xsl2:` vault custody, `IsolatedHotSigner`, L1 tx/RBF/QR builder, ML-DSA-65 BFT & consensus clock, confirmation-gated melt state machine | **Custody & state-critical** |
| [`crates/scruple-mint-api`](crates/scruple-mint-api) | `axum` HTTP gateway, off-lock STARK pre-verification, per-IP rate limiter, background sync/melt tasks, `scruple-mint` CLI | **Security-critical** |
| [`crates/scruple-cash-wallet`](crates/scruple-cash-wallet) | Multi-federation wallet, failover, ML-DSA-65 attestation verification, privacy-padded sync/restore, HTLC swaps, `scruple-cash` CLI, adversarial integration tests | **Custody & privacy-critical** |

---

## Development Setup & Verification

### Prerequisites

- **Stable Rust** (`rustup` with `rustfmt` and `clippy` components — no C/C++ compiler required).

### Required Checks Before Opening a PR

Run all checks locally (these match [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```bash
# 1. Check code formatting
cargo fmt --all -- --check

# 2. Strict Clippy lints across all crates, binaries, and tests
cargo clippy --workspace --all-targets -- -D warnings

# 3. Run the full workspace test suite in release mode
#    (STARK proving and SQIsign verification are dramatically faster in --release)
cargo test --workspace --release

# 4. Verify zero classical elliptic-curve / native C TLS dependencies
cargo tree --workspace --edges normal,build
```

---

## Pull Request Process

1. **Report security issues privately:** Never open a public issue or PR for a vulnerability — see [`SECURITY.md`](SECURITY.md).
2. **Keep PRs focused and tested:**
   - Every bug fix **must** include a regression test that fails before the fix and passes after.
   - Changes touching `scruple-cash-zk`, `scruple-mint-fed`, or `scruple-cash-core` should include adversarial negative tests (tampered inputs, boundary values, concurrency races, overflow attempts).
3. **Update docs and specs:** Keep `README.md` (and [`scruple-money/sips`](https://github.com/scruple-money/sips) for wire/crypto changes) synchronized with code changes.
4. **Clear commit messages:** Use concise imperative subjects (e.g., `fix(fed): release UTXO reservations on Path A refund`).

---

## Code of Conduct

All participants must abide by our [Code of Conduct](CODE_OF_CONDUCT.md).
