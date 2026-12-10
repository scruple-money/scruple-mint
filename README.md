# scruple-mint

100% pure-Rust, 100% post-quantum federated eCash mint and multi-federation wallet stack for **Scruple (`XSL` / `℈`)**, implementing **[SIP-0002 v1.1](https://github.com/scruple-money/sips/blob/master/sip-0002.md)** directly over unmodified Scruple L1 (`xsl2:` M-of-N SQIsign multisig) settlement.

## Post-Quantum Architecture (SIP-0002 v1.1)

Every layer is **100% pure Rust** with **zero C/C++ build dependencies**, **zero classical elliptic curves**, **zero pairings**, and **zero trusted setup**:

| Layer | Primitive / Mechanism | Security Properties |
| --- | --- | --- |
| **L1 Vault Custody (`xsl2:`)** | **SQIsign Round-3 Level 1** (`sqisign-rs = "=0.6.1"`, 83 B pubkey, 176 B compressed sig) M-of-N multisig (`1 <= M <= N <= 15`) | Tiered **Cold Reserve (~90–95%, air-gapped QR `xslms1:p:`)** + rate-limited **Hot Payout Pool (~5–10%)** with isolated signer policy & circuit breaker; zero threshold DKG |
| **BFT Consensus & Root Attestations** | **NIST FIPS-204 ML-DSA-65** (`fips204`) | Sub-millisecond `$M$-of-$N$` epoch root attestations + clamped monotonic BFT `epoch_timestamp` consensus clock |
| **L2 Commitments, Nullifiers & Merkle Tree** | **BLAKE3** (`pure` feature, zero C/asm) over depth-28 append-only trees (`2^28` leaves/tree) | Domain-separated `note_id`, `cm`, `cm`-bound `nf` (immune to secret-reuse collisions), 75% auto-rotation + cross-tree swaps (`in_tree_id -> out_tree_id`) |
| **L2 Privacy & Value Conservation** | **Winterfell FRI STARK** (`suite_id = 0x01: PQ-STARK-BLAKE3`) | Full in-circuit BLAKE3 AIR verifying Merkle inclusion, `cm`-bound `nf`, strict `1 <= amount < 2^62`, exact 64-bit value conservation, and **`bind_digest`** constrained both in-circuit and in Fiat-Shamir |
| **Conditional Locks** | **SQIsign L1 P2PK** + **BLAKE3 HTLC** | Evaluated strictly against BFT `epoch_timestamp`; powers instant post-quantum cross-federation atomic swaps |
| **Bearer Notes & Seed Recovery** | `scashA...` (canonical LEB128 + 4-byte BLAKE3 checksum) + **24-word BIP-39** + **ChaCha20-Poly1305** | Mandatory swap-on-receipt, persisted monotonic HD counters (never reset on restore), padded/shuffled `/v1/restore` & `/v1/checkstate` + 1,024-leaf `/v1/merkle/subtree` privacy sync |
| **Confirmation-Gated Atomic Melts** | `UNPAID -> PENDING / AWAITING_REFILL -> BROADCAST -> CONFIRMED / REFUNDED` | Nullifiers remain `PENDING` until `>= standard_confirmations` (6 blocks), with FSS-RBF `bump_tx` retry and anti-zombie self-spend before clean un-spend (Path A) or refund-note mint (Path B) |

## Workspace Crates

| Crate | Binaries | Responsibilities |
| --- | --- | --- |
| [`crates/scruple-cash-core`](crates/scruple-cash-core) | — | Scruple `mainnet`/`testnet`/`devnet` params & Bech32m (`xsl`/`txsl`/`dxsl`), SQIsign L1 helpers, SIP-0002 BLAKE3 primitives, depth-28 Merkle tree, P2PK/HTLC locks, `scashA` binary codec, BIP-39 HD derivation & ChaCha20-Poly1305 hints, shared protocol/API types |
| [`crates/scruple-cash-zk`](crates/scruple-cash-zk) | — | Pure-Rust `suite_id = 0x01` full-BLAKE3-in-circuit Winterfell FRI STARK prover & verifier (`prove_swap_melt`, `verify_swap_melt`) |
| [`crates/scruple-mint-fed`](crates/scruple-mint-fed) | — | ACID `redb` federation engine, Hot/Cold `xsl2:` vault custody & `IsolatedHotSigner` circuit breaker, canonical Scruple L1 tx/FSS-RBF/QR builder, ML-DSA-65 BFT quorum & consensus clock, confirmation-gated melt state machine, L1 JSON-RPC client |
| [`crates/scruple-mint-api`](crates/scruple-mint-api) | `scruple-mint` | `axum` HTTP/JSON guardian gateway (`/v1/*`), parallel off-lock STARK pre-verification (`<= 64 KB` proof cap), per-IP rate limiting, background L1 sync & batched melt tasks |
| [`crates/scruple-cash-wallet`](crates/scruple-cash-wallet) | `scruple-cash` | Multi-federation wallet SDK & CLI with failover, ML-DSA-65 root attestation verification, per-federation soft caps, mandatory swap-on-receipt, privacy-padded sync/restore, and cross-federation PQ HTLC swaps |

## STARK Proving & Verification Benchmarks (`suite_id = 0x01`)

Measured in release mode (`cargo test --release -p scruple-cash-zk -- --nocapture --test-threads=1`), full in-circuit BLAKE3 AIR with depth-28 Merkle verification and `>= 100`-bit conjectured FRI security (all proofs stay within SIP-0002's `64 KiB` hard cap):

| Transaction Shape | Trace Rows | Prove Time | Verify Time | Proof Size |
| --- | ---: | ---: | ---: | ---: |
| 1-in, 0-out melt | `16,384` | `1,267.6 ms` | `2.62 ms` | `55,121 B` (`53.8 KB`) |
| 1-in, 1-out swap | `16,384` | `1,259.8 ms` | `1.51 ms` | `55,953 B` (`54.6 KB`) |
| 1-in, 2-out cross-tree swap | `32,768` | `2,432.2 ms` | `2.55 ms` | `59,595 B` (`58.2 KB`) |
| 4-in, 4-out max (`> 2^63` carry) | `65,536` | `4,737.5 ms` | `2.36 ms` | `64,011 B` (`62.5 KB`) |

## Transport & Deployment Note (Pure-Rust HTTP)

To keep the entire workspace **100% pure Rust with zero C/`ring`/`openssl` dependencies**, `scruple-mint` and `scruple-cash` speak plain HTTP directly. For any non-localhost deployment, run `scruple-mint` behind a **Tor `.onion` hidden service** or a **TLS 1.3 reverse proxy with post-quantum key exchange (`X25519MLKEM768`)** such as Caddy, nginx, or Envoy, and pass `--trust-forwarded-for` only when behind that trusted proxy.

## Quickstart

Build optimized release binaries (`target/release/scruple-mint` and `target/release/scruple-cash`):

```bash
cargo build --workspace --release
```

### 1. Devnet (`dxsl1...`, L1 RPC default `127.0.0.1:18332`)

Start a local `1-of-1` dev mint connected to a local Scruple `devnet` full node:

```bash
# Initialize data directory (outputs federation_id and offline cold seed backup once)
./target/release/scruple-mint \
  --network devnet \
  --mode single \
  --data-dir ./devnet-mint \
  --bind 127.0.0.1:3338 \
  init-federation

# Serve HTTP gateway + background L1 deposit sync & melt batcher
./target/release/scruple-mint \
  --network devnet \
  --data-dir ./devnet-mint \
  --rpc-url http://127.0.0.1:18332 \
  --rpc-cookie ~/.scruple/devnet/.cookie \
  --bind 127.0.0.1:3338 \
  serve
```

Use the `scruple-cash` wallet CLI on `devnet`:

```bash
# 1. Initialize 24-word BIP-39 wallet (back up the printed mnemonic!)
./target/release/scruple-cash --network devnet --wallet-dir ./alice-wallet init

# 2. Join the federation (verifies network, federation_id, and ML-DSA-65 root attestation)
./target/release/scruple-cash --network devnet --wallet-dir ./alice-wallet \
  join http://127.0.0.1:3338

# 3. Request an L1 dxsl1z... deposit quote (replace <FED_ID> with 64-hex federation_id)
./target/release/scruple-cash --network devnet --wallet-dir ./alice-wallet \
  mint-quote --fed-id <FED_ID> --amount 100000000

# 4. Send 1 XSL (100,000,000 grains) on Scruple L1 to the quoted address, then mint eCash
./target/release/scruple-cash --network devnet --wallet-dir ./alice-wallet \
  mint --fed-id <FED_ID> --quote-id <QUOTE_ID> --wait

# 5. Send an exact 25,000-grain scashA... bearer note (generates real STARK /v1/swap)
./target/release/scruple-cash --network devnet --wallet-dir ./alice-wallet \
  send --fed-id <FED_ID> --amount 25000 --memo "coffee"

# 6. Receiver immediately swaps on receipt into their own seed-derived secret
./target/release/scruple-cash --network devnet --wallet-dir ./bob-wallet \
  receive "scashA..."

# 7. Melt eCash back to a Scruple L1 Bech32m address (>= 5,000 grains DUST_FLOOR)
./target/release/scruple-cash --network devnet --wallet-dir ./bob-wallet \
  melt --fed-id <FED_ID> --address dxsl1p... --amount 20000 --speed batched

# 8. Check confirmation-gated melt status or restore from 24-word seed
./target/release/scruple-cash --network devnet --wallet-dir ./bob-wallet \
  melt-status --fed-id <FED_ID> --quote-id <MELT_QUOTE_ID>

./target/release/scruple-cash --network devnet --wallet-dir ./bob-restored \
  restore --mnemonic "word1 word2 ... word24" --federations http://127.0.0.1:3338
```

### 2. Testnet (`txsl1...`, L1 RPC default `127.0.0.1:28332`)

Initialize and run a `3-of-4` tiered Hot/Cold `txsl1z...` federation on Scruple `testnet`:

```bash
./target/release/scruple-mint \
  --network testnet \
  --mode federated \
  --guardians 4 \
  --threshold 3 \
  --hot-cap 50000000000 \
  --hourly-limit 5000000000 \
  --daily-limit 25000000000 \
  --data-dir ./testnet-mint \
  --bind 127.0.0.1:3338 \
  init-federation --public-url https://g1.testnet.example.com

./target/release/scruple-mint \
  --network testnet \
  --data-dir ./testnet-mint \
  --rpc-url http://127.0.0.1:28332 \
  --rpc-cookie ~/.scruple/testnet/.cookie \
  --bind 127.0.0.1:3338 \
  serve --trust-forwarded-for

# Wallet joining a multi-guardian testnet federation (automatic failover across URLs)
./target/release/scruple-cash --network testnet --wallet-dir ./testnet-wallet \
  join https://g1.testnet.example.com https://g2.testnet.example.com https://g3.testnet.example.com https://g4.testnet.example.com
```

### 3. Mainnet (`xsl1...`, L1 RPC default `127.0.0.1:18332`)

Initialize a production `5-of-7` (`f = 2`) tiered Hot/Cold `xsl1z...` federation (cold seeds are never written to online disk; air-gapped refills export `xslms1:p:` QR payloads compatible with Scruple's offline multisig signer):

```bash
./target/release/scruple-mint \
  --network mainnet \
  --mode federated \
  --guardians 7 \
  --threshold 5 \
  --hot-cap 50000000000 \
  --hourly-limit 5000000000 \
  --daily-limit 25000000000 \
  --data-dir /var/lib/scruple-mint/mainnet \
  --bind 127.0.0.1:3338 \
  init-federation --public-url https://g1.scruple.money --cold-pool-size 1000

./target/release/scruple-mint \
  --network mainnet \
  --data-dir /var/lib/scruple-mint/mainnet \
  --rpc-url http://127.0.0.1:18332 \
  --rpc-cookie ~/.scruple/mainnet/.cookie \
  --bind 127.0.0.1:3338 \
  serve --trust-forwarded-for

# Export an air-gapped Cold Reserve -> Hot Payout Pool refill transaction (JSON + xslms1:p: QR)
./target/release/scruple-mint \
  --network mainnet \
  --data-dir /var/lib/scruple-mint/mainnet \
  export-refill --amount 10000000000 --out ./refill-tx.json
```

### Post-Quantum Cross-Federation HTLC Swaps

```bash
# Receiver generates a BLAKE3 HTLC invoice (saves 32-byte preimage locally)
./target/release/scruple-cash --network devnet --wallet-dir ./bob-wallet \
  htlc-create --invoice --amount 10000

# Sender locks an HTLC scashA... note evaluated against BFT epoch_timestamp
./target/release/scruple-cash --network devnet --wallet-dir ./alice-wallet \
  htlc-create --fed-id <FED_ID> --amount 10000 \
  --htlc-digest <HTLC_DIGEST_HEX> --receiver-pk <BOB_SQISIGN_PK_166_HEX> --locktime-secs 600

# Receiver claims with preimage + SQIsign signature (or sender calls `htlc-refund` after locktime)
./target/release/scruple-cash --network devnet --wallet-dir ./bob-wallet \
  htlc-claim "scashA..." --preimage <PREIMAGE_HEX>
```

## Building, Linting & Testing

```bash
# Run full workspace test suite in release mode (includes real STARK proofs & live HTTP e2e tests)
cargo test --workspace --release

# Strict zero-warning Clippy lint across all workspace targets
cargo clippy --workspace --all-targets -- -D warnings
```

## License

MIT — see [LICENSE](LICENSE).
