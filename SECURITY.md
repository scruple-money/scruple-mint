# Security Policy

> [!CAUTION]
> **`scruple-mint` is HIGHLY EXPERIMENTAL, UNAUDITED SOFTWARE for DEVNET and TESTNET use ONLY.**
> Do **NOT** deploy on Mainnet or deposit real `XSL` until extensive testing and independent cryptographic and security audits have been completed.

We take every security report seriously and treat STARK soundness, BFT quorum/consensus, `xsl2:` vault custody, melt atomicity, and wallet key-management vulnerabilities with the highest priority.

---

## Reporting a Vulnerability

**Do NOT open a public GitHub issue, pull request, or discussion for any security vulnerability.**

Please report security vulnerabilities exclusively through **GitHub Private Vulnerability Reporting**:

1. Go to the **Security** tab of [`scruple-money/scruple-mint`](https://github.com/scruple-money/scruple-mint/security/advisories/new).
2. Click **"Report a vulnerability"** to open a private security advisory directly with the maintainers.

### What to Include in a Report

To help us reproduce, triage, and patch the issue promptly, please include:

- **Affected crate / component:** e.g., `scruple-cash-core` (Bech32m, Merkle, locks, `scashA` codec, HD hints, `3M > 2N` quorum validation), `scruple-cash-zk` (BLAKE3 AIR constraints, Winterfell FRI prover/verifier, `bind_digest` binding), `scruple-mint-fed` (BFT quorum/clock, `redb` persistence, Hot/Cold `xsl2:` vaults, `IsolatedHotSigner`, confirmation-gated melt state machine, FSS-RBF), `scruple-mint-api` (HTTP router, rate limiting, off-lock verification), or `scruple-cash-wallet` (failover, attestation verification, swap-on-receipt, BIP-39 restore, HTLC swaps).
- **Commit hash & environment:** Exact commit/tag, target OS/architecture, Rust toolchain version, and network (`devnet` or `testnet`).
- **Impact assessment:** What an attacker can achieve (e.g., STARK soundness break / value inflation, `bind_digest` bypass / melt redirection, nullifier double-spend or collision, `3M > 2N` quorum split, Hot Pool rate-limit / circuit-breaker bypass, unauthorized cold/hot spend, remote gateway DoS/OOM, wallet seed/key leak, query-privacy deanonymization).
- **Reproduction steps or PoC:** Minimal unit/integration test case, malformed `scashA` or JSON payload, or trace/witness forgery script.

---

## Security Scope & Severity Classification

| Severity | Scope & Examples |
| --- | --- |
| **Critical** | STARK soundness break (forged Merkle membership, value inflation, zero-amount bypass, `>= 2^62` overflow, or `bind_digest` decoupling); nullifier double-spend or secret-reuse collision; BFT quorum split (`3M > 2N` bypass) or ML-DSA-65 attestation forgery; unauthorized `xsl2:` Cold/Hot vault spend or `IsolatedHotSigner` policy bypass; remote extraction of BIP-39 mnemonics, SQIsign keys, or note secrets. |
| **High** | Confirmation-gated melt atomicity break leading to lost user funds or double-value (including `change == 0` refund edge cases, anti-zombie race, or reorg divergence); P2PK/HTLC locktime bypass or consensus-clock manipulation; remote gateway panic, OOM, or CPU DoS bypassing the 64 KiB STARK proof cap / 256 KiB body cap / rate limiter; idempotency cache poisoning. |
| **Medium** | Privacy regressions in `/v1/merkle/subtree`, `/v1/checkstate`, or `/v1/restore` decoy padding; wallet soft-cap or cross-network Bech32m guard bypasses; local file-permission flaws on `guardian_keys.json` or `wallet.json`. |
| **Low** | Non-security UX/CLI edge cases, minor error-code inconsistencies, or localhost-only diagnostic leaks. |

---

## Response Timeline & Coordinated Disclosure

- **Acknowledgment:** Within **48 hours** of receiving a report.
- **Initial triage & severity assessment:** Within **5 business days**.
- **Remediation:** We will coordinate a fix and regression test before publishing a GitHub Security Advisory crediting the reporter (unless anonymity is requested).

---

## Supported Versions

During the experimental `0.1.x` phase (Devnet/Testnet only), only the `master` branch receives security fixes:

| Version | Supported |
| --- | --- |
| `0.1.x` (`master`) | Yes (Devnet/Testnet only) |
| Older snapshots | No |

---

## Safe Harbor

We support good-faith security research. If you test strictly against local `devnet` instances or your own isolated `testnet` federations, avoid disrupting other operators' nodes, do not attempt to access other users' funds or data, and report findings privately through GitHub Private Vulnerability Reporting, we will treat your research as authorized and will not pursue legal action.

---

## Operational Security Notes (Testnet & Devnet Operators)

- **Never run on Mainnet** while this software is experimental and unaudited.
- **Never expose plain HTTP publicly:** Front `scruple-mint` with a Tor `.onion` hidden service or a TLS 1.3 (`X25519MLKEM768`) reverse proxy (Caddy/nginx/Envoy).
- **Keep Cold Reserve seeds air-gapped:** `init-federation` intentionally omits cold private seeds from online `guardian_keys.json` (`0600`); store cold seeds strictly offline.
- **Keep Scruple L1 JSON-RPC bound to `127.0.0.1`** and protect `.cookie` (`0600`).
