use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::protocol::CustodyMode;

/// Human-readable currency name, ticker, Unicode symbol (U+2108), and base unit.
pub const NAME: &str = "Scruple";
pub const TICKER: &str = "XSL";
pub const SYMBOL: &str = "℈";
pub const BASE_UNIT: &str = "grains";

/// 1 full Scruple (℈ / XSL) in grains (8 decimal places).
pub const GRAINS_PER_SCRUPLE: u64 = 100_000_000;

/// Non-consensus mempool/relay & wallet dust floor: 0.00005 XSL (5,000 grains).
pub const DUST_FLOOR: u64 = 5_000;

/// Non-consensus mempool/relay & wallet standardness cap on outputs per L1 transaction.
pub const MAX_STANDARD_TX_OUTPUTS: usize = 64;

/// Minimum L1 transaction relay fee in grains per serialized byte (matches `scruple::params::MIN_RELAY_FEE_PER_BYTE`).
pub const MIN_RELAY_FEE_PER_BYTE: u64 = 1;

/// Maximum serialized Scruple L1 transaction size in bytes (matches `scruple::params::MAX_TX_SIZE`).
pub const MAX_L1_TX_SIZE: usize = 100_000;

/// Maximum number of cosigner public keys allowed in a Scruple v2 multisig address / auth entry.
pub const MAX_MULTISIG_KEYS: usize = 15;

/// Address version 1: SQIsign Round-3 Level 1 single-key (`xsl1...` / `xsl1:<64-hex>`).
pub const ADDR_VERSION_SQISIGN_L1: u8 = 1;

/// Address version 2: Native M-of-N SQIsign Round-3 Level 1 multisig (`xsl1z...` / `xsl2:<64-hex>`).
pub const ADDR_VERSION_MULTISIG_SQISIGN_L1: u8 = 2;

/// Protocol magic bytes for Scruple Mainnet P2P framing.
pub const P2P_MAGIC: [u8; 4] = *b"XSL1";
/// Protocol magic bytes for Scruple Testnet P2P framing.
pub const TESTNET_P2P_MAGIC: [u8; 4] = *b"XSLT";
/// Protocol magic bytes for Scruple Devnet P2P framing.
pub const DEVNET_P2P_MAGIC: [u8; 4] = *b"XSLD";

// --- SIP-0002 eCash protocol parameters ---

/// Normative v1 proof suite: Pure BLAKE3 + FRI STARK (128-bit PQ security).
pub const SUITE_PQ_STARK_BLAKE3: u8 = 0x01;
/// Reserved / mobile-optimized proof suite: Poseidon2 / algebraic PQ hash + BLAKE3 FRI transcript.
pub const SUITE_PQ_STARK_POSEIDON2: u8 = 0x02;
/// Reserved future proof suite: Lattice blind signatures.
pub const SUITE_PQ_LATTICE_BLINDSIG: u8 = 0x03;

/// Fixed commitment Merkle tree depth (`2^28 = 268,435,456` notes per `tree_id`).
pub const TREE_DEPTH: usize = 28;

/// Maximum leaf capacity of a single commitment Merkle tree (`2^28`).
pub const MAX_TREE_LEAVES: u32 = 1u32 << TREE_DEPTH;

/// Deterministic tree rotation trigger: 75% of tree capacity (`3 * 2^26 = 201,326,592`).
pub const TREE_ROTATION_THRESHOLD_LEAVES: u32 = (MAX_TREE_LEAVES / 4) * 3;

/// Number of historical BFT-committed anchor roots retained in the rolling validity window.
pub const ROLLING_ROOT_WINDOW: usize = 4_096;

/// Minimum valid eCash note amount in grains (zero-amount notes are strictly forbidden).
pub const MIN_NOTE_AMOUNT: u64 = 1;

/// Strict upper bound (exclusive) for any note amount, melt amount, or fee (`2^62`).
pub const MAX_NOTE_AMOUNT_EXCLUSIVE: u64 = 1u64 << 62;

/// Minimum and maximum input notes per swap or melt STARK transaction.
pub const MIN_SWAP_INPUTS: usize = 1;
pub const MAX_SWAP_INPUTS: usize = 4;

/// Maximum output notes per swap or melt STARK transaction.
pub const MAX_SWAP_OUTPUTS: usize = 4;

/// Maximum STARK proof size accepted by gateways (64 KiB).
pub const MAX_STARK_PROOF_BYTES: usize = 65_536;

/// Maximum nullifiers queried in a single `POST /v1/checkstate` batch.
pub const MAX_CHECKSTATE_BATCH: usize = 1_024;

/// Maximum hint tags queried in a single `POST /v1/restore` batch.
pub const MAX_RESTORE_BATCH: usize = 256;

/// Default BIP-39 gap limit when scanning deterministic recovery counters.
pub const DEFAULT_RESTORE_GAP_LIMIT: u32 = 200;

/// Returns `true` iff `v` is a consensus-supported Scruple L1 address version (`v1` or `v2`).
pub const fn is_supported_addr_version(v: u8) -> bool {
    v == ADDR_VERSION_SQISIGN_L1 || v == ADDR_VERSION_MULTISIG_SQISIGN_L1
}

/// Validates that an eCash note amount satisfies `1 <= amount < 2^62`.
pub fn validate_note_amount(amount: u64) -> CoreResult<u64> {
    if !(MIN_NOTE_AMOUNT..MAX_NOTE_AMOUNT_EXCLUSIVE).contains(&amount) {
        return Err(CoreError::InvalidAmount(amount));
    }
    Ok(amount)
}

/// Validates that a non-negative public circuit value (such as `melt_amount` or `fee`)
/// satisfies `0 <= value < 2^62`.
pub fn validate_non_negative_amount(value: u64) -> CoreResult<u64> {
    if value >= MAX_NOTE_AMOUNT_EXCLUSIVE {
        return Err(CoreError::InvalidAmount(value));
    }
    Ok(value)
}

/// Checked sum over a slice of amounts, ensuring no overflow.
pub fn checked_amount_sum(amounts: &[u64]) -> CoreResult<u64> {
    let mut total = 0u64;
    for &a in amounts {
        total = total.checked_add(a).ok_or(CoreError::AmountOverflow)?;
    }
    Ok(total)
}

/// Return the minimum BFT-safe threshold `M` satisfying the quorum-intersection invariant
/// `3M > 2N` (`M >= floor(2N / 3) + 1`) for `1 <= guardians_total <= MAX_MULTISIG_KEYS` (`15`).
///
/// Returns `None` if `guardians_total == 0` or `guardians_total > MAX_MULTISIG_KEYS`.
pub const fn min_bft_threshold(guardians_total: u8) -> Option<u8> {
    if guardians_total == 0 || (guardians_total as usize) > MAX_MULTISIG_KEYS {
        return None;
    }
    Some(((2 * (guardians_total as usize)) / 3 + 1) as u8)
}

/// Validate that `(threshold, guardians_total)` satisfies `1 <= threshold <= guardians_total <= 15`
/// and the strict BFT quorum-intersection invariant **`3M > 2N`**.
///
/// Rejects unsafe quorums such as `2-of-3`, `2-of-4`, `3-of-5`, `4-of-7`, and `1-of-5` where
/// Byzantine faults could otherwise split quorums and double-spend.
pub fn validate_bft_quorum_numbers(threshold: u8, guardians_total: u8) -> CoreResult<()> {
    let Some(min_m) = min_bft_threshold(guardians_total) else {
        return Err(CoreError::InvalidFederation(format!(
            "guardian count {guardians_total} out of range 1..={MAX_MULTISIG_KEYS}"
        )));
    };
    if threshold == 0 || threshold > guardians_total {
        return Err(CoreError::InvalidFederation(format!(
            "threshold {threshold} out of range 1..={guardians_total}"
        )));
    }
    if 3 * (threshold as usize) <= 2 * (guardians_total as usize) {
        return Err(CoreError::InvalidFederation(format!(
            "unsafe BFT quorum {threshold}-of-{guardians_total}: requires strict 3M > 2N (minimum safe threshold for N={guardians_total} is M={min_m})"
        )));
    }
    Ok(())
}

/// Validate a federation's `(mode, threshold, guardians_total)` per SIP-0002 v1.1 §5.1:
///
/// - `1 <= guardians_total <= MAX_MULTISIG_KEYS` (`15`)
/// - `CustodyMode::SingleNodeDev` requires strictly `threshold == 1 && guardians_total == 1`
/// - `CustodyMode::FederatedXsl2Tiered` requires `guardians_total >= 2`, `threshold <= guardians_total`,
///   and strictly `3M > 2N` (`threshold >= floor(2N / 3) + 1`).
pub fn validate_federation_quorum(
    mode: CustodyMode,
    threshold: u8,
    guardians_total: u8,
) -> CoreResult<()> {
    if guardians_total == 0 || (guardians_total as usize) > MAX_MULTISIG_KEYS {
        return Err(CoreError::InvalidFederation(format!(
            "guardian count {guardians_total} out of range 1..={MAX_MULTISIG_KEYS}"
        )));
    }
    match mode {
        CustodyMode::SingleNodeDev => {
            if threshold != 1 || guardians_total != 1 {
                return Err(CoreError::InvalidFederation(format!(
                    "single-operator mode requires 1-of-1 quorum, got {threshold}-of-{guardians_total}"
                )));
            }
            Ok(())
        }
        CustodyMode::FederatedXsl2Tiered => {
            if guardians_total < 2 {
                return Err(CoreError::InvalidFederation(
                    "federated xsl2: mode requires at least 2 guardians (use single-operator mode for 1-of-1)"
                        .into(),
                ));
            }
            validate_bft_quorum_numbers(threshold, guardians_total)
        }
    }
}

/// Scruple L1 network identifier (`mainnet`, `testnet`, `devnet`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Mainnet,
    Testnet,
    Devnet,
}

impl Network {
    /// Canonical BIP-350 Bech32m human-readable prefix (`"xsl"`, `"txsl"`, `"dxsl"`).
    pub const fn hrp(self) -> &'static str {
        match self {
            Self::Mainnet => "xsl",
            Self::Testnet => "txsl",
            Self::Devnet => "dxsl",
        }
    }

    /// Parse a Bech32m HRP into its Scruple `Network`.
    pub fn from_hrp(hrp: &str) -> Option<Self> {
        match hrp {
            "xsl" => Some(Self::Mainnet),
            "txsl" => Some(Self::Testnet),
            "dxsl" => Some(Self::Devnet),
            _ => None,
        }
    }

    /// Canonical lowercase network name (`"mainnet"`, `"testnet"`, `"devnet"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Devnet => "devnet",
        }
    }

    /// Network parameters matching `scruple/src/params.rs` bit-for-bit.
    pub const fn params(self) -> NetworkParams {
        NetworkParams::for_network(self)
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Network {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mainnet" | "main" => Ok(Self::Mainnet),
            "testnet" | "test" => Ok(Self::Testnet),
            "devnet" | "dev" => Ok(Self::Devnet),
            other => Err(CoreError::InvalidAddress(format!(
                "unknown Scruple network {other:?} (expected mainnet, testnet, or devnet)"
            ))),
        }
    }
}

/// Scruple L1 per-network parameters matching `scruple/src/params.rs` bit-for-bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkParams {
    pub network: Network,
    pub hrp: &'static str,
    pub target_block_time_secs: u64,
    pub coinbase_maturity: u64,
    pub p2p_magic: [u8; 4],
    pub default_p2p_port: u16,
    pub default_rpc_port: u16,
    pub default_standard_confirmations: u64,
    pub default_fast_confirmations: u64,
}

impl NetworkParams {
    pub const fn for_network(network: Network) -> Self {
        match network {
            Network::Mainnet => Self {
                network,
                hrp: "xsl",
                target_block_time_secs: 300,
                coinbase_maturity: 24,
                p2p_magic: P2P_MAGIC,
                default_p2p_port: 18333,
                default_rpc_port: 18332,
                default_standard_confirmations: 6,
                default_fast_confirmations: 2,
            },
            Network::Testnet => Self {
                network,
                hrp: "txsl",
                target_block_time_secs: 300,
                coinbase_maturity: 6,
                p2p_magic: TESTNET_P2P_MAGIC,
                default_p2p_port: 28333,
                default_rpc_port: 28332,
                default_standard_confirmations: 6,
                default_fast_confirmations: 2,
            },
            Network::Devnet => Self {
                network,
                hrp: "dxsl",
                target_block_time_secs: 300,
                coinbase_maturity: 2,
                p2p_magic: DEVNET_P2P_MAGIC,
                default_p2p_port: 18333,
                default_rpc_port: 18332,
                default_standard_confirmations: 2,
                default_fast_confirmations: 1,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_params_match_scruple_l1() {
        let main = NetworkParams::for_network(Network::Mainnet);
        let test = NetworkParams::for_network(Network::Testnet);
        let dev = NetworkParams::for_network(Network::Devnet);

        assert_eq!(main.hrp, "xsl");
        assert_eq!(test.hrp, "txsl");
        assert_eq!(dev.hrp, "dxsl");

        assert_eq!(main.default_rpc_port, 18332);
        assert_eq!(test.default_rpc_port, 28332);
        assert_eq!(dev.default_rpc_port, 18332);

        assert_eq!(main.default_p2p_port, 18333);
        assert_eq!(test.default_p2p_port, 28333);
        assert_eq!(dev.default_p2p_port, 18333);

        assert_eq!(main.p2p_magic, *b"XSL1");
        assert_eq!(test.p2p_magic, *b"XSLT");
        assert_eq!(dev.p2p_magic, *b"XSLD");

        assert_eq!(DUST_FLOOR, 5_000);
        assert_eq!(MAX_STANDARD_TX_OUTPUTS, 64);
        assert_eq!(MIN_RELAY_FEE_PER_BYTE, 1);
        assert_eq!(MAX_L1_TX_SIZE, 100_000);
        assert_eq!(MAX_MULTISIG_KEYS, 15);
        assert_eq!(GRAINS_PER_SCRUPLE, 100_000_000);
        assert_eq!(TREE_DEPTH, 28);
        assert_eq!(MAX_TREE_LEAVES, 268_435_456);
    }

    #[test]
    fn amount_bounds_enforce_strict_nonzero_and_62_bit_limit() {
        assert!(validate_note_amount(0).is_err());
        assert_eq!(validate_note_amount(1).unwrap(), 1);
        assert_eq!(
            validate_note_amount(MAX_NOTE_AMOUNT_EXCLUSIVE - 1).unwrap(),
            (1u64 << 62) - 1
        );
        assert!(validate_note_amount(MAX_NOTE_AMOUNT_EXCLUSIVE).is_err());
        assert!(validate_note_amount(u64::MAX).is_err());

        assert_eq!(validate_non_negative_amount(0).unwrap(), 0);
        assert!(validate_non_negative_amount(MAX_NOTE_AMOUNT_EXCLUSIVE).is_err());
    }

    #[test]
    fn bft_quorum_validation_enforces_strict_3m_gt_2n_across_all_sizes() {
        assert_eq!(min_bft_threshold(0), None);
        assert_eq!(min_bft_threshold(16), None);
        assert_eq!(min_bft_threshold(u8::MAX), None);

        let expected_min: [(u8, u8); 15] = [
            (1, 1),
            (2, 2),
            (3, 3),
            (4, 3),
            (5, 4),
            (6, 5),
            (7, 5),
            (8, 6),
            (9, 7),
            (10, 7),
            (11, 8),
            (12, 9),
            (13, 9),
            (14, 10),
            (15, 11),
        ];

        for (n, min_m) in expected_min {
            assert_eq!(min_bft_threshold(n), Some(min_m));
            // Exhaustive check for all m in 0..=n+1.
            for m in 0..=(n + 1) {
                let expected_ok = m >= min_m && m <= n;
                assert_eq!(
                    validate_bft_quorum_numbers(m, n).is_ok(),
                    expected_ok,
                    "validate_bft_quorum_numbers({m}, {n})"
                );
                if n >= 2 {
                    assert_eq!(
                        validate_federation_quorum(CustodyMode::FederatedXsl2Tiered, m, n).is_ok(),
                        expected_ok,
                        "FederatedXsl2Tiered({m}, {n})"
                    );
                }
            }
        }

        // Explicit unsafe quorums must be rejected.
        for (m, n) in [
            (2, 3),
            (2, 4),
            (3, 5),
            (4, 7),
            (1, 5),
            (6, 10),
            (8, 13),
            (10, 15),
        ] {
            assert!(validate_bft_quorum_numbers(m, n).is_err());
            assert!(validate_federation_quorum(CustodyMode::FederatedXsl2Tiered, m, n).is_err());
        }

        // Explicit safe federated quorums must pass.
        for (m, n) in [
            (2, 2),
            (3, 3),
            (3, 4),
            (4, 5),
            (5, 6),
            (5, 7),
            (7, 10),
            (9, 13),
            (11, 15),
        ] {
            assert!(validate_federation_quorum(CustodyMode::FederatedXsl2Tiered, m, n).is_ok());
        }

        // Mode-specific guards: SingleNodeDev requires strictly 1-of-1; FederatedXsl2Tiered forbids N == 1.
        assert!(validate_federation_quorum(CustodyMode::SingleNodeDev, 1, 1).is_ok());
        assert!(validate_federation_quorum(CustodyMode::SingleNodeDev, 0, 1).is_err());
        assert!(validate_federation_quorum(CustodyMode::SingleNodeDev, 2, 2).is_err());
        assert!(validate_federation_quorum(CustodyMode::SingleNodeDev, 3, 4).is_err());
        assert!(validate_federation_quorum(CustodyMode::SingleNodeDev, 1, 0).is_err());
        assert!(validate_federation_quorum(CustodyMode::FederatedXsl2Tiered, 1, 1).is_err());
        assert!(validate_federation_quorum(CustodyMode::FederatedXsl2Tiered, 11, 16).is_err());
    }
}
