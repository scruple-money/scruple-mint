use std::collections::BTreeSet;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CoreError, CoreResult};
use crate::params::{checked_amount_sum, validate_bft_quorum_numbers, validate_note_amount};
use crate::protocol::{GuardianDescriptor, MintOutputSpec, RecoveryHintEnvelope};

/// 256-bit hash / digest size in bytes.
pub const HASH_LEN: usize = 32;

/// 32-byte hash, commitment, nullifier, or secret digest.
pub type Hash32 = [u8; HASH_LEN];

/// 16-byte unlinkable recovery hint lookup tag.
pub type HintTag = [u8; 16];

/// Lock hash value for standard unconditional bearer notes (`[0u8; 32]`).
pub const BEARER_LOCK_HASH: Hash32 = [0u8; 32];

// --- Exact SIP-0002 v1.1 BLAKE3 Domain Separation Tags ---

pub const DOMAIN_FEDERATION: &[u8] = b"scruple-ecash-fed-v1";
pub const DOMAIN_NOTE_ID: &[u8] = b"scruple-ecash-noteid-v1";
pub const DOMAIN_COMMITMENT: &[u8] = b"scruple-ecash-cm-v1";
pub const DOMAIN_NULLIFIER: &[u8] = b"scruple-ecash-nf-v1";
pub const DOMAIN_MERKLE_LEAF: &[u8] = b"scruple-ecash-mleaf-v1";
pub const DOMAIN_MERKLE_NODE: &[u8] = b"scruple-ecash-mnode-v1";
pub const DOMAIN_SECRET: &[u8] = b"scruple-ecash-secret-v1";
pub const DOMAIN_HINT: &[u8] = b"scruple-ecash-hint-v1";
pub const DOMAIN_P2PK: &[u8] = b"scruple-ecash-p2pk-v1";
pub const DOMAIN_HTLC: &[u8] = b"scruple-ecash-htlc-v1";
pub const DOMAIN_SPEND: &[u8] = b"scruple-ecash-spend-v1";
pub const DOMAIN_TOKEN: &[u8] = b"scruple-ecash-token-v1";
pub const DOMAIN_BIND: &[u8] = b"scruple-ecash-bind-v1";

/// Context byte for `bind_digest` on `POST /v1/swap`.
pub const BIND_CONTEXT_SWAP: u8 = 0x01;
/// Context byte for `bind_digest` on `POST /v1/melt/xsl`.
pub const BIND_CONTEXT_MELT: u8 = 0x02;

/// Domain-separated BLAKE3-256 hash: `BLAKE3(domain || data)`.
pub fn blake3_domain(domain: &[u8], data: &[u8]) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Compute the hiding note identifier safe to share with the federation on mint:
///
/// `note_id = BLAKE3("scruple-ecash-noteid-v1" || secret_32)`
pub fn compute_note_id(secret: &Hash32) -> Hash32 {
    blake3_domain(DOMAIN_NOTE_ID, secret)
}

/// Compute a note commitment leaf preimage:
///
/// `cm = BLAKE3("scruple-ecash-cm-v1" || fed_id_32 || u32_le(tree_id) || u64_le(amount) || lock_hash_32 || note_id_32)`
///
/// Enforces strict SIP-0002 v1.1 amount bounds: `1 <= amount < 2^62`.
pub fn compute_commitment(
    fed_id: &Hash32,
    tree_id: u32,
    amount: u64,
    lock_hash: &Hash32,
    note_id: &Hash32,
) -> CoreResult<Hash32> {
    validate_note_amount(amount)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_COMMITMENT);
    hasher.update(fed_id);
    hasher.update(&tree_id.to_le_bytes());
    hasher.update(&amount.to_le_bytes());
    hasher.update(lock_hash);
    hasher.update(note_id);
    Ok(*hasher.finalize().as_bytes())
}

/// Compute a spend nullifier binding the exact commitment `cm` to prevent secret-reuse collisions:
///
/// `nf = BLAKE3("scruple-ecash-nf-v1" || fed_id_32 || u32_le(tree_id) || cm_32 || secret_32)`
pub fn compute_nullifier(fed_id: &Hash32, tree_id: u32, cm: &Hash32, secret: &Hash32) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_NULLIFIER);
    hasher.update(fed_id);
    hasher.update(&tree_id.to_le_bytes());
    hasher.update(cm);
    hasher.update(secret);
    *hasher.finalize().as_bytes()
}

/// Compute the Merkle tree leaf hash for a note commitment:
///
/// `merkle_leaf(cm) = BLAKE3("scruple-ecash-mleaf-v1" || cm_32)`
pub fn merkle_leaf_hash(cm: &Hash32) -> Hash32 {
    blake3_domain(DOMAIN_MERKLE_LEAF, cm)
}

/// Compute an internal Merkle tree node hash:
///
/// `merkle_node(left, right) = BLAKE3("scruple-ecash-mnode-v1" || left_32 || right_32)`
pub fn merkle_node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_MERKLE_NODE);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Compute the deterministic 32-byte `federation_id` per SIP-0002 v1.1 §5.1:
///
/// ```text
/// guardian_desc_i = u32_le(mldsa65_pk_i.len()) || mldsa65_pk_i
///                   || cold_sqisign_master_pk_i (83 B)
///                   || hot_sqisign_master_pk_i (83 B)
/// // sorted strictly ascending by mldsa65_pk_i
/// federation_id = BLAKE3("scruple-ecash-fed-v1" || u8(M) || u8(N) || u8(suite_id) || sorted_guardian_descriptors)
/// ```
pub fn compute_federation_id(
    threshold: u8,
    total: u8,
    suite_id: u8,
    guardians: &[GuardianDescriptor],
) -> CoreResult<Hash32> {
    validate_bft_quorum_numbers(threshold, total)?;
    if guardians.len() != total as usize {
        return Err(CoreError::InvalidFederation(format!(
            "guardian descriptor count {} != total {total}",
            guardians.len()
        )));
    }
    if suite_id == 0 {
        return Err(CoreError::InvalidFederation("suite_id cannot be 0".into()));
    }

    let mut sorted: Vec<&GuardianDescriptor> = guardians.iter().collect();
    for g in &sorted {
        if g.mldsa65_pk.is_empty() {
            return Err(CoreError::InvalidFederation(
                "guardian mldsa65_pk cannot be empty".into(),
            ));
        }
    }
    sorted.sort_by(|a, b| a.mldsa65_pk.cmp(&b.mldsa65_pk));
    for pair in sorted.windows(2) {
        if pair[0].mldsa65_pk == pair[1].mldsa65_pk {
            return Err(CoreError::InvalidFederation(
                "duplicate guardian mldsa65_pk".into(),
            ));
        }
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_FEDERATION);
    hasher.update(&[threshold, total, suite_id]);
    for g in sorted {
        hasher.update(&g.canonical_bytes());
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Compute the canonical `hints_hash` committed inside `bind_digest` per SIP-0002 v1.1 §3.4:
///
/// - If `recovery_hints.is_empty()`, returns `[0u8; 32]`.
/// - Otherwise `BLAKE3(u32_le(len) || for each hint: tag_16 || u32_le(ct.len()) || ct)`.
pub fn compute_hints_hash(recovery_hints: &[RecoveryHintEnvelope]) -> Hash32 {
    if recovery_hints.is_empty() {
        return [0u8; 32];
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(&(recovery_hints.len() as u32).to_le_bytes());
    for h in recovery_hints {
        hasher.update(&h.tag);
        hasher.update(&(h.ciphertext.len() as u32).to_le_bytes());
        hasher.update(&h.ciphertext);
    }
    *hasher.finalize().as_bytes()
}

/// Compute the canonical `bind_digest` for `POST /v1/swap` per SIP-0002 v1.1 §3.4:
///
/// `BLAKE3("scruple-ecash-bind-v1" || 0x01 || u32_le(request_id.len()) || request_id || hints_hash)`
pub fn compute_swap_bind_digest(
    request_id: &str,
    recovery_hints: &[RecoveryHintEnvelope],
) -> Hash32 {
    let hints_hash = compute_hints_hash(recovery_hints);
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_BIND);
    hasher.update(&[BIND_CONTEXT_SWAP]);
    hasher.update(&(request_id.len() as u32).to_le_bytes());
    hasher.update(request_id.as_bytes());
    hasher.update(&hints_hash);
    *hasher.finalize().as_bytes()
}

/// Compute the canonical `bind_digest` for `POST /v1/melt/xsl` per SIP-0002 v1.1 §3.4:
///
/// ```text
/// BLAKE3(
///     "scruple-ecash-bind-v1"
///     || 0x02
///     || u32_le(request_id.len()) || request_id
///     || u32_le(quote_id.len())   || quote_id
///     || u8(recipient_addr_version)
///     || recipient_addr_hash (32 B)
///     || u64_le(payout_amount_grains)
///     || refund_note_id (32 B)
///     || refund_lock_hash (32 B)
///     || hints_hash (32 B)
/// )
/// ```
#[allow(clippy::too_many_arguments)]
pub fn compute_melt_bind_digest(
    request_id: &str,
    quote_id: &str,
    recipient_addr_version: u8,
    recipient_addr_hash: &Hash32,
    payout_amount_grains: u64,
    refund_note_id: &Hash32,
    refund_lock_hash: &Hash32,
    recovery_hints: &[RecoveryHintEnvelope],
) -> Hash32 {
    let hints_hash = compute_hints_hash(recovery_hints);
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_BIND);
    hasher.update(&[BIND_CONTEXT_MELT]);
    hasher.update(&(request_id.len() as u32).to_le_bytes());
    hasher.update(request_id.as_bytes());
    hasher.update(&(quote_id.len() as u32).to_le_bytes());
    hasher.update(quote_id.as_bytes());
    hasher.update(&[recipient_addr_version]);
    hasher.update(recipient_addr_hash);
    hasher.update(&payout_amount_grains.to_le_bytes());
    hasher.update(refund_note_id);
    hasher.update(refund_lock_hash);
    hasher.update(&hints_hash);
    *hasher.finalize().as_bytes()
}

/// Compute the external SQIsign spend authorization digest for P2PK/HTLC input notes
/// per SIP-0002 v1.1 §3.5:
///
/// ```text
/// spend_digest = BLAKE3(
///     "scruple-ecash-spend-v1"
///     || federation_id (32 B)
///     || u32_le(in_tree_id)
///     || u32_le(out_tree_id)
///     || u8(k_in)  || nullifiers[0..k_in]
///     || u8(k_out) || out_commitments[0..k_out]
///     || u64_le(melt_amount)
///     || u64_le(fee)
///     || bind_digest (32 B)
/// )
/// ```
#[allow(clippy::too_many_arguments)]
pub fn compute_spend_digest(
    federation_id: &Hash32,
    in_tree_id: u32,
    out_tree_id: u32,
    nullifiers: &[Hash32],
    out_commitments: &[Hash32],
    melt_amount: u64,
    fee: u64,
    bind_digest: &Hash32,
) -> CoreResult<Hash32> {
    let k_in = u8::try_from(nullifiers.len())
        .map_err(|_| CoreError::OutOfBounds("too many nullifiers".into()))?;
    let k_out = u8::try_from(out_commitments.len())
        .map_err(|_| CoreError::OutOfBounds("too many output commitments".into()))?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_SPEND);
    hasher.update(federation_id);
    hasher.update(&in_tree_id.to_le_bytes());
    hasher.update(&out_tree_id.to_le_bytes());
    hasher.update(&[k_in]);
    for nf in nullifiers {
        hasher.update(nf);
    }
    hasher.update(&[k_out]);
    for cm in out_commitments {
        hasher.update(cm);
    }
    hasher.update(&melt_amount.to_le_bytes());
    hasher.update(&fee.to_le_bytes());
    hasher.update(bind_digest);
    Ok(*hasher.finalize().as_bytes())
}

/// Validate a `POST /v1/mint/xsl` output specification batch per SIP-0002 v1.1 §6.2:
///
/// - Rejects empty `outputs`.
/// - Enforces `1 <= amount < 2^62` on every output.
/// - Rejects duplicate `note_id`s within the batch.
/// - Verifies `sum(outputs.amount) == credited_grains`.
/// - Returns the computed commitment `cm` for each output in `(fed_id, tree_id)`.
pub fn validate_and_compute_mint_commitments(
    fed_id: &Hash32,
    tree_id: u32,
    credited_grains: u64,
    outputs: &[MintOutputSpec],
) -> CoreResult<Vec<Hash32>> {
    if outputs.is_empty() {
        return Err(CoreError::OutOfBounds(
            "mint outputs cannot be empty".into(),
        ));
    }
    let mut seen_note_ids = BTreeSet::new();
    let mut amounts = Vec::with_capacity(outputs.len());
    let mut commitments = Vec::with_capacity(outputs.len());
    for out in outputs {
        validate_note_amount(out.amount)?;
        if !seen_note_ids.insert(out.note_id) {
            return Err(CoreError::DuplicateNoteId);
        }
        amounts.push(out.amount);
        commitments.push(compute_commitment(
            fed_id,
            tree_id,
            out.amount,
            &out.lock_hash,
            &out.note_id,
        )?);
    }
    let total = checked_amount_sum(&amounts)?;
    if total != credited_grains {
        return Err(CoreError::OutOfBounds(format!(
            "mint output sum {total} != credited_grains {credited_grains}"
        )));
    }
    Ok(commitments)
}

/// Complete client-side representation of a SIP-0002 eCash note preimage.
/// Zeroizes `secret` automatically on drop.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Note {
    #[zeroize(skip)]
    pub fed_id: Hash32,
    #[zeroize(skip)]
    pub tree_id: u32,
    #[zeroize(skip)]
    pub amount: u64,
    #[zeroize(skip)]
    pub lock_hash: Hash32,
    pub secret: Hash32,
}

impl Note {
    pub fn new(
        fed_id: Hash32,
        tree_id: u32,
        amount: u64,
        lock_hash: Hash32,
        secret: Hash32,
    ) -> CoreResult<Self> {
        validate_note_amount(amount)?;
        Ok(Self {
            fed_id,
            tree_id,
            amount,
            lock_hash,
            secret,
        })
    }

    pub fn new_bearer(
        fed_id: Hash32,
        tree_id: u32,
        amount: u64,
        secret: Hash32,
    ) -> CoreResult<Self> {
        Self::new(fed_id, tree_id, amount, BEARER_LOCK_HASH, secret)
    }

    pub fn note_id(&self) -> Hash32 {
        compute_note_id(&self.secret)
    }

    pub fn commitment(&self) -> CoreResult<Hash32> {
        compute_commitment(
            &self.fed_id,
            self.tree_id,
            self.amount,
            &self.lock_hash,
            &self.note_id(),
        )
    }

    pub fn nullifier(&self) -> CoreResult<Hash32> {
        let cm = self.commitment()?;
        Ok(compute_nullifier(
            &self.fed_id,
            self.tree_id,
            &cm,
            &self.secret,
        ))
    }

    pub fn merkle_leaf(&self) -> CoreResult<Hash32> {
        Ok(merkle_leaf_hash(&self.commitment()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{ADDR_VERSION_SQISIGN_L1, SUITE_PQ_STARK_BLAKE3};
    use crate::sqisign::PK_LEN;

    #[test]
    fn commitment_nullifier_domain_separation_and_secret_reuse_safety() {
        let fed_id = [0x11u8; 32];
        let secret = [0x22u8; 32];
        let note_id = compute_note_id(&secret);

        assert!(compute_commitment(&fed_id, 0, 0, &BEARER_LOCK_HASH, &note_id).is_err());
        assert!(compute_commitment(&fed_id, 0, 1u64 << 62, &BEARER_LOCK_HASH, &note_id).is_err());

        // Binding `cm` into `nf` prevents nullifier collisions even on accidental secret reuse.
        let cm_100 = compute_commitment(&fed_id, 0, 100, &BEARER_LOCK_HASH, &note_id).unwrap();
        let cm_200 = compute_commitment(&fed_id, 0, 200, &BEARER_LOCK_HASH, &note_id).unwrap();
        assert_ne!(cm_100, cm_200);

        let nf_100 = compute_nullifier(&fed_id, 0, &cm_100, &secret);
        let nf_200 = compute_nullifier(&fed_id, 0, &cm_200, &secret);
        assert_ne!(nf_100, nf_200);

        // Cross-tree isolation.
        let cm_tree1 = compute_commitment(&fed_id, 1, 100, &BEARER_LOCK_HASH, &note_id).unwrap();
        assert_ne!(cm_100, cm_tree1);
        let nf_tree1 = compute_nullifier(&fed_id, 1, &cm_tree1, &secret);
        assert_ne!(nf_100, nf_tree1);
    }

    #[test]
    fn federation_id_excludes_mutable_urls_and_sorts_by_mldsa_pk() {
        let g1 = GuardianDescriptor {
            guardian_id: 1,
            name: "guardian-alpha".into(),
            url: "https://g1.example.com".into(),
            mldsa65_pk: vec![0x01; 32],
            cold_master_pk: [0x11; PK_LEN],
            hot_master_pk: [0x21; PK_LEN],
        };
        let mut g1_rotated_url = g1.clone();
        g1_rotated_url.url = "https://new-g1.example.org".into();
        let g2 = GuardianDescriptor {
            guardian_id: 2,
            name: "guardian-beta".into(),
            url: "https://g2.example.com".into(),
            mldsa65_pk: vec![0x02; 32],
            cold_master_pk: [0x12; PK_LEN],
            hot_master_pk: [0x22; PK_LEN],
        };

        let id1 =
            compute_federation_id(2, 2, SUITE_PQ_STARK_BLAKE3, &[g1.clone(), g2.clone()]).unwrap();
        let id2 =
            compute_federation_id(2, 2, SUITE_PQ_STARK_BLAKE3, &[g2, g1_rotated_url]).unwrap();
        assert_eq!(id1, id2);

        // Duplicate mldsa65_pk rejected.
        assert!(
            compute_federation_id(2, 2, SUITE_PQ_STARK_BLAKE3, &[g1.clone(), g1.clone()]).is_err()
        );

        // Unsafe BFT quorums (e.g. 2-of-3, 3-of-5) rejected by compute_federation_id.
        let mk_g = |id: u8| GuardianDescriptor {
            guardian_id: id,
            name: format!("g{id}"),
            url: format!("https://g{id}.example.com"),
            mldsa65_pk: vec![id + 1; 32],
            cold_master_pk: [0x10 + id; PK_LEN],
            hot_master_pk: [0x20 + id; PK_LEN],
        };
        let g3_set: Vec<_> = (0..3).map(mk_g).collect();
        assert!(compute_federation_id(2, 3, SUITE_PQ_STARK_BLAKE3, &g3_set).is_err());
        assert!(compute_federation_id(3, 3, SUITE_PQ_STARK_BLAKE3, &g3_set).is_ok());

        let g5_set: Vec<_> = (0..5).map(mk_g).collect();
        assert!(compute_federation_id(3, 5, SUITE_PQ_STARK_BLAKE3, &g5_set).is_err());
        assert!(compute_federation_id(4, 5, SUITE_PQ_STARK_BLAKE3, &g5_set).is_ok());

        // 1-of-1 passes numeric 3M > 2N check (mode check enforced via validate_federation_quorum).
        assert!(compute_federation_id(1, 1, SUITE_PQ_STARK_BLAKE3, &[g1]).is_ok());
    }

    #[test]
    fn bind_digest_and_spend_digest_detect_single_bit_changes() {
        let hint = RecoveryHintEnvelope {
            tag: [0x55u8; 16],
            ciphertext: vec![0xAA; 56],
        };
        let bd_swap = compute_swap_bind_digest("req_1", std::slice::from_ref(&hint));
        let bd_swap_other_req = compute_swap_bind_digest("req_2", std::slice::from_ref(&hint));
        let bd_swap_no_hints = compute_swap_bind_digest("req_1", &[]);
        assert_ne!(bd_swap, bd_swap_other_req);
        assert_ne!(bd_swap, bd_swap_no_hints);

        let bd_melt = compute_melt_bind_digest(
            "req_1",
            "q_1",
            ADDR_VERSION_SQISIGN_L1,
            &[0x33u8; 32],
            50_000,
            &[0u8; 32],
            &[0u8; 32],
            &[],
        );
        let bd_melt_redirect = compute_melt_bind_digest(
            "req_1",
            "q_1",
            ADDR_VERSION_SQISIGN_L1,
            &[0x34u8; 32],
            50_000,
            &[0u8; 32],
            &[0u8; 32],
            &[],
        );
        assert_ne!(bd_melt, bd_melt_redirect);
        assert_ne!(bd_swap, bd_melt);

        let sd1 = compute_spend_digest(
            &[0x01; 32],
            0,
            1,
            &[[0x10; 32]],
            &[[0x20; 32]],
            0,
            1,
            &bd_swap,
        )
        .unwrap();
        let sd2 = compute_spend_digest(
            &[0x01; 32],
            0,
            1,
            &[[0x10; 32]],
            &[[0x20; 32]],
            0,
            2,
            &bd_swap,
        )
        .unwrap();
        assert_ne!(sd1, sd2);
    }

    #[test]
    fn mint_outputs_validation_rejects_duplicates_zero_and_mismatch() {
        let fed = [0x99u8; 32];
        let o1 = MintOutputSpec {
            amount: 3_000,
            lock_hash: BEARER_LOCK_HASH,
            note_id: [0x01; 32],
            recovery_hint: None,
        };
        let o2 = MintOutputSpec {
            amount: 2_000,
            lock_hash: BEARER_LOCK_HASH,
            note_id: [0x02; 32],
            recovery_hint: None,
        };

        let cms = validate_and_compute_mint_commitments(&fed, 0, 5_000, &[o1.clone(), o2.clone()])
            .unwrap();
        assert_eq!(cms.len(), 2);
        assert_ne!(cms[0], cms[1]);

        // Duplicate note_id rejected.
        assert!(matches!(
            validate_and_compute_mint_commitments(&fed, 0, 6_000, &[o1.clone(), o1.clone()]),
            Err(CoreError::DuplicateNoteId)
        ));

        // Sum mismatch rejected.
        assert!(validate_and_compute_mint_commitments(&fed, 0, 4_999, &[o1, o2]).is_err());

        // Empty outputs rejected.
        assert!(validate_and_compute_mint_commitments(&fed, 0, 0, &[]).is_err());
    }
}
