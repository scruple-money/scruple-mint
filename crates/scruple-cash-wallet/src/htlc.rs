//! Post-quantum cross-federation atomic HTLC swap orchestration (BLAKE3 + SQIsign Level 1)
//! per SIP-0002 §7.1: Alice (Fed A) -> Liquidity Router (Fed A & Fed B) -> Bob (Fed B).

use serde::{Deserialize, Serialize};

use scruple_cash_core::{
    compute_commitment, compute_htlc_digest, compute_note_id, Hash32, LockDescriptor,
    NullifierState, TokenV1,
};

use crate::error::{WalletError, WalletResult};
use crate::wallet::{HtlcInvoice, Wallet};

/// Outcome of a trustless post-quantum cross-federation HTLC swap across two federations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossFedHtlcSwapResult {
    pub fed_a_id: String,
    pub fed_b_id: String,
    pub htlc_digest_hex: String,
    pub preimage_hex: String,
    pub alice_to_router_token: String,
    pub router_to_bob_token: String,
    pub bob_received_grains: u64,
    pub router_claimed_grains: u64,
}

/// Execute a complete 100% post-quantum cross-federation atomic HTLC swap (SIP-0002 §7.1):
///
/// 1. Bob generates a fresh random 32-byte preimage `P` and invoice `(htlc_digest, bob_pk)`.
/// 2. Alice locks `amount_grains + routing_fee_grains` on **Federation A** to `(htlc_digest, router_pk, locktime_a, alice_pk)`.
/// 3. Router verifies Alice's HTLC note on Federation A (`checkstate == UNSPENT`, lock descriptor matches
///    `htlc_digest` and `router_pk`, sufficient locktime margin), then locks `amount_grains` on
///    **Federation B** to `(htlc_digest, bob_pk, locktime_b, router_pk)` with `locktime_b < locktime_a`.
/// 4. Bob claims Federation B's HTLC note via STARK `/v1/swap` by revealing `P` + SQIsign signature.
/// 5. Router learns `P` and claims Alice's Federation A HTLC note via STARK `/v1/swap` + SQIsign signature.
#[allow(clippy::too_many_arguments)]
pub async fn cross_fed_htlc_swap(
    alice: &mut Wallet,
    router: &mut Wallet,
    bob: &mut Wallet,
    fed_a_id: &Hash32,
    fed_b_id: &Hash32,
    amount_grains: u64,
    routing_fee_grains: u64,
    fed_a_locktime_secs: u64,
    fed_b_locktime_secs: u64,
) -> WalletResult<CrossFedHtlcSwapResult> {
    if fed_a_id == fed_b_id {
        return Err(WalletError::InvalidArgument(
            "cross-federation HTLC swap requires two distinct federations".into(),
        ));
    }
    if fed_a_locktime_secs <= fed_b_locktime_secs {
        return Err(WalletError::Htlc(format!(
            "Fed A locktime ({fed_a_locktime_secs}s) must strictly exceed Fed B locktime ({fed_b_locktime_secs}s)"
        )));
    }

    // 1. Bob creates invoice `(htlc_digest, bob_pk)` and keeps preimage secret.
    let (invoice, preimage): (HtlcInvoice, Hash32) = bob.htlc_create_invoice(amount_grains)?;
    let htlc_digest = compute_htlc_digest(&preimage);
    let bob_pk = bob.sqisign_pubkey();
    let router_pk = router.sqisign_pubkey();

    // 2. Alice swaps on Federation A into an HTLC note locked to Router.
    let alice_lock_amount = amount_grains
        .checked_add(routing_fee_grains)
        .ok_or_else(|| WalletError::InvalidArgument("HTLC lock amount overflow".into()))?;
    let (alice_send, alice_htlc_lock) = alice
        .htlc_create_note(
            fed_a_id,
            alice_lock_amount,
            htlc_digest,
            router_pk,
            fed_a_locktime_secs,
            "cross-fed HTLC leg A",
        )
        .await?;

    // 3. Router independently verifies Alice's HTLC token on Federation A (checksum, lock terms,
    //    Merkle subtree inclusion, and padded `/v1/checkstate == UNSPENT`).
    let decoded_a = TokenV1::decode_string(&alice_send.token)?;
    if decoded_a.fed_id != *fed_a_id || decoded_a.notes.len() != 1 {
        return Err(WalletError::Htlc(
            "invalid Alice HTLC token federation or note count".into(),
        ));
    }
    let cn_a = &decoded_a.notes[0];
    if cn_a.amount < alice_lock_amount {
        return Err(WalletError::Htlc(
            "Alice HTLC note amount below agreed lock amount".into(),
        ));
    }
    let lock_desc_a = LockDescriptor::from_bytes(
        cn_a.lock_desc
            .as_deref()
            .ok_or_else(|| WalletError::Htlc("Alice HTLC token missing lock_desc".into()))?,
    )?;
    match &lock_desc_a {
        LockDescriptor::Htlc(h)
            if h.htlc_digest == htlc_digest && h.receiver_pk == router_pk => {}
        _ => {
            return Err(WalletError::Htlc(
                "Alice HTLC lock_desc does not match expected htlc_digest/router_pk".into(),
            ));
        }
    }
    let cm_a = compute_commitment(
        fed_a_id,
        cn_a.tree_id,
        cn_a.amount,
        &alice_htlc_lock.lock_hash(),
        &compute_note_id(&cn_a.secret),
    )?;
    let _ = router
        .fetch_verified_path_via_subtree(fed_a_id, cn_a.tree_id, cn_a.leaf_index, &cm_a)
        .await?;
    let nf_a = scruple_cash_core::compute_nullifier(fed_a_id, cn_a.tree_id, &cm_a, &cn_a.secret);
    let states_a = router
        .checkstate_private(fed_a_id, cn_a.tree_id, &[nf_a])
        .await?;
    if states_a.first().copied() != Some(NullifierState::Unspent) {
        return Err(WalletError::Htlc(
            "Alice HTLC note is not UNSPENT on Federation A".into(),
        ));
    }

    // Router creates matching shorter-locktime HTLC note on Federation B locked to Bob.
    let (router_send, _router_htlc_lock) = router
        .htlc_create_note(
            fed_b_id,
            amount_grains,
            htlc_digest,
            bob_pk,
            fed_b_locktime_secs,
            "cross-fed HTLC leg B",
        )
        .await?;

    // 4. Bob claims Federation B HTLC note by revealing `preimage` + SQIsign signature.
    let (bob_note, _bob_swap) = bob.htlc_claim(&router_send.token, preimage).await?;

    // 5. Router observes `preimage` from Bob's claim and claims Alice's Federation A HTLC note.
    let (router_note, _router_swap) = router.htlc_claim(&alice_send.token, preimage).await?;

    Ok(CrossFedHtlcSwapResult {
        fed_a_id: hex::encode(fed_a_id),
        fed_b_id: hex::encode(fed_b_id),
        htlc_digest_hex: invoice.htlc_digest_hex,
        preimage_hex: hex::encode(preimage),
        alice_to_router_token: alice_send.token,
        router_to_bob_token: router_send.token,
        bob_received_grains: bob_note.amount,
        router_claimed_grains: router_note.amount,
    })
}
