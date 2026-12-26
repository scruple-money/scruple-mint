//! End-to-end integration tests for outgoing eCash sent-token persistence, claim detection,
//! self-reclaim, crash recovery (`recover_pending`), and BIP-39 deterministic seed recovery
//! of unclaimed outgoing sent tokens with zero mint server changes.

mod common;

use std::sync::{Arc, Mutex};

use common::{
    fault_interceptor, fund_wallet, honest_interceptor, respond_json, spawn_live_federation,
    spawn_multi_proxy_fed, spawn_single_proxy_fed, InterceptFn, ProxyFault,
};
use scruple_cash_core::{
    compute_htlc_digest, CheckStateResponse, MonotonicCounterTracker, Network, NullifierState,
    RestoreResponse, TokenV1,
};
use scruple_cash_wallet::{SentTokenState, Wallet, WalletError};
use scruple_mint_fed::ScrupleCashZkVerifier;

#[tokio::test]
async fn sent_token_outbox_claim_detection_reclaim_dismiss_and_lock_guards() {
    let fed = spawn_live_federation(Network::Devnet, 131).await;
    let fed_id = fed.fed_id;

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();

    let (mut alice, _) = Wallet::init(
        alice_dir.path(),
        Network::Devnet,
        Some("outbox-pass".into()),
        None,
    )
    .unwrap();
    let (mut bob, _) = Wallet::init(bob_dir.path(), Network::Devnet, None, None).unwrap();

    alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    bob.join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();

    fund_wallet(&fed, &mut alice, 300_000).await;

    // 1. Send #1 (40,000 grains) -> persisted atomically as Unclaimed with send_counter = 0.
    let send1 = alice.send(&fed_id, 40_000, "coffee").await.unwrap();
    assert_eq!(send1.sent_id, send1.swap.request_id);
    assert!(alice.data().pending_sends.is_empty());

    let outbox1 = alice.sent_tokens(Some(&fed_id));
    assert_eq!(outbox1.len(), 1);
    assert_eq!(outbox1[0].id, send1.sent_id);
    assert_eq!(outbox1[0].token, send1.token);
    assert_eq!(outbox1[0].amount_grains, 40_000);
    assert_eq!(outbox1[0].fee_grains, 1);
    assert_eq!(outbox1[0].memo, "coffee");
    assert_eq!(outbox1[0].state, SentTokenState::Unclaimed);
    assert_eq!(outbox1[0].send_counter, Some(0));
    assert!(!outbox1[0].has_lock_descriptor);
    assert_eq!(alice.balances()[0].unclaimed_sent_grains, 40_000);

    // Unclaimed sent tokens MUST NOT be accidentally dismissed.
    let dismiss_err = alice.dismiss_sent_token(&send1.sent_id).unwrap_err();
    assert!(matches!(dismiss_err, WalletError::InvalidArgument(_)));
    assert_eq!(alice.sent_tokens(Some(&fed_id)).len(), 1);

    // 2. Send #2 (30,000 grains) -> send_counter = 1, newest-first ordering in sent_tokens().
    let send2 = alice.send(&fed_id, 30_000, "lunch").await.unwrap();
    let outbox2 = alice.sent_tokens(Some(&fed_id));
    assert_eq!(outbox2.len(), 2);
    assert_eq!(outbox2[0].id, send2.sent_id);
    assert_eq!(outbox2[0].send_counter, Some(1));
    assert_eq!(outbox2[1].id, send1.sent_id);
    assert_eq!(alice.balances()[0].unclaimed_sent_grains, 70_000);

    // 3. Reclaim Send #2 back into Alice's own spendable balance.
    let bal_before_reclaim = alice.balance_for_federation(&fed_id);
    let (reclaimed_note, _swap) = alice.reclaim_sent_token(&send2.sent_id).await.unwrap();
    assert_eq!(reclaimed_note.amount, 29_999); // 30,000 - 1 grain swap fee
    assert_eq!(
        alice.balance_for_federation(&fed_id),
        bal_before_reclaim + 29_999
    );
    assert_eq!(
        alice.data().sent_tokens[&send2.sent_id].state,
        SentTokenState::ReclaimedBySelf
    );
    assert_eq!(alice.balances()[0].unclaimed_sent_grains, 40_000);

    // Reopen from disk to verify persistence, then check double-reclaim rejection & terminal dismiss.
    let mut alice = Wallet::open(
        alice_dir.path(),
        Network::Devnet,
        Some("outbox-pass".into()),
    )
    .unwrap();
    assert_eq!(
        alice.data().sent_tokens[&send2.sent_id].state,
        SentTokenState::ReclaimedBySelf
    );
    let double_reclaim_err = alice.reclaim_sent_token(&send2.sent_id).await.unwrap_err();
    assert!(matches!(
        double_reclaim_err,
        WalletError::InvalidArgument(_)
    ));
    assert!(alice.dismiss_sent_token(&send2.sent_id).unwrap());
    assert!(!alice.dismiss_sent_token(&send2.sent_id).unwrap());

    // 4. Send #3 (20,000 grains): Bob claims it -> `sync_sent_token_states` detects ClaimedByRecipient.
    let send3 = alice.send(&fed_id, 20_000, "tea").await.unwrap();
    let (bob_note3, _) = bob.receive(&send3.token).await.unwrap();
    assert_eq!(bob_note3.amount, 19_999);

    let updated = alice.sync_sent_token_states(&fed_id).await.unwrap();
    assert_eq!(updated, 1);
    assert_eq!(
        alice.data().sent_tokens[&send3.sent_id].state,
        SentTokenState::ClaimedByRecipient
    );
    assert_eq!(
        alice.data().sent_tokens[&send1.sent_id].state,
        SentTokenState::Unclaimed
    );
    // Second sync is a no-op.
    assert_eq!(alice.sync_sent_token_states(&fed_id).await.unwrap(), 0);
    assert!(alice.dismiss_sent_token(&send3.sent_id).unwrap());

    // 5. Bob claims Send #1 BEFORE Alice syncs -> `reclaim_sent_token` hits 409, quorum-checks
    //    nullifier, transitions Send #1 to `ClaimedByRecipient`, leaves zero stale pending_receives,
    //    and returns a clear "already claimed by recipient" error!
    let (bob_note1, _) = bob.receive(&send1.token).await.unwrap();
    assert_eq!(bob_note1.amount, 39_999);

    let reclaim_claimed_err = alice.reclaim_sent_token(&send1.sent_id).await.unwrap_err();
    assert!(
        reclaim_claimed_err
            .to_string()
            .to_ascii_lowercase()
            .contains("already claimed by recipient"),
        "expected 'already claimed by recipient' error, got: {reclaim_claimed_err}"
    );
    assert_eq!(
        alice.data().sent_tokens[&send1.sent_id].state,
        SentTokenState::ClaimedByRecipient
    );
    assert!(
        alice.data().pending_receives.is_empty(),
        "claimed-by-recipient reclaim must not leave stale pending_receives"
    );
    // Verify state persisted on disk.
    let alice_reloaded = Wallet::open(
        alice_dir.path(),
        Network::Devnet,
        Some("outbox-pass".into()),
    )
    .unwrap();
    assert_eq!(
        alice_reloaded.data().sent_tokens[&send1.sent_id].state,
        SentTokenState::ClaimedByRecipient
    );
    assert!(alice.dismiss_sent_token(&send1.sent_id).unwrap());

    // 6. Locked (HTLC) send: persisted with `has_lock_descriptor == true`, rejected by bearer
    //    `reclaim_sent_token()`, and cleanly marked `ReclaimedBySelf` when refunded via `htlc_refund()`.
    let preimage = [0x42u8; 32];
    let htlc_digest = compute_htlc_digest(&preimage);
    let (htlc_send, htlc_lock) = alice
        .htlc_create_note(
            &fed_id,
            25_000,
            htlc_digest,
            bob.sqisign_pubkey(),
            60,
            "htlc-outbox",
        )
        .await
        .unwrap();
    let htlc_rec = &alice.data().sent_tokens[&htlc_send.sent_id];
    assert!(htlc_rec.has_lock_descriptor);
    assert_eq!(htlc_rec.state, SentTokenState::Unclaimed);

    let locked_reclaim_err = alice
        .reclaim_sent_token(&htlc_send.sent_id)
        .await
        .unwrap_err();
    assert!(matches!(
        locked_reclaim_err,
        WalletError::InvalidArgument(_)
    ));
    assert_eq!(
        alice.data().sent_tokens[&htlc_send.sent_id].state,
        SentTokenState::Unclaimed
    );

    // Advance consensus timestamp past locktime -> `htlc_refund()` reclaims AND updates outbox state!
    fed.engine
        .set_consensus_timestamp_for_test(htlc_lock.locktime + 1)
        .unwrap();
    let (refunded_note, _) = alice.htlc_refund(&htlc_send.token).await.unwrap();
    assert_eq!(refunded_note.amount, 24_999);
    assert_eq!(
        alice.data().sent_tokens[&htlc_send.sent_id].state,
        SentTokenState::ReclaimedBySelf
    );
}

#[tokio::test]
async fn recover_pending_resumes_interrupted_send_and_persists_sent_token() {
    let fault: Arc<Mutex<Option<ProxyFault>>> = Arc::new(Mutex::new(None));
    let fed = spawn_single_proxy_fed(
        Network::Devnet,
        132,
        ScrupleCashZkVerifier,
        fault_interceptor(Arc::clone(&fault)),
    )
    .await;
    let fed_id = fed.fed_id;

    let alice_dir = tempfile::tempdir().unwrap();
    let (mut alice, _) = Wallet::init(
        alice_dir.path(),
        Network::Devnet,
        Some("crash-pass".into()),
        None,
    )
    .unwrap();
    alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    fund_wallet(&fed, &mut alice, 200_000).await;

    // Inject one-shot connection drop AFTER upstream commits `/v1/swap`.
    *fault.lock().unwrap() = Some(ProxyFault::DropAfterCommit("/v1/swap".into()));
    let send_err = alice
        .send(&fed_id, 50_000, "interrupted-send")
        .await
        .unwrap_err();
    assert!(
        matches!(send_err, WalletError::Transport(_)),
        "expected Transport error from dropped HTTP response, got {send_err:?}"
    );
    assert_eq!(alice.data().pending_sends.len(), 1);
    assert!(alice.data().sent_tokens.is_empty());
    drop(alice);

    // Simulate full app restart by reopening wallet from disk.
    let mut reopened =
        Wallet::open(alice_dir.path(), Network::Devnet, Some("crash-pass".into())).unwrap();
    assert_eq!(reopened.data().pending_sends.len(), 1);
    let pending = reopened.data().pending_sends.values().next().unwrap();
    assert_eq!(pending.recipient_send_counter, Some(0));
    let expected_req_id = pending.request_id.clone();

    let rec = reopened.recover_pending().await.unwrap();
    assert!(rec.errors.is_empty(), "unexpected errors: {:?}", rec.errors);
    assert_eq!(rec.recovered_sends.len(), 1);
    let recovered_send = &rec.recovered_sends[0];
    assert_eq!(recovered_send.sent_id, expected_req_id);
    assert_eq!(recovered_send.amount_grains, 50_000);
    assert_eq!(recovered_send.change_grains, 149_999);
    assert!(reopened.data().pending_sends.is_empty());
    assert_eq!(reopened.balance_for_federation(&fed_id), 149_999);

    // Confirm SentTokenRecord was persisted atomically to disk.
    let mut reopened2 =
        Wallet::open(alice_dir.path(), Network::Devnet, Some("crash-pass".into())).unwrap();
    assert!(reopened2.data().pending_sends.is_empty());
    let sent = reopened2
        .data()
        .sent_tokens
        .get(&expected_req_id)
        .expect("SentTokenRecord must be persisted by recover_pending()");
    assert_eq!(sent.token, recovered_send.token);
    assert_eq!(sent.memo, "interrupted-send");
    assert_eq!(sent.amount_grains, 50_000);
    assert_eq!(sent.fee_grains, 1);
    assert_eq!(sent.state, SentTokenState::Unclaimed);
    assert_eq!(sent.send_counter, Some(0));
    assert!(!sent.has_lock_descriptor);

    // Reclaiming the recovered sent token restores the full value minus 1-grain swap fee!
    let (reclaimed, _) = reopened2
        .reclaim_sent_token(&expected_req_id)
        .await
        .unwrap();
    assert_eq!(reclaimed.amount, 49_999);
    assert_eq!(reopened2.balance_for_federation(&fed_id), 199_998);
    assert_eq!(
        reopened2.data().sent_tokens[&expected_req_id].state,
        SentTokenState::ReclaimedBySelf
    );
}

#[tokio::test]
async fn bip39_restore_recovers_change_and_unclaimed_sent_tokens_for_change_and_exact_sends() {
    let fed = spawn_live_federation(Network::Devnet, 133).await;
    let fed_id = fed.fed_id;

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let restore1_dir = tempfile::tempdir().unwrap();
    let restore2_dir = tempfile::tempdir().unwrap();

    let (mut alice, alice_mnemonic) =
        Wallet::init(alice_dir.path(), Network::Devnet, None, None).unwrap();
    let (mut bob, _) = Wallet::init(bob_dir.path(), Network::Devnet, None, None).unwrap();

    alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    bob.join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();

    // Fund first note (200,000) for change-producing sends A & B.
    fund_wallet(&fed, &mut alice, 200_000).await;
    assert_eq!(alice.balance_for_federation(&fed_id), 200_000);

    // Send A (change > 0): 60,000 grains from 200,000 note -> 139,999 change, send_counter = 0.
    // Leave UNCLAIMED!
    let send_a = alice
        .send(&fed_id, 60_000, "unclaimed-with-change")
        .await
        .unwrap();
    assert_eq!(send_a.change_grains, 139_999);
    assert_eq!(
        alice.data().sent_tokens[&send_a.sent_id].send_counter,
        Some(0)
    );

    // Send B (change > 0): 20,000 grains -> Bob CLAIMS it! send_counter = 1.
    let send_b = alice.send(&fed_id, 20_000, "claimed-by-bob").await.unwrap();
    assert_eq!(
        alice.data().sent_tokens[&send_b.sent_id].send_counter,
        Some(1)
    );
    let (bob_b, _) = bob.receive(&send_b.token).await.unwrap();
    assert_eq!(bob_b.amount, 19_999);

    // Now fund exact 50,000 note so Send C (49,999 + 1 fee = 50,000) selects it cleanly with
    // `change_grains == 0` and places the recipient hint at `recovery_hints[0]`! send_counter = 2.
    // Leave UNCLAIMED!
    fund_wallet(&fed, &mut alice, 50_000).await;
    let send_c = alice
        .send(&fed_id, 49_999, "unclaimed-exact")
        .await
        .unwrap();
    assert_eq!(send_c.change_grains, 0);
    assert_eq!(
        alice.data().sent_tokens[&send_c.sent_id].send_counter,
        Some(2)
    );

    // Send D (HTLC locked, unclaimed): send_counter = 3. Must advance send_counters on restore
    // while NOT being imported as an auto-reclaimable bearer token!
    let (send_d, _lock) = alice
        .htlc_create_note(
            &fed_id,
            10_000,
            compute_htlc_digest(&[0x99u8; 32]),
            bob.sqisign_pubkey(),
            600,
            "locked-unclaimed",
        )
        .await
        .unwrap();
    assert_eq!(
        alice.data().sent_tokens[&send_d.sent_id].send_counter,
        Some(3)
    );

    // Remaining spendable balance in Alice's live wallet:
    // 200,000 - 60,001 = 139,999; - 20,001 = 119,998; - 10,001 = 109,997
    let expected_live_balance = alice.balance_for_federation(&fed_id);
    assert_eq!(expected_live_balance, 109_997);

    // 1. Wipe local wallet and restore purely from 24-word BIP-39 mnemonic!
    let (mut restored, summaries) = Wallet::restore_from_mnemonic(
        restore1_dir.path(),
        Network::Devnet,
        &alice_mnemonic,
        None,
        std::slice::from_ref(&fed.base_url),
        Some(32),
    )
    .await
    .unwrap();

    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].unspent_notes_restored, 1);
    assert_eq!(summaries[0].restored_balance_grains, expected_live_balance);
    assert_eq!(
        restored.balance_for_federation(&fed_id),
        expected_live_balance
    );

    // Both unclaimed bearer sends (Send A = 60,000, Send C = 49,999) MUST be restored into
    // `sent_tokens` (NEVER `notes`!), while claimed Send B and locked Send D are excluded.
    assert_eq!(summaries[0].unclaimed_sent_tokens_restored, 2);
    assert_eq!(summaries[0].unclaimed_sent_grains, 60_000 + 49_999);

    let restored_sent = restored.sent_tokens(Some(&fed_id));
    assert_eq!(restored_sent.len(), 2);
    let mut amounts: Vec<u64> = restored_sent.iter().map(|s| s.amount_grains).collect();
    amounts.sort_unstable();
    assert_eq!(amounts, vec![49_999, 60_000]);
    for st in &restored_sent {
        assert_eq!(st.state, SentTokenState::Unclaimed);
        assert!(!st.has_lock_descriptor);
        let decoded = TokenV1::decode_string(&st.token).unwrap();
        assert_eq!(decoded.gateway_url, fed.base_url);
        assert_eq!(decoded.notes.len(), 1);
        assert_eq!(decoded.notes[0].amount, st.amount_grains);
    }

    // `send_counters` MUST advance monotonically past ALL 4 outgoing sends (max counter = 3)!
    let expected_min_send_counter = 3 + 1 + MonotonicCounterTracker::RESTORE_SAFETY_MARGIN;
    assert_eq!(
        restored.data().send_counters.peek(&fed_id, 0),
        expected_min_send_counter
    );

    // 2. Re-running `restore_federation` is idempotent (no duplicate sent_tokens!).
    let rerun = restored.restore_federation(&fed_id, 32).await.unwrap();
    assert_eq!(rerun.unspent_notes_restored, 0);
    assert_eq!(rerun.unclaimed_sent_tokens_restored, 0);
    assert_eq!(rerun.unclaimed_sent_grains, 0);
    assert_eq!(restored.sent_tokens(Some(&fed_id)).len(), 2);

    // 3. Reclaim BOTH restored unclaimed sent tokens back into spendable balance!
    for st in restored_sent {
        let (reclaimed_note, _) = restored.reclaim_sent_token(&st.id).await.unwrap();
        assert_eq!(reclaimed_note.amount, st.amount_grains - 1);
        assert_eq!(
            restored.data().sent_tokens[&st.id].state,
            SentTokenState::ReclaimedBySelf
        );
    }
    let expected_after_reclaim = expected_live_balance + (60_000 - 1) + (49_999 - 1);
    assert_eq!(
        restored.balance_for_federation(&fed_id),
        expected_after_reclaim
    );

    // 4. Fresh restore AFTER reclaiming recovers the reclaimed balance as spendable notes and
    //    0 unclaimed sent tokens (while preserving monotonic `send_counters`!).
    let (restored2, summaries2) = Wallet::restore_from_mnemonic(
        restore2_dir.path(),
        Network::Devnet,
        &alice_mnemonic,
        None,
        std::slice::from_ref(&fed.base_url),
        Some(32),
    )
    .await
    .unwrap();
    assert_eq!(
        summaries2[0].restored_balance_grains,
        expected_after_reclaim
    );
    assert_eq!(summaries2[0].unclaimed_sent_tokens_restored, 0);
    assert_eq!(summaries2[0].unclaimed_sent_grains, 0);
    assert!(restored2.sent_tokens(Some(&fed_id)).is_empty());
    assert_eq!(
        restored2.data().send_counters.peek(&fed_id, 0),
        expected_min_send_counter
    );
}

#[tokio::test]
async fn byzantine_guardian_cannot_falsely_mark_sent_token_claimed_or_hide_from_restore() {
    // Guardian 0 lies SPENT on every `/v1/checkstate` and returns empty hints on `/v1/restore`.
    let liar_ic: InterceptFn = Arc::new(|method, path, _req, resp| {
        if method == "POST" && path == "/v1/checkstate" {
            if let Ok(mut cs) = serde_json::from_slice::<CheckStateResponse>(resp) {
                cs.states.fill(NullifierState::Spent);
                return respond_json(200, &serde_json::to_string(&cs).unwrap());
            }
        }
        if method == "POST" && path == "/v1/restore" {
            let empty = RestoreResponse { hints: vec![] };
            return respond_json(200, &serde_json::to_string(&empty).unwrap());
        }
        None
    });

    let fed = spawn_multi_proxy_fed(
        Network::Devnet,
        134,
        [
            liar_ic,
            honest_interceptor(),
            honest_interceptor(),
            honest_interceptor(),
        ],
    )
    .await;
    let fed_id = fed.fed_id;

    let alice_dir = tempfile::tempdir().unwrap();
    let restore_dir = tempfile::tempdir().unwrap();
    let (mut alice, alice_mnemonic) =
        Wallet::init(alice_dir.path(), Network::Devnet, None, None).unwrap();
    alice.join_federation(&fed.urls, None).await.unwrap();
    fund_wallet(&fed, &mut alice, 100_000).await;

    let send = alice.send(&fed_id, 30_000, "quorum-safe").await.unwrap();

    // Lying Guardian 0 MUST NOT flip Alice's unclaimed sent token to ClaimedByRecipient!
    assert_eq!(alice.sync_sent_token_states(&fed_id).await.unwrap(), 0);
    assert_eq!(
        alice.data().sent_tokens[&send.sent_id].state,
        SentTokenState::Unclaimed
    );

    // Restoring starting from lying Guardian 0 MUST still recover the unclaimed sent token!
    let (restored, summaries) = Wallet::restore_from_mnemonic(
        restore_dir.path(),
        Network::Devnet,
        &alice_mnemonic,
        None,
        std::slice::from_ref(&fed.urls[0]),
        Some(16),
    )
    .await
    .unwrap();
    assert_eq!(summaries[0].unclaimed_sent_tokens_restored, 1);
    assert_eq!(summaries[0].unclaimed_sent_grains, 30_000);
    assert_eq!(restored.sent_tokens(Some(&fed_id)).len(), 1);
    assert_eq!(restored.balance_for_federation(&fed_id), 69_999);
}
