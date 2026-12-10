//! Adversarial eCash hardening integration tests for SIP-0002 v1.1 100% Post-Quantum Federated Scruple eCash:
//! 1. Concurrent multi-thread double-spend, swap-vs-melt, opposite-order, and idempotent-retry races
//! 2. Melt quote expiry non-stranding, failed-request non-caching, paid-quote post-expiry minting,
//!    underpayment/overpayment boundaries, and `MIGRATING` mode guards
//! 3. Exact `epoch_timestamp == locktime` P2PK & HTLC boundaries and wrong-key/preimage attacks
//! 4. Request/model limit bounds, duplicate rejection, and 500-case `scashA` adversarial decoder fuzzing
//! 5. Multi-tree (retired + active) BIP-39 restore with mixed spent/unspent notes, counter gaps,
//!    monotonic per-tree counters, and cross-tree auto-migration over live HTTP with real STARK proofs.

use std::net::SocketAddr;
use std::sync::{Arc, Barrier};
use std::thread;

use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use tokio::net::TcpListener;
use tokio::sync::watch;

use scruple_cash_core::{
    compute_commitment, compute_htlc_digest, compute_melt_bind_digest, compute_note_id,
    compute_nullifier, compute_spend_digest, compute_swap_bind_digest, compute_token_checksum,
    derive_multisig_pubkey, format_address_bech32m, generate_keypair_from_seed,
    parse_bech32m_for_network, sign_message, CheckStateRequest, CompactNote, Encoder,
    FederationStatus, GuardianDescriptor, Hash32, HtlcLock, HtlcWitness, LockAuthorization,
    LockDescriptor, LockWitness, MeltQuoteRequest, MeltRequest, MeltSpeed, MintOutputSpec,
    MintQuoteRequest, MintQuoteState, MintRequest, MonotonicCounterTracker, Network,
    NullifierState, P2pkLock, P2pkWitness, RestoreRequest, SwapRequest, TokenV1,
    ADDR_VERSION_SQISIGN_L1, BEARER_LOCK_HASH, MAX_CHECKSTATE_BATCH, MAX_NOTE_AMOUNT_EXCLUSIVE,
    MAX_RESTORE_BATCH, MAX_TREE_LEAVES, SUITE_PQ_STARK_BLAKE3, TOKEN_PREFIX, TOKEN_VERSION_V1,
};
use scruple_cash_wallet::Wallet;
use scruple_mint_api::{build_router, serve_listener, ApiConfig, ApiState, RateLimitConfig};
use scruple_mint_fed::{
    FedError, FedStorage, FederationConfig, FederationEngine, GuardianBftKeypair, GuardianQuorum,
    MockScrupleL1Rpc, Output, ScrupleCashZkVerifier, StarkVerifier, SwapMeltStatement,
    TestDigestStarkVerifier, VaultKeyManager, VaultTier, COLD_VAULT_ACCOUNT, HOT_POOL_ACCOUNT,
};

// ---------------------------------------------------------------------------
// Shared test harness helpers
// ---------------------------------------------------------------------------

struct EngineFixture<V: StarkVerifier> {
    engine: Arc<FederationEngine<MockScrupleL1Rpc, V>>,
    rpc: MockScrupleL1Rpc,
    fed_id: Hash32,
}

fn build_engine<V: StarkVerifier>(
    network: Network,
    seed_salt: u8,
    verifier: V,
) -> EngineFixture<V> {
    let mut cold_seeds = Vec::new();
    let mut hot_seeds = Vec::new();
    let mut descriptors = Vec::new();
    let mut signers = Vec::new();

    for i in 0u8..4 {
        let bft = GuardianBftKeypair::from_seed(i, &[seed_salt.wrapping_add(i + 1); 32]);
        let cold_seed = [seed_salt.wrapping_add(i + 20); 64];
        let hot_seed = [seed_salt.wrapping_add(i + 60); 64];
        let cold_pk = derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0);
        let hot_pk = derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0);
        descriptors.push(GuardianDescriptor {
            guardian_id: i,
            name: format!("g{i}"),
            url: format!("http://127.0.0.1:0/g{i}"),
            mldsa65_pk: bft.public_key.to_vec(),
            cold_master_pk: cold_pk,
            hot_master_pk: hot_pk,
        });
        signers.push(bft);
        cold_seeds.push(cold_seed);
        hot_seeds.push(hot_seed);
    }

    let quorum = GuardianQuorum::new(3, &descriptors, signers).unwrap();
    let mut vault_keys =
        VaultKeyManager::from_seeds_for_setup(network, 3, &cold_seeds, hot_seeds, 16).unwrap();
    let hot0 = vault_keys
        .derive_address(VaultTier::HotPayoutPool, 0)
        .unwrap();

    let mut cfg = FederationConfig::default_for_network(network, 3, descriptors, 1_800_000_000);
    cfg.fees.swap_fee_grains = 1;
    cfg.fees.min_melt_fee_reserve_grains = 5_000;

    let rpc = MockScrupleL1Rpc::new(network);
    rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, 5_000_000)]);
    rpc.mine_empty_blocks(3);

    let storage = FedStorage::in_memory().unwrap();
    let engine = Arc::new(
        FederationEngine::new(cfg, quorum, vault_keys, storage, rpc.clone(), verifier).unwrap(),
    );
    engine.tick_l1_sync().unwrap();
    let fed_id = engine.federation_id();

    EngineFixture {
        engine,
        rpc,
        fed_id,
    }
}

struct MintedNote {
    amount: u64,
    lock_hash: Hash32,
    nf: Hash32,
}

fn mint_note<V: StarkVerifier>(
    fix: &EngineFixture<V>,
    amount: u64,
    lock_hash: Hash32,
    secret_byte: u8,
) -> MintedNote {
    let q = fix
        .engine
        .create_mint_quote(MintQuoteRequest {
            amount_grains: amount,
        })
        .unwrap();
    let (_ver, dep_hash) = parse_bech32m_for_network(&q.address, fix.engine.network()).unwrap();
    fix.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(dep_hash, amount)]);
    fix.rpc.mine_empty_blocks(6);
    fix.engine.tick_l1_sync().unwrap();

    let info = fix.engine.info().unwrap();
    let tree_id = info.trees.active_tree_id;
    let secret = *blake3::hash(&[b'N', secret_byte, (amount & 0xff) as u8]).as_bytes();
    let note_id = compute_note_id(&secret);
    let cm = compute_commitment(&fix.fed_id, tree_id, amount, &lock_hash, &note_id).unwrap();
    let nf = compute_nullifier(&fix.fed_id, tree_id, &cm, &secret);

    fix.engine
        .mint(MintRequest {
            quote_id: q.quote_id,
            tree_id,
            outputs: vec![MintOutputSpec {
                amount,
                lock_hash,
                note_id,
                recovery_hint: None,
            }],
        })
        .unwrap();

    MintedNote {
        amount,
        lock_hash,
        nf,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_test_swap_req(
    fix: &EngineFixture<TestDigestStarkVerifier>,
    request_id: &str,
    in_tree_id: u32,
    out_tree_id: u32,
    nullifiers: Vec<Hash32>,
    in_lock_hashes: Vec<Hash32>,
    out_commitments: Vec<Hash32>,
    fee: u64,
    lock_witnesses: Vec<LockAuthorization>,
) -> SwapRequest {
    let anchor_root = fix.engine.merkle_root(in_tree_id).unwrap().anchor_root;
    let bind_digest = compute_swap_bind_digest(request_id, &[]);
    let stmt = SwapMeltStatement {
        federation_id: fix.fed_id,
        in_tree_id,
        out_tree_id,
        anchor_root,
        nullifiers: nullifiers.clone(),
        out_commitments: out_commitments.clone(),
        in_lock_hashes: in_lock_hashes.clone(),
        melt_amount: 0,
        fee,
        bind_digest,
    };
    let proof = TestDigestStarkVerifier::make_test_proof(&stmt);
    SwapRequest {
        request_id: request_id.to_string(),
        in_tree_id,
        out_tree_id,
        anchor_root,
        nullifiers,
        out_commitments,
        in_lock_hashes,
        fee,
        bind_digest,
        stark_proof_b64: BASE64_STD.encode(proof),
        lock_witnesses,
        recovery_hints: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// 1. Concurrent multi-thread double-spend, swap-vs-melt, opposite-order & retry races
// ---------------------------------------------------------------------------

#[test]
fn concurrent_double_spend_swap_melt_opposite_order_and_idempotent_retry_races() {
    let fix = build_engine(Network::Devnet, 1, TestDigestStarkVerifier);

    // 1a. 8 concurrent threads race `/v1/swap` on the EXACT same nullifier with distinct request_ids.
    //     Strictly 1 MUST succeed and 7 MUST fail (no double-spend, no panic/deadlock).
    let note1 = mint_note(&fix, 50_000, BEARER_LOCK_HASH, 1);
    let n_threads = 8usize;
    let barrier = Arc::new(Barrier::new(n_threads));
    let mut handles = Vec::with_capacity(n_threads);

    for t in 0..n_threads {
        let engine = Arc::clone(&fix.engine);
        let b = Arc::clone(&barrier);
        let out_cm = compute_commitment(
            &fix.fed_id,
            0,
            49_999,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[0xA0 + t as u8; 32]),
        )
        .unwrap();
        let req = make_test_swap_req(
            &fix,
            &format!("race_ds_{t}"),
            0,
            0,
            vec![note1.nf],
            vec![BEARER_LOCK_HASH],
            vec![out_cm],
            1,
            vec![],
        );
        handles.push(thread::spawn(move || {
            b.wait();
            engine.swap(req)
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let err_count = results.iter().filter(|r| r.is_err()).count();
    assert_eq!(ok_count, 1, "strictly 1 double-spend racer may succeed");
    assert_eq!(err_count, n_threads - 1);

    // 1b. Concurrent swap vs. melt race on the exact same note -> strictly 1 wins,
    //     and if a note is PENDING in a melt, both subsequent swap and second melt MUST fail.
    let note2 = mint_note(&fix, 60_000, BEARER_LOCK_HASH, 2);
    let dest_hash = [0x44u8; 32];
    let dest_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &dest_hash);
    let melt_q = fix
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: dest_addr.clone(),
            amount_grains: 50_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let anchor = fix.engine.merkle_root(0).unwrap().anchor_root;
    let melt_change_cm = compute_commitment(
        &fix.fed_id,
        0,
        5_000,
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0xB1; 32]),
    )
    .unwrap();
    let melt_bind = compute_melt_bind_digest(
        "race_melt_1",
        &melt_q.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &dest_hash,
        50_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let melt_stmt = SwapMeltStatement {
        federation_id: fix.fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: anchor,
        nullifiers: vec![note2.nf],
        out_commitments: vec![melt_change_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 55_000,
        fee: 0,
        bind_digest: melt_bind,
    };
    let melt_req = MeltRequest {
        request_id: "race_melt_1".into(),
        quote_id: melt_q.quote_id.clone(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: anchor,
        nullifiers: vec![note2.nf],
        out_commitments: vec![melt_change_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        fee: 0,
        bind_digest: melt_bind,
        stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&melt_stmt)),
        lock_witnesses: vec![],
        refund_note_id: None,
        refund_lock_hash: None,
        recovery_hints: vec![],
    };
    let swap_out_cm = compute_commitment(
        &fix.fed_id,
        0,
        59_999,
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0xB2; 32]),
    )
    .unwrap();
    let swap_req = make_test_swap_req(
        &fix,
        "race_swap_vs_melt",
        0,
        0,
        vec![note2.nf],
        vec![BEARER_LOCK_HASH],
        vec![swap_out_cm],
        1,
        vec![],
    );

    let b2 = Arc::new(Barrier::new(2));
    let e_a = Arc::clone(&fix.engine);
    let b_a = Arc::clone(&b2);
    let h_swap = thread::spawn(move || {
        b_a.wait();
        e_a.swap(swap_req).is_ok()
    });
    let e_b = Arc::clone(&fix.engine);
    let b_b = Arc::clone(&b2);
    let h_melt = thread::spawn(move || {
        b_b.wait();
        e_b.melt(melt_req).is_ok()
    });
    let (swap_won, melt_won) = (h_swap.join().unwrap(), h_melt.join().unwrap());
    assert_ne!(
        swap_won, melt_won,
        "strictly one of concurrent swap vs melt may win"
    );

    // Explicitly verify a PENDING nullifier blocks both swap and a conflicting second melt!
    let note_pend = mint_note(&fix, 60_000, BEARER_LOCK_HASH, 3);
    let mq_pend = fix
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: dest_addr.clone(),
            amount_grains: 55_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let anchor_p = fix.engine.merkle_root(0).unwrap().anchor_root;
    let bind_p = compute_melt_bind_digest(
        "req_pend_lock",
        &mq_pend.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &dest_hash,
        55_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt_p = SwapMeltStatement {
        federation_id: fix.fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: anchor_p,
        nullifiers: vec![note_pend.nf],
        out_commitments: vec![],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 60_000,
        fee: 0,
        bind_digest: bind_p,
    };
    fix.engine
        .melt(MeltRequest {
            request_id: "req_pend_lock".into(),
            quote_id: mq_pend.quote_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: anchor_p,
            nullifiers: vec![note_pend.nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bind_p,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt_p)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            recovery_hints: vec![],
        })
        .unwrap();

    // Swap against PENDING nullifier MUST be rejected with NullifierPending!
    let swap_on_pending = make_test_swap_req(
        &fix,
        "req_swap_on_pending",
        0,
        0,
        vec![note_pend.nf],
        vec![BEARER_LOCK_HASH],
        vec![compute_commitment(
            &fix.fed_id,
            0,
            59_999,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[0xB3; 32]),
        )
        .unwrap()],
        1,
        vec![],
    );
    assert!(matches!(
        fix.engine.swap(swap_on_pending),
        Err(FedError::NullifierPending)
    ));

    // Second melt against same PENDING nullifier under a different quote MUST fail (Conflict)!
    let mq_pend2 = fix
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: dest_addr,
            amount_grains: 55_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let bind_p2 = compute_melt_bind_digest(
        "req_pend_lock_2",
        &mq_pend2.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &dest_hash,
        55_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt_p2 = SwapMeltStatement {
        bind_digest: bind_p2,
        ..stmt_p
    };
    assert!(matches!(
        fix.engine.melt(MeltRequest {
            request_id: "req_pend_lock_2".into(),
            quote_id: mq_pend2.quote_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: anchor_p,
            nullifiers: vec![note_pend.nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bind_p2,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt_p2)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            recovery_hints: vec![],
        }),
        Err(FedError::Conflict(_))
    ));

    // 1c. Concurrent opposite-order multi-input swaps ([nf_a, nf_b] vs [nf_b, nf_a]):
    //     zero deadlock, strictly 1 succeeds.
    let na = mint_note(&fix, 20_000, BEARER_LOCK_HASH, 4);
    let nb = mint_note(&fix, 20_000, BEARER_LOCK_HASH, 5);
    let req_ab = make_test_swap_req(
        &fix,
        "req_ab",
        0,
        0,
        vec![na.nf, nb.nf],
        vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
        vec![compute_commitment(
            &fix.fed_id,
            0,
            39_999,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[0xC1; 32]),
        )
        .unwrap()],
        1,
        vec![],
    );
    let req_ba = make_test_swap_req(
        &fix,
        "req_ba",
        0,
        0,
        vec![nb.nf, na.nf],
        vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
        vec![compute_commitment(
            &fix.fed_id,
            0,
            39_999,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[0xC2; 32]),
        )
        .unwrap()],
        1,
        vec![],
    );
    let b3 = Arc::new(Barrier::new(2));
    let (e1, e2) = (Arc::clone(&fix.engine), Arc::clone(&fix.engine));
    let (ba1, ba2) = (Arc::clone(&b3), Arc::clone(&b3));
    let t1 = thread::spawn(move || {
        ba1.wait();
        e1.swap(req_ab).is_ok()
    });
    let t2 = thread::spawn(move || {
        ba2.wait();
        e2.swap(req_ba).is_ok()
    });
    assert_ne!(t1.join().unwrap(), t2.join().unwrap());

    // 1d. 6 concurrent identical idempotent retries return identical response without double-appending!
    let n_idem = mint_note(&fix, 30_000, BEARER_LOCK_HASH, 6);
    let leaves_before = fix.engine.merkle_root(0).unwrap().leaf_count;
    let idem_req = make_test_swap_req(
        &fix,
        "req_concurrent_idem",
        0,
        0,
        vec![n_idem.nf],
        vec![BEARER_LOCK_HASH],
        vec![compute_commitment(
            &fix.fed_id,
            0,
            29_999,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[0xD1; 32]),
        )
        .unwrap()],
        1,
        vec![],
    );
    let b4 = Arc::new(Barrier::new(6));
    let mut idem_handles = Vec::new();
    for _ in 0..6 {
        let e = Arc::clone(&fix.engine);
        let b = Arc::clone(&b4);
        let r = idem_req.clone();
        idem_handles.push(thread::spawn(move || {
            b.wait();
            e.swap(r).unwrap()
        }));
    }
    let idem_resps: Vec<_> = idem_handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    for r in &idem_resps[1..] {
        assert_eq!(r.leaf_indices, idem_resps[0].leaf_indices);
        assert_eq!(r.new_root, idem_resps[0].new_root);
        assert_eq!(r.epoch_id, idem_resps[0].epoch_id);
    }
    assert_eq!(
        fix.engine.merkle_root(0).unwrap().leaf_count,
        leaves_before + 1,
        "concurrent idempotent retries must append exactly 1 leaf"
    );
}

// ---------------------------------------------------------------------------
// 2. Melt quote expiry non-stranding, failed non-caching, post-expiry paid mint,
//    underpayment/overpayment & MIGRATING mode guards
// ---------------------------------------------------------------------------

#[test]
fn expired_melt_quote_failed_swap_and_paid_quote_after_expiry_never_strand_funds() {
    let fix = build_engine(Network::Devnet, 11, TestDigestStarkVerifier);
    let note = mint_note(&fix, 70_000, BEARER_LOCK_HASH, 10);

    // 2a. Expired melt quote MUST reject AND leave note UNSPENT (not locked PENDING).
    let dest_hash = [0x55u8; 32];
    let dest_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &dest_hash);
    let mq = fix
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: dest_addr,
            amount_grains: 65_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    // Advance consensus clock strictly past mq.expiry_unix.
    fix.engine
        .set_consensus_timestamp_for_test(mq.expiry_unix + 10)
        .unwrap();

    let anchor = fix.engine.merkle_root(0).unwrap().anchor_root;
    let bind = compute_melt_bind_digest(
        "req_expired_melt",
        &mq.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &dest_hash,
        65_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt = SwapMeltStatement {
        federation_id: fix.fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: anchor,
        nullifiers: vec![note.nf],
        out_commitments: vec![],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 70_000,
        fee: 0,
        bind_digest: bind,
    };
    let err = fix
        .engine
        .melt(MeltRequest {
            request_id: "req_expired_melt".into(),
            quote_id: mq.quote_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: anchor,
            nullifiers: vec![note.nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bind,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            recovery_hints: vec![],
        })
        .unwrap_err();
    assert!(matches!(err, FedError::QuoteExpired));

    // Note MUST still be UNSPENT!
    let cs = fix
        .engine
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![note.nf],
        })
        .unwrap();
    assert_eq!(cs.states, vec![NullifierState::Unspent]);

    // 2b. Failed swaps (insufficient fee, bad bind_digest, bad STARK) MUST NOT cache idempotency!
    let out_cm = compute_commitment(
        &fix.fed_id,
        0,
        69_999,
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0xE1; 32]),
    )
    .unwrap();
    // Fee 0 < swap_fee_grains (1) -> fails!
    let bad_fee = make_test_swap_req(
        &fix,
        "req_retry_after_fail",
        0,
        0,
        vec![note.nf],
        vec![BEARER_LOCK_HASH],
        vec![out_cm],
        0,
        vec![],
    );
    assert!(matches!(
        fix.engine.swap(bad_fee),
        Err(FedError::InvalidRequest(_))
    ));
    // Bad bind_digest -> fails!
    let mut bad_bind = make_test_swap_req(
        &fix,
        "req_retry_after_fail",
        0,
        0,
        vec![note.nf],
        vec![BEARER_LOCK_HASH],
        vec![out_cm],
        1,
        vec![],
    );
    bad_bind.bind_digest[0] ^= 0xff;
    assert!(fix.engine.swap(bad_bind).is_err());
    // Bad STARK proof bytes -> fails!
    let mut bad_stark = make_test_swap_req(
        &fix,
        "req_retry_after_fail",
        0,
        0,
        vec![note.nf],
        vec![BEARER_LOCK_HASH],
        vec![out_cm],
        1,
        vec![],
    );
    bad_stark.stark_proof_b64 = BASE64_STD.encode([0x42u8; 32]);
    assert!(matches!(
        fix.engine.swap(bad_stark),
        Err(FedError::StarkVerificationFailed(_))
    ));
    // Valid swap with the SAME request_id and nullifier MUST now succeed!
    let good_swap = make_test_swap_req(
        &fix,
        "req_retry_after_fail",
        0,
        0,
        vec![note.nf],
        vec![BEARER_LOCK_HASH],
        vec![out_cm],
        1,
        vec![],
    );
    fix.engine.swap(good_swap).unwrap();

    // 2c. PAID mint quote remains mintable AFTER expiry_unix passes!
    let q_paid = fix
        .engine
        .create_mint_quote(MintQuoteRequest {
            amount_grains: 25_000,
        })
        .unwrap();
    let (_v, dep_hash) = parse_bech32m_for_network(&q_paid.address, Network::Devnet).unwrap();
    fix.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 25_000)]);
    fix.rpc.mine_empty_blocks(6);
    fix.engine.tick_l1_sync().unwrap();
    assert_eq!(
        fix.engine.get_mint_quote(&q_paid.quote_id).unwrap().state,
        MintQuoteState::Paid
    );
    // Advance clock way past expiry_unix (before calling mint)!
    fix.engine
        .set_consensus_timestamp_for_test(q_paid.expiry_unix + 86_400)
        .unwrap();
    fix.engine.tick_l1_sync().unwrap();
    let mint_ok = fix
        .engine
        .mint(MintRequest {
            quote_id: q_paid.quote_id,
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 25_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: compute_note_id(&[0xE2; 32]),
                recovery_hint: None,
            }],
        })
        .expect("PAID quote must remain mintable after expiry_unix");
    assert_eq!(mint_ok.leaf_indices.len(), 1);

    // 2d. Deposit underpayment (< min_mint_grains) MUST NOT credit quote PAID, while in-bounds
    //     overpayment credits exact confirmed_amount and enforces sum(outputs) == credited_grains.
    let q_under = fix
        .engine
        .create_mint_quote(MintQuoteRequest {
            amount_grains: 20_000,
        })
        .unwrap();
    let (_v, under_hash) = parse_bech32m_for_network(&q_under.address, Network::Devnet).unwrap();
    fix.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(under_hash, 1_000)]); // below 5,000 DUST_FLOOR
    fix.rpc.mine_empty_blocks(6);
    fix.engine.tick_l1_sync().unwrap();
    assert_ne!(
        fix.engine.get_mint_quote(&q_under.quote_id).unwrap().state,
        MintQuoteState::Paid
    );

    let q_over = fix
        .engine
        .create_mint_quote(MintQuoteRequest {
            amount_grains: 20_000,
        })
        .unwrap();
    let (_v, over_hash) = parse_bech32m_for_network(&q_over.address, Network::Devnet).unwrap();
    fix.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(over_hash, 30_000)]); // in-bounds > requested
    fix.rpc.mine_empty_blocks(6);
    fix.engine.tick_l1_sync().unwrap();
    let q_over_after = fix.engine.get_mint_quote(&q_over.quote_id).unwrap();
    assert_eq!(q_over_after.state, MintQuoteState::Paid);
    assert_eq!(q_over_after.credited_grains, 30_000);
    // Minting only 20,000 (requested) instead of 30,000 (credited) MUST be rejected!
    assert!(fix
        .engine
        .mint(MintRequest {
            quote_id: q_over.quote_id.clone(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 20_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: compute_note_id(&[0xE3; 32]),
                recovery_hint: None,
            }],
        })
        .is_err());
    // Minting exact credited_grains (30,000) succeeds!
    fix.engine
        .mint(MintRequest {
            quote_id: q_over.quote_id,
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 30_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: compute_note_id(&[0xE4; 32]),
                recovery_hint: None,
            }],
        })
        .unwrap();

    // 2e. MIGRATING mode disables new mint quotes while keeping swap/checkstate/restore working!
    let target_fed = [0x99u8; 32];
    let now_ts = fix.engine.info().unwrap().epoch_timestamp;
    fix.engine
        .enter_migrating_mode(target_fed, now_ts + 90 * 86_400)
        .unwrap();
    assert_eq!(
        fix.engine.info().unwrap().status,
        FederationStatus::Migrating
    );
    assert!(matches!(
        fix.engine.create_mint_quote(MintQuoteRequest {
            amount_grains: 10_000,
        }),
        Err(FedError::FederationMigrating)
    ));
    // Existing notes can still be checked & swapped during migration grace!
    let check_ok = fix
        .engine
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![note.nf],
        })
        .unwrap();
    assert_eq!(check_ok.states, vec![NullifierState::Spent]);
}

// ---------------------------------------------------------------------------
// 3. Exact `epoch_timestamp == locktime` P2PK & HTLC boundaries + wrong-key attacks
// ---------------------------------------------------------------------------

#[test]
fn p2pk_and_htlc_exact_locktime_boundary_and_adversarial_witnesses() {
    let fix = build_engine(Network::Devnet, 21, TestDigestStarkVerifier);
    let (rx_pk, rx_sk) = generate_keypair_from_seed([0x11; 32]);
    let (rf_pk, rf_sk) = generate_keypair_from_seed([0x22; 32]);
    let (_atk_pk, atk_sk) = generate_keypair_from_seed([0x33; 32]);

    let base_ts = fix.engine.info().unwrap().epoch_timestamp;
    let locktime = base_ts + 500;

    // --- HTLC note ---
    let preimage = [0x7Au8; 32];
    let wrong_preimage = [0x7Bu8; 32];
    let htlc = HtlcLock {
        htlc_digest: compute_htlc_digest(&preimage),
        receiver_pk: rx_pk,
        locktime,
        refund_pk: rf_pk,
    };
    let htlc_note = mint_note(&fix, 40_000, htlc.lock_hash(), 30);

    // Helper to build a locked swap request with a given LockWitness.
    let build_locked_swap = |req_id: &str,
                             note: &MintedNote,
                             out_seed: u8,
                             desc: LockDescriptor,
                             mk_witness: &dyn Fn(&Hash32) -> LockWitness|
     -> SwapRequest {
        let out_cm = compute_commitment(
            &fix.fed_id,
            0,
            note.amount - 1,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[out_seed; 32]),
        )
        .unwrap();
        let bind_digest = compute_swap_bind_digest(req_id, &[]);
        let spend_digest =
            compute_spend_digest(&fix.fed_id, 0, 0, &[note.nf], &[out_cm], 0, 1, &bind_digest)
                .unwrap();
        let auth = LockAuthorization {
            input_index: 0,
            descriptor: desc,
            witness: mk_witness(&spend_digest),
        };
        make_test_swap_req(
            &fix,
            req_id,
            0,
            0,
            vec![note.nf],
            vec![note.lock_hash],
            vec![out_cm],
            1,
            vec![auth],
        )
    };

    // At epoch_timestamp == locktime - 1:
    fix.engine
        .set_consensus_timestamp_for_test(locktime - 1)
        .unwrap();
    // (a) Wrong preimage rejected
    assert!(matches!(
        fix.engine.swap(build_locked_swap(
            "htlc_bad_pre",
            &htlc_note,
            1,
            LockDescriptor::Htlc(htlc.clone()),
            &|sd| LockWitness::Htlc(HtlcWitness::Claim {
                preimage: wrong_preimage,
                sig: sign_message(&rx_sk, sd).unwrap(),
            }),
        )),
        Err(FedError::LockVerificationFailed(_))
    ));
    // (b) Valid preimage but attacker signature rejected
    assert!(matches!(
        fix.engine.swap(build_locked_swap(
            "htlc_bad_sig",
            &htlc_note,
            2,
            LockDescriptor::Htlc(htlc.clone()),
            &|sd| LockWitness::Htlc(HtlcWitness::Claim {
                preimage,
                sig: sign_message(&atk_sk, sd).unwrap(),
            }),
        )),
        Err(FedError::LockVerificationFailed(_))
    ));
    // (c) Refund before locktime rejected
    assert!(matches!(
        fix.engine.swap(build_locked_swap(
            "htlc_early_ref",
            &htlc_note,
            3,
            LockDescriptor::Htlc(htlc.clone()),
            &|sd| LockWitness::Htlc(HtlcWitness::Refund {
                sig: sign_message(&rf_sk, sd).unwrap(),
            }),
        )),
        Err(FedError::LockVerificationFailed(_))
    ));
    // (d) Missing lock witness rejected
    let no_witness = make_test_swap_req(
        &fix,
        "htlc_no_witness",
        0,
        0,
        vec![htlc_note.nf],
        vec![htlc_note.lock_hash],
        vec![compute_commitment(
            &fix.fed_id,
            0,
            39_999,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[4; 32]),
        )
        .unwrap()],
        1,
        vec![],
    );
    assert!(matches!(
        fix.engine.swap(no_witness),
        Err(FedError::LockVerificationFailed(_))
    ));

    // At EXACT boundary epoch_timestamp == locktime:
    fix.engine
        .set_consensus_timestamp_for_test(locktime)
        .unwrap();
    // (e) HTLC claim with VALID preimage + receiver sig MUST FAIL at exact boundary!
    assert!(matches!(
        fix.engine.swap(build_locked_swap(
            "htlc_claim_at_boundary",
            &htlc_note,
            5,
            LockDescriptor::Htlc(htlc.clone()),
            &|sd| LockWitness::Htlc(HtlcWitness::Claim {
                preimage,
                sig: sign_message(&rx_sk, sd).unwrap(),
            }),
        )),
        Err(FedError::LockVerificationFailed(_))
    ));
    // (f) HTLC refund with refund_pk SUCCEEDS at exact boundary!
    fix.engine
        .swap(build_locked_swap(
            "htlc_refund_at_boundary",
            &htlc_note,
            6,
            LockDescriptor::Htlc(htlc),
            &|sd| {
                LockWitness::Htlc(HtlcWitness::Refund {
                    sig: sign_message(&rf_sk, sd).unwrap(),
                })
            },
        ))
        .expect("HTLC refund must succeed at exact locktime boundary");

    // --- P2PK note at exact boundary ---
    let p2pk_locktime = locktime + 100;
    let p2pk = P2pkLock {
        receiver_pk: rx_pk,
        locktime: p2pk_locktime,
        refund_pk: rf_pk,
    };
    let p2pk_note1 = mint_note(&fix, 20_000, p2pk.lock_hash(), 31);
    let p2pk_note2 = mint_note(&fix, 20_000, p2pk.lock_hash(), 32);

    // Before locktime: refund rejected
    fix.engine
        .set_consensus_timestamp_for_test(p2pk_locktime - 1)
        .unwrap();
    assert!(matches!(
        fix.engine.swap(build_locked_swap(
            "p2pk_early_ref",
            &p2pk_note1,
            7,
            LockDescriptor::P2pk(p2pk.clone()),
            &|sd| LockWitness::P2pk(P2pkWitness::Refund {
                sig: sign_message(&rf_sk, sd).unwrap(),
            }),
        )),
        Err(FedError::LockVerificationFailed(_))
    ));

    // At exact locktime: attacker rejected, BOTH receiver AND refund accepted!
    fix.engine
        .set_consensus_timestamp_for_test(p2pk_locktime)
        .unwrap();
    assert!(matches!(
        fix.engine.swap(build_locked_swap(
            "p2pk_attacker",
            &p2pk_note1,
            8,
            LockDescriptor::P2pk(p2pk.clone()),
            &|sd| LockWitness::P2pk(P2pkWitness::Refund {
                sig: sign_message(&atk_sk, sd).unwrap(),
            }),
        )),
        Err(FedError::LockVerificationFailed(_))
    ));
    fix.engine
        .swap(build_locked_swap(
            "p2pk_rx_at_boundary",
            &p2pk_note1,
            9,
            LockDescriptor::P2pk(p2pk.clone()),
            &|sd| {
                LockWitness::P2pk(P2pkWitness::Receiver {
                    sig: sign_message(&rx_sk, sd).unwrap(),
                })
            },
        ))
        .expect("P2PK receiver still allowed at locktime");
    fix.engine
        .swap(build_locked_swap(
            "p2pk_rf_at_boundary",
            &p2pk_note2,
            10,
            LockDescriptor::P2pk(p2pk),
            &|sd| {
                LockWitness::P2pk(P2pkWitness::Refund {
                    sig: sign_message(&rf_sk, sd).unwrap(),
                })
            },
        ))
        .expect("P2PK refund allowed at exact locktime");
}

// ---------------------------------------------------------------------------
// 4. Model limits, duplicate rejection & 500-case adversarial `scashA` fuzzing
// ---------------------------------------------------------------------------

#[test]
fn model_bounds_duplicates_and_scasha_adversarial_fuzzing() {
    let fix = build_engine(Network::Devnet, 31, TestDigestStarkVerifier);
    let note = mint_note(&fix, 50_000, BEARER_LOCK_HASH, 40);

    // 4a. Duplicate note_id in /v1/mint/xsl rejected
    let q = fix
        .engine
        .create_mint_quote(MintQuoteRequest {
            amount_grains: 10_000,
        })
        .unwrap();
    let (_v, dep_hash) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
    fix.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 10_000)]);
    fix.rpc.mine_empty_blocks(6);
    fix.engine.tick_l1_sync().unwrap();
    let dup_nid = compute_note_id(&[0xF1; 32]);
    assert!(fix
        .engine
        .mint(MintRequest {
            quote_id: q.quote_id,
            tree_id: 0,
            outputs: vec![
                MintOutputSpec {
                    amount: 5_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: dup_nid,
                    recovery_hint: None,
                },
                MintOutputSpec {
                    amount: 5_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: dup_nid,
                    recovery_hint: None,
                },
            ],
        })
        .is_err());

    // 4b. Duplicate nullifiers & duplicate out_commitments in /v1/swap rejected
    let out_cm = compute_commitment(
        &fix.fed_id,
        0,
        49_999,
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0xF2; 32]),
    )
    .unwrap();
    let dup_nf_req = make_test_swap_req(
        &fix,
        "req_dup_nf",
        0,
        0,
        vec![note.nf, note.nf],
        vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
        vec![out_cm],
        1,
        vec![],
    );
    assert!(fix.engine.swap(dup_nf_req).is_err());

    let dup_out_req = make_test_swap_req(
        &fix,
        "req_dup_out",
        0,
        0,
        vec![note.nf],
        vec![BEARER_LOCK_HASH],
        vec![out_cm, out_cm],
        1,
        vec![],
    );
    assert!(fix.engine.swap(dup_out_req).is_err());

    // 4c. Batch limit caps enforced: checkstate > 1024 and restore > 256 rejected
    assert!(fix
        .engine
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![[0u8; 32]; MAX_CHECKSTATE_BATCH + 1],
        })
        .is_err());
    assert!(fix
        .engine
        .restore(RestoreRequest {
            hint_tags: vec![[0u8; 16]; MAX_RESTORE_BATCH + 1],
        })
        .is_err());

    // 4d. Deterministic 500-case adversarial fuzzing of `TokenV1::decode_string` (zero panics!)
    let frame_valid_checksum = |payload: &[u8]| -> String {
        let chk = compute_token_checksum(payload);
        let mut raw = payload.to_vec();
        raw.extend_from_slice(&chk);
        format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw))
    };

    // Structured adversarial payloads WITH valid 4-byte BLAKE3 checksums:
    let mut adversarial_payloads: Vec<Vec<u8>> = Vec::new();
    // Empty payload
    adversarial_payloads.push(vec![]);
    // Wrong version (0x00, 0x02, 0xff)
    for v in [0x00u8, 0x02, 0xff] {
        adversarial_payloads.push(vec![v, SUITE_PQ_STARK_BLAKE3]);
    }
    // suite_id == 0
    adversarial_payloads.push(vec![TOKEN_VERSION_V1, 0x00]);
    // Huge note_count = u64::MAX (memory exhaustion OOM attack check!)
    {
        let mut enc = Encoder::new();
        enc.write_u8(TOKEN_VERSION_V1);
        enc.write_u8(SUITE_PQ_STARK_BLAKE3);
        enc.write_bytes(&[0x11; 32]);
        enc.write_varint(0); // url_len
        enc.write_varint(0); // memo_len
        enc.write_varint(u64::MAX); // absurd note_count
        adversarial_payloads.push(enc.into_bytes());
    }
    // Invalid UTF-8 in gateway_url
    {
        let mut enc = Encoder::new();
        enc.write_u8(TOKEN_VERSION_V1);
        enc.write_u8(SUITE_PQ_STARK_BLAKE3);
        enc.write_bytes(&[0x11; 32]);
        enc.write_varint(2);
        enc.write_bytes(&[0xff, 0xfe]);
        enc.write_varint(0);
        enc.write_varint(1);
        adversarial_payloads.push(enc.into_bytes());
    }
    // leaf_index == MAX_TREE_LEAVES (2^28) and amount == MAX_NOTE_AMOUNT_EXCLUSIVE (2^62)
    for (leaf_idx, amount, flags, lock_len) in [
        (MAX_TREE_LEAVES as u64, 100u64, 0u8, None),
        (0u64, 0u64, 0u8, None),
        (0u64, MAX_NOTE_AMOUNT_EXCLUSIVE, 0u8, None),
        (0u64, 100u64, 0x80u8, None),       // reserved flag bit
        (0u64, 100u64, 0x01u8, Some(0u64)), // has_lock_descriptor=1 but lock_len=0
    ] {
        let mut enc = Encoder::new();
        enc.write_u8(TOKEN_VERSION_V1);
        enc.write_u8(SUITE_PQ_STARK_BLAKE3);
        enc.write_bytes(&[0x11; 32]);
        enc.write_varint(0);
        enc.write_varint(0);
        enc.write_varint(1);
        enc.write_varint(0); // tree_id
        enc.write_varint(leaf_idx);
        enc.write_varint(amount);
        enc.write_u8(flags);
        enc.write_bytes(&[0x55; 32]);
        if let Some(ll) = lock_len {
            enc.write_varint(ll);
        }
        adversarial_payloads.push(enc.into_bytes());
    }

    for payload in &adversarial_payloads {
        let s = frame_valid_checksum(payload);
        assert!(
            TokenV1::decode_string(&s).is_err(),
            "adversarial payload len={} must be rejected",
            payload.len()
        );
    }

    // 500 deterministic pseudo-random byte/truncation/mutation fuzz inputs (with & without valid checksum).
    let mut rng = StdRng::seed_from_u64(0x5C80_F022);
    let baseline = TokenV1 {
        version: TOKEN_VERSION_V1,
        suite_id: SUITE_PQ_STARK_BLAKE3,
        fed_id: fix.fed_id,
        gateway_url: "https://g0.scruple.money".into(),
        memo: "fuzz".into(),
        notes: vec![CompactNote {
            tree_id: 0,
            leaf_index: 7,
            amount: 12_345,
            secret: [0x22; 32],
            lock_desc: None,
        }],
    }
    .to_payload_bytes()
    .unwrap();

    for i in 0..500usize {
        let len = (i % 140) + 1;
        let mut buf = vec![0u8; len];
        if i % 3 == 0 && len <= baseline.len() {
            // Mutated valid payload (re-checksummed to reach deep parser logic!)
            buf.copy_from_slice(&baseline[..len]);
            let pos = (rng.next_u32() as usize) % len;
            buf[pos] ^= 1u8 << ((rng.next_u32() % 8) as u8);
            let s = frame_valid_checksum(&buf);
            let _ = TokenV1::decode_string(&s); // must never panic
        } else if i % 3 == 1 {
            // Completely random payload WITH valid checksum
            rng.fill_bytes(&mut buf);
            let s = frame_valid_checksum(&buf);
            let _ = TokenV1::decode_string(&s); // must never panic
        } else {
            // Random unchecksummed base64 string
            rng.fill_bytes(&mut buf);
            let s = format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(&buf));
            assert!(TokenV1::decode_string(&s).is_err());
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Multi-tree (retired + active) BIP-39 restore with spent/unspent & counter gaps
//    + cross-tree STARK auto-migration over live HTTP
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restore_across_retired_and_active_trees_with_spent_notes_and_cross_tree_migration() {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let fix = build_engine(Network::Devnet, 51, ScrupleCashZkVerifier);
    let fed_id = fix.fed_id;

    let state = ApiState::new(
        Arc::clone(&fix.engine),
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let router = build_router(state);
    tokio::spawn(async move {
        let _ = serve_listener(listener, router, shutdown_rx).await;
    });

    let alice_dir = tempfile::tempdir().unwrap();
    let restore_dir = tempfile::tempdir().unwrap();
    let (mut alice, mnemonic) =
        Wallet::init(alice_dir.path(), Network::Devnet, None, Some(1_000_000)).unwrap();
    alice
        .join_federation(std::slice::from_ref(&base_url), None)
        .await
        .unwrap();

    // Helper: mint an exact note into Alice's wallet on current active tree.
    let mint_to_alice =
        |rpc: &MockScrupleL1Rpc,
         engine: &Arc<FederationEngine<MockScrupleL1Rpc, ScrupleCashZkVerifier>>,
         amount: u64,
         quote_addr: &str| {
            let (_v, h) = parse_bech32m_for_network(quote_addr, Network::Devnet).unwrap();
            rpc.credit_confirmed_outputs(vec![Output::new_v2(h, amount)]);
            rpc.mine_empty_blocks(3);
            engine.tick_l1_sync().unwrap();
        };

    // Tree 0: mint note A (40,000, counter 0) and note B (30,000, counter 1).
    let qa = alice.mint_quote(&fed_id, 40_000).await.unwrap();
    mint_to_alice(&fix.rpc, &fix.engine, 40_000, &qa.address);
    alice.mint(&fed_id, &qa.quote_id).await.unwrap();

    let qb = alice.mint_quote(&fed_id, 30_000).await.unwrap();
    mint_to_alice(&fix.rpc, &fix.engine, 30_000, &qb.address);
    alice.mint(&fed_id, &qb.quote_id).await.unwrap();

    // Spend 10,000 from Tree 0 via real STARK swap -> leaves spent note + change (29,999, counter 2)
    // plus unspent note B (30,000, counter 1) in Tree 0!
    let _sent = alice.send(&fed_id, 10_000, "to-friend").await.unwrap();
    assert_eq!(alice.balance_for_federation(&fed_id), 59_999);

    // Rotate active tree: Tree 0 -> RETIRED, Tree 1 -> ACTIVE!
    let new_tree = fix.engine.maybe_rotate_active_tree(true).unwrap();
    assert_eq!(new_tree, Some(1));

    // Tree 1: mint note C (25,000, counter 0 on tree 1).
    alice.sync_federation(&fed_id).await.unwrap();
    let qc = alice.mint_quote(&fed_id, 25_000).await.unwrap();
    mint_to_alice(&fix.rpc, &fix.engine, 25_000, &qc.address);
    alice.mint(&fed_id, &qc.quote_id).await.unwrap();
    assert_eq!(alice.balance_for_federation(&fed_id), 84_999);

    // Restore from 24-word mnemonic into a brand-new wallet directory!
    let (mut restored, summaries) = Wallet::restore_from_mnemonic(
        restore_dir.path(),
        Network::Devnet,
        &mnemonic,
        None,
        std::slice::from_ref(&base_url),
        Some(32),
    )
    .await
    .unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].trees_scanned, vec![0, 1]);
    assert_eq!(
        summaries[0].restored_balance_grains, 84_999,
        "must restore exact unspent sum across BOTH retired tree 0 (59,999) and active tree 1 (25,000)"
    );
    assert_eq!(restored.balance_for_federation(&fed_id), 84_999);

    // Monotonic per-tree counters MUST advance past max_discovered + 1 + 16 independently!
    assert_eq!(
        restored.data().counters.peek(&fed_id, 0),
        2 + 1 + MonotonicCounterTracker::RESTORE_SAFETY_MARGIN
    );
    assert_eq!(
        restored.data().counters.peek(&fed_id, 1),
        1 + MonotonicCounterTracker::RESTORE_SAFETY_MARGIN
    );

    // Auto-migrate retired tree 0 notes into active tree 1 via real cross-tree STARK `/v1/swap`!
    let migrated = restored.migrate_retired_notes(&fed_id).await.unwrap();
    assert_eq!(
        migrated, 2,
        "both unspent tree-0 notes should migrate to tree 1"
    );
    assert_eq!(
        restored.balance_for_federation(&fed_id),
        84_998, // 84,999 - 1 grain swap fee for migrating the 2 tree-0 notes in 1 batch
    );
    assert!(restored
        .unspent_notes(&fed_id)
        .iter()
        .all(|n| n.tree_id == 1));

    let _ = shutdown_tx.send(true);
}
