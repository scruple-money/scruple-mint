use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::watch;

use scruple_cash_core::{
    derive_multisig_pubkey, format_address_bech32m, parse_bech32m_for_network,
    GuardianDescriptor, MeltSpeed, MeltState, MintQuoteState, MonotonicCounterTracker, Network,
    TokenV1, ADDR_VERSION_SQISIGN_L1,
};
use scruple_cash_wallet::{
    cross_fed_htlc_swap, verify_merkle_root_response, Wallet, WalletError,
};
use scruple_mint_api::{
    build_router, serve_listener, ApiConfig, ApiState, RateLimitConfig,
};
use scruple_mint_fed::{
    FedStorage, FederationConfig, FederationEngine, GuardianBftKeypair, GuardianQuorum,
    MockScrupleL1Rpc, Output, ScrupleCashZkVerifier, ScrupleL1Rpc, VaultKeyManager, VaultTier,
    COLD_VAULT_ACCOUNT, HOT_POOL_ACCOUNT,
};

struct LiveFederation {
    base_url: String,
    engine: Arc<FederationEngine<MockScrupleL1Rpc, ScrupleCashZkVerifier>>,
    rpc: MockScrupleL1Rpc,
    shutdown_tx: watch::Sender<bool>,
}

async fn spawn_live_federation(network: Network, seed_salt: u8) -> LiveFederation {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let mut cold_seeds = Vec::new();
    let mut hot_seeds = Vec::new();
    let mut descriptors = Vec::new();
    let mut signers = Vec::new();

    for i in 0u8..4 {
        let bft = GuardianBftKeypair::from_seed(i, &[seed_salt.wrapping_add(i + 1); 32]);
        let cold_seed = [seed_salt.wrapping_add(i + 30); 64];
        let hot_seed = [seed_salt.wrapping_add(i + 60); 64];
        let cold_pk = derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0);
        let hot_pk = derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0);
        descriptors.push(GuardianDescriptor {
            guardian_id: i,
            name: format!("g{i}"),
            url: base_url.clone(),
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
    let hot0 = vault_keys.derive_address(VaultTier::HotPayoutPool, 0).unwrap();

    let mut cfg = FederationConfig::default_for_network(network, 3, descriptors, 1_800_000_000);
    cfg.fees.swap_fee_grains = 1;
    cfg.fees.min_melt_fee_reserve_grains = 5_000;

    let rpc = MockScrupleL1Rpc::new(network);
    // Seed Hot Pool liquidity so automated batched L1 melts confirm cleanly.
    rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, 5_000_000)]);
    rpc.mine_empty_blocks(3);

    let storage = FedStorage::in_memory().unwrap();
    let engine = Arc::new(
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            storage,
            rpc.clone(),
            ScrupleCashZkVerifier,
        )
        .unwrap(),
    );
    engine.tick_l1_sync().unwrap();

    let state = ApiState::new(
        Arc::clone(&engine),
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    );
    let router = build_router(state);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_listener(listener, router, shutdown_rx).await;
    });

    LiveFederation {
        base_url,
        engine,
        rpc,
        shutdown_tx,
    }
}

async fn fund_wallet_via_mint(
    fed: &LiveFederation,
    wallet: &mut Wallet,
    amount_grains: u64,
) {
    let fed_id = fed.engine.federation_id();
    let quote = wallet.mint_quote(&fed_id, amount_grains).await.unwrap();
    assert_eq!(quote.state, MintQuoteState::Unpaid);

    let (_ver, dep_hash) = parse_bech32m_for_network(&quote.address, fed.engine.network()).unwrap();
    fed.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(dep_hash, amount_grains)]);
    fed.rpc.mine_empty_blocks(3);
    fed.engine.tick_l1_sync().unwrap();

    let (note, _resp) = wallet.mint(&fed_id, &quote.quote_id).await.unwrap();
    assert_eq!(note.amount, amount_grains);
}

#[tokio::test]
async fn full_e2e_live_http_real_stark_mint_send_receive_melt_confirm_restore() {
    let fed = spawn_live_federation(Network::Devnet, 10).await;
    let fed_id = fed.engine.federation_id();

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let restore_dir = tempfile::tempdir().unwrap();

    // 1. Initialize Alice's encrypted wallet & join federation (verifies 3-of-4 ML-DSA-65 root attestation!).
    let (mut alice, alice_mnemonic) = Wallet::init(
        alice_dir.path(),
        Network::Devnet,
        Some("alice-pass".into()),
        Some(500_000),
    )
    .unwrap();
    let info = alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    assert_eq!(info.federation_id, fed_id);

    // 2. Mint 200,000 grains for Alice via L1 deposit + confirmation.
    fund_wallet_via_mint(&fed, &mut alice, 200_000).await;
    assert_eq!(alice.balance_for_federation(&fed_id), 200_000);

    // 3. Alice sends 50,000 grains via REAL STARK `/v1/swap` -> `scashA...` bearer note + 149,999 change!
    let send_res = alice.send(&fed_id, 50_000, "espresso").await.unwrap();
    assert!(send_res.token.starts_with("scashA"));
    assert_eq!(send_res.fee_grains, 1);
    assert_eq!(send_res.change_grains, 149_999);
    assert_eq!(alice.balance_for_federation(&fed_id), 149_999);

    // Verify scashA... token checksum & compact decoding.
    let decoded = TokenV1::decode_string(&send_res.token).unwrap();
    assert_eq!(decoded.memo, "espresso");
    assert_eq!(decoded.notes.len(), 1);
    assert_eq!(decoded.notes[0].amount, 50_000);

    // 4. Bob receives via MANDATORY swap-on-receipt (real STARK `/v1/swap` into Bob's HD secret)!
    let (mut bob, _bob_mnemonic) = Wallet::init(bob_dir.path(), Network::Devnet, None, None).unwrap();
    let (bob_note, _rx_swap) = bob.receive(&send_res.token).await.unwrap();
    assert_eq!(bob_note.amount, 49_999); // 50,000 - 1 grain swap fee
    assert_eq!(bob.balance_for_federation(&fed_id), 49_999);
    assert!(bob_note.hd_counter.is_some());

    // Replaying the same `scashA...` token MUST fail (double-spend rejected by spent nullifier!).
    assert!(bob.receive(&send_res.token).await.is_err());

    // 5. Alice melts 50,000 grains directly to a Scruple Devnet Bech32m L1 address (`dxsl1p...`)!
    //    (fee_reserve = 5,000 => melt_amount = 55,000 => held change = 149,999 - 55,000 = 94,999 grains)
    let l1_dest_hash = [0x77u8; 32];
    let l1_dest_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &l1_dest_hash);
    let melt_sub = alice
        .melt(&fed_id, &l1_dest_addr, 50_000, MeltSpeed::Batched, false)
        .await
        .unwrap();
    assert_eq!(melt_sub.response.state, MeltState::Pending);
    assert_eq!(melt_sub.change_grains, 94_999);
    // Input note is PendingMelt and held change is NOT yet spendable until L1 confirms!
    assert_eq!(alice.balance_for_federation(&fed_id), 0);

    // Broadcast batched L1 melt tx -> mine standard confirmations -> tick_l1_sync finalizes CONFIRMED!
    let batch_report = fed.engine.tick_melt_batch().unwrap();
    assert_eq!(batch_report.melts_broadcast, 1);
    fed.rpc.mine_mempool_block();
    fed.rpc.mine_empty_blocks(2);
    let sync_report = fed.engine.tick_l1_sync().unwrap();
    assert_eq!(sync_report.batches_confirmed, 1);

    // Verify L1 recipient UTXO confirmed on Scruple L1 with exact 50,000 grains!
    let l1_utxos = fed.rpc.utxos(&[l1_dest_hash]).unwrap();
    assert_eq!(l1_utxos.len(), 1);
    assert_eq!(l1_utxos[0].utxo.output.amount, 50_000);

    // Alice polls melt -> change note (94,999 grains) activated and spendable!
    let confirmed_q = alice
        .poll_melt(&fed_id, &melt_sub.quote.quote_id)
        .await
        .unwrap();
    assert_eq!(confirmed_q.state, MeltState::Confirmed);
    assert_eq!(alice.balance_for_federation(&fed_id), 94_999);

    // 6. BIP-39 Deterministic Restore into a fresh wallet directory (padded/shuffled `/v1/restore`
    //    & `/v1/checkstate`, monotonic HD counter MUST NOT reset to 0!).
    let (restored_alice, summaries) = Wallet::restore_from_mnemonic(
        restore_dir.path(),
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
    assert_eq!(summaries[0].restored_balance_grains, 94_999);
    assert_eq!(restored_alice.balance_for_federation(&fed_id), 94_999);

    // Counter 0 = mint, counter 1 = send change, counter 2 = melt change -> max discovered = 2.
    // Next counter MUST be >= 2 + 1 + 16 = 19 (NEVER reset to 0!).
    let expected_min_counter = 2 + 1 + MonotonicCounterTracker::RESTORE_SAFETY_MARGIN;
    assert_eq!(
        restored_alice.data().counters.peek(&fed_id, 0),
        expected_min_counter
    );

    let _ = fed.shutdown_tx.send(true);
}

#[tokio::test]
async fn failover_soft_cap_network_guard_and_attestation_verification() {
    let fed = spawn_live_federation(Network::Devnet, 40).await;
    let fed_id = fed.engine.federation_id();

    // 1. Network mismatch rejected on join (Testnet wallet joining Devnet federation).
    let wrong_net_dir = tempfile::tempdir().unwrap();
    let (mut testnet_wallet, _) =
        Wallet::init(wrong_net_dir.path(), Network::Testnet, None, None).unwrap();
    let net_err = testnet_wallet
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap_err();
    assert!(matches!(net_err, WalletError::NetworkMismatch { .. }));

    // 2. Multi-guardian failover: dead URL first, live URL second -> succeeds seamlessly!
    let w_dir = tempfile::tempdir().unwrap();
    let (mut wallet, _) = Wallet::init(w_dir.path(), Network::Devnet, None, Some(100_000)).unwrap();
    let failover_urls = vec!["http://127.0.0.1:1".to_string(), fed.base_url.clone()];
    let info = wallet
        .join_federation(&failover_urls, Some(100_000))
        .await
        .unwrap();
    assert_eq!(info.federation_id, fed_id);

    // 3. Soft balance cap enforcement!
    let cap_err = wallet.mint_quote(&fed_id, 150_000).await.unwrap_err();
    assert!(matches!(cap_err, WalletError::SoftBalanceCapExceeded { .. }));
    let ok_quote = wallet.mint_quote(&fed_id, 50_000).await.unwrap();
    assert_eq!(ok_quote.amount_grains, 50_000);

    // 4. Melt client-side guards: cross-network address & below DUST_FLOOR rejected immediately!
    let mainnet_addr = format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &[0x11; 32]);
    assert!(wallet
        .melt(&fed_id, &mainnet_addr, 10_000, MeltSpeed::Batched, false)
        .await
        .is_err());
    let dev_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x11; 32]);
    assert!(wallet
        .melt(&fed_id, &dev_addr, 4_999, MeltSpeed::Batched, false)
        .await
        .is_err());

    // 5. Forged / tampered ML-DSA-65 root attestation rejected!
    let mut root = fed.engine.merkle_root(0).unwrap();
    verify_merkle_root_response(&info, &root).unwrap();
    root.anchor_root[0] ^= 0x01;
    assert!(matches!(
        verify_merkle_root_response(&info, &root),
        Err(WalletError::InvalidAttestation(_))
    ));

    let _ = fed.shutdown_tx.send(true);
}

#[tokio::test]
async fn cross_federation_post_quantum_htlc_atomic_swap_live_http() {
    let fed_a = spawn_live_federation(Network::Devnet, 90).await;
    let fed_b = spawn_live_federation(Network::Devnet, 140).await;
    let fed_a_id = fed_a.engine.federation_id();
    let fed_b_id = fed_b.engine.federation_id();
    assert_ne!(fed_a_id, fed_b_id);

    let alice_dir = tempfile::tempdir().unwrap();
    let router_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();

    let (mut alice, _) = Wallet::init(alice_dir.path(), Network::Devnet, None, None).unwrap();
    let (mut router, _) = Wallet::init(router_dir.path(), Network::Devnet, None, None).unwrap();
    let (mut bob, _) = Wallet::init(bob_dir.path(), Network::Devnet, None, None).unwrap();

    alice
        .join_federation(std::slice::from_ref(&fed_a.base_url), None)
        .await
        .unwrap();
    router
        .join_federation(std::slice::from_ref(&fed_a.base_url), None)
        .await
        .unwrap();
    router
        .join_federation(std::slice::from_ref(&fed_b.base_url), None)
        .await
        .unwrap();
    bob.join_federation(std::slice::from_ref(&fed_b.base_url), None)
        .await
        .unwrap();

    // Fund Alice on Federation A (100,000 grains) and Liquidity Router on Federation B (100,000 grains).
    fund_wallet_via_mint(&fed_a, &mut alice, 100_000).await;
    fund_wallet_via_mint(&fed_b, &mut router, 100_000).await;

    // Execute full 100% post-quantum BLAKE3 + SQIsign + STARK cross-federation HTLC swap!
    let res = cross_fed_htlc_swap(
        &mut alice,
        &mut router,
        &mut bob,
        &fed_a_id,
        &fed_b_id,
        20_000, // Bob invoice amount on Fed B
        500,    // Routing fee on Fed A
        600,    // Fed A locktime offset (s)
        180,    // Fed B locktime offset (s)
    )
    .await
    .unwrap();

    assert_eq!(res.bob_received_grains, 19_999); // 20,000 - 1 grain Fed B swap fee
    assert_eq!(res.router_claimed_grains, 20_499); // 20,500 - 1 grain Fed A swap fee
    assert_eq!(bob.balance_for_federation(&fed_b_id), 19_999);
    assert_eq!(router.balance_for_federation(&fed_a_id), 20_499);
    assert_eq!(router.balance_for_federation(&fed_b_id), 79_999); // 100,000 - 20,000 - 1
    assert_eq!(alice.balance_for_federation(&fed_a_id), 79_499); // 100,000 - 20,500 - 1

    let _ = fed_a.shutdown_tx.send(true);
    let _ = fed_b.shutdown_tx.send(true);
}
