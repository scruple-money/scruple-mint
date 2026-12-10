use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use tokio::net::TcpListener;
use tokio::sync::watch;

use scruple_cash_core::{
    compute_commitment, compute_melt_bind_digest_with_refund, compute_note_id, compute_nullifier,
    compute_swap_bind_digest, format_address_bech32m, parse_bech32m_for_network, CheckStateRequest,
    CheckStateResponse, Hash32, MeltQuote, MeltQuoteRequest, MeltRequest, MeltResponse, MeltSpeed,
    MeltState, MerkleRootResponse, MintOutputSpec, MintQuote, MintQuoteRequest, MintQuoteState,
    MintRequest, MintResponse, Network, NullifierState, SwapRequest, SwapResponse,
    ADDR_VERSION_SQISIGN_L1, BEARER_LOCK_HASH,
};
use scruple_mint_api::{
    assemble_federation_dir, build_peer_router, build_router, init_guardian_dir,
    load_federation_auto, serve_listener, ApiConfig, ApiState, AssembleFederationParams,
    DistributedBftDriver, ForwardActionRequest, InitGuardianParams, MeltSigRequest,
    RateLimitConfig, TxObsRequest, LOCAL_GUARDIAN_KEY_FILE,
};
use scruple_mint_fed::{
    build_single_guardian_setup, generate_local_guardian_keys_from_seeds, BftAction, FedStorage,
    FederationConfig, FederationEngine, GuardianPublicBundle, LocalGuardianSecretFile,
    MockScrupleL1Rpc, Output, ScrupleL1Rpc, SwapMeltStatement, TestDigestStarkVerifier, VaultTier,
};

struct LiveGuardianNode {
    guardian_id: u8,
    public_url: String,
    peer_url: String,
    db_path: PathBuf,
    engine: Arc<FederationEngine<MockScrupleL1Rpc, TestDigestStarkVerifier>>,
    driver: Arc<DistributedBftDriver<MockScrupleL1Rpc, TestDigestStarkVerifier>>,
    shutdown_tx: watch::Sender<bool>,
}

async fn spawn_four_server_cluster(
    rpc: MockScrupleL1Rpc,
    db_paths: &[PathBuf],
) -> (
    Vec<LiveGuardianNode>,
    Vec<GuardianPublicBundle>,
    Vec<LocalGuardianSecretFile>,
    BTreeMap<u8, String>,
) {
    let network = Network::Devnet;
    let mut public_listeners = Vec::new();
    let mut peer_listeners = Vec::new();
    let mut public_urls = Vec::new();
    let mut peer_urls_vec = Vec::new();
    let mut peer_url_map = BTreeMap::new();

    for idx in 0..4usize {
        let gid = (idx + 1) as u8;
        let pub_l = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let peer_l = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let pub_url = format!("http://{}", pub_l.local_addr().unwrap());
        let peer_url = format!("http://{}", peer_l.local_addr().unwrap());
        peer_url_map.insert(gid, peer_url.clone());
        public_listeners.push(pub_l);
        peer_listeners.push(peer_l);
        public_urls.push(pub_url);
        peer_urls_vec.push(peer_url);
    }

    let mut bundles = Vec::with_capacity(4);
    let mut secrets = Vec::with_capacity(4);
    for idx in 0..4usize {
        let gid = (idx + 1) as u8;
        let (_cold_seed, secret, bundle) = generate_local_guardian_keys_from_seeds(
            gid,
            format!("guardian-{gid}"),
            public_urls[idx].clone(),
            peer_urls_vec[idx].clone(),
            16,
            16,
            [gid.wrapping_add(10); 64],
            [gid.wrapping_add(50); 64],
            [gid.wrapping_add(90); 32],
        )
        .unwrap();
        bundles.push(bundle);
        secrets.push(secret);
    }

    // Seed Hot Pool UTXO on L1 using the canonical Hot address 0 derived by guardian 1.
    {
        let (_desc, _q, mut vk) =
            build_single_guardian_setup(network, 3, &bundles, &secrets[0]).unwrap();
        let hot0 = vk.derive_address(VaultTier::HotPayoutPool, 0).unwrap();
        rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, 5_000_000)]);
        rpc.mine_empty_blocks(3);
    }

    let mut nodes = Vec::with_capacity(4);
    for idx in 0..4usize {
        let gid = (idx + 1) as u8;
        let (descriptors, quorum, vault_keys) =
            build_single_guardian_setup(network, 3, &bundles, &secrets[idx]).unwrap();
        assert!(quorum.is_distributed_single_key());
        assert_eq!(quorum.local_guardian_id(), Some(gid));
        assert!(vault_keys.is_single_guardian_mode());

        let mut cfg = FederationConfig::default_for_network(network, 3, descriptors, 1_800_000_000);
        cfg.fees.swap_fee_grains = 1;
        cfg.fees.min_melt_fee_reserve_grains = 5_000;

        let storage = FedStorage::open(&db_paths[idx]).unwrap();
        let engine = Arc::new(
            FederationEngine::new(
                cfg,
                quorum,
                vault_keys,
                storage,
                rpc.clone(),
                TestDigestStarkVerifier,
            )
            .unwrap(),
        );
        engine.sync_vault_utxos_from_l1().unwrap();

        let driver = Arc::new(
            DistributedBftDriver::new(
                Arc::clone(&engine),
                peer_url_map.clone(),
                Some(Duration::from_millis(800)),
            )
            .unwrap(),
        );

        let state = ApiState::new(
            Arc::clone(&engine),
            ApiConfig {
                rate_limit: RateLimitConfig::permissive(),
                ..ApiConfig::default()
            },
        )
        .with_bft_driver(Arc::clone(&driver));

        // Mount public routes ONLY on public listener, and `/internal/v1/bft/*` ONLY on dedicated peer listener!
        let public_router = build_router(state);
        let peer_router = build_peer_router(Arc::clone(&driver));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let pub_l = public_listeners.remove(0);
        let peer_l = peer_listeners.remove(0);
        let rx1 = shutdown_rx.clone();
        let rx2 = shutdown_rx;
        tokio::spawn(async move {
            let _ = serve_listener(pub_l, public_router, rx1).await;
        });
        tokio::spawn(async move {
            let _ = serve_listener(peer_l, peer_router, rx2).await;
        });

        nodes.push(LiveGuardianNode {
            guardian_id: gid,
            public_url: public_urls[idx].clone(),
            peer_url: peer_urls_vec[idx].clone(),
            db_path: db_paths[idx].clone(),
            engine,
            driver,
            shutdown_tx,
        });
    }

    (nodes, bundles, secrets, peer_url_map)
}

#[test]
fn distributed_ceremony_init_guardian_assemble_and_load_auto() {
    let root = tempfile::tempdir().unwrap();
    let mut dirs = Vec::new();
    let mut bundle_paths = Vec::new();

    // 1. Run `init_guardian_dir` independently for 4 separate servers.
    for gid in 1u8..=4 {
        let gdir = root.path().join(format!("g{gid}"));
        let pub_out = root.path().join(format!("g{gid}.pub.json"));
        let out = init_guardian_dir(
            &gdir,
            &pub_out,
            InitGuardianParams {
                network: Network::Testnet,
                guardian_id: gid,
                name: format!("guardian-{gid}"),
                api_url: format!("https://g{gid}.example.com"),
                peer_url: format!("http://10.10.0.{gid}:4338"),
                cold_hd_count: 16,
                hot_hd_count: 16,
                force: false,
            },
        )
        .unwrap();
        assert_eq!(out.guardian_id, gid);
        assert_eq!(out.cold_master_seed_once_hex.len(), 128);

        // Cold seed MUST NEVER appear anywhere in `local_guardian_key.json` or the public bundle!
        let key_text = std::fs::read_to_string(gdir.join(LOCAL_GUARDIAN_KEY_FILE)).unwrap();
        assert!(!key_text.contains(&out.cold_master_seed_once_hex));
        let pub_text = std::fs::read_to_string(&pub_out).unwrap();
        assert!(!pub_text.contains(&out.cold_master_seed_once_hex));

        // Refuses overwrite without `--force`.
        assert!(init_guardian_dir(
            &gdir,
            &pub_out,
            InitGuardianParams {
                network: Network::Testnet,
                guardian_id: gid,
                name: format!("guardian-{gid}"),
                api_url: format!("https://g{gid}.example.com"),
                peer_url: format!("http://10.10.0.{gid}:4338"),
                cold_hd_count: 16,
                hot_hd_count: 16,
                force: false,
            },
        )
        .is_err());

        dirs.push(gdir);
        bundle_paths.push(pub_out);
    }

    // 2. Unsafe 2-of-4 BFT quorum MUST be rejected by `assemble_federation_dir`!
    let unsafe_err = assemble_federation_dir(
        &dirs[0],
        &bundle_paths,
        AssembleFederationParams {
            network: Network::Testnet,
            threshold: 2,
            hot_pool_cap_grains: 50_000_000_000,
            hot_hourly_rate_limit_grains: 5_000_000_000,
            hot_daily_rate_limit_grains: 25_000_000_000,
            force: false,
        },
    )
    .unwrap_err();
    assert!(
        unsafe_err.to_string().contains("3M") || unsafe_err.to_string().contains("unsafe"),
        "unexpected unsafe quorum error: {unsafe_err}"
    );

    // 3. Safe 3-of-4 assembly across all 4 servers converges to IDENTICAL federation_id & vault addresses!
    let mut outputs = Vec::new();
    for (idx, gdir) in dirs.iter().enumerate() {
        let out = assemble_federation_dir(
            gdir,
            &bundle_paths,
            AssembleFederationParams {
                network: Network::Testnet,
                threshold: 3,
                hot_pool_cap_grains: 50_000_000_000,
                hot_hourly_rate_limit_grains: 5_000_000_000,
                hot_daily_rate_limit_grains: 25_000_000_000,
                force: false,
            },
        )
        .unwrap();
        assert_eq!(out.local_guardian_id, (idx + 1) as u8);
        assert_eq!(out.peer_urls.len(), 4);
        outputs.push(out);
    }
    for out in &outputs[1..] {
        assert_eq!(out.federation_id, outputs[0].federation_id);
        assert_eq!(out.cold_vault_address, outputs[0].cold_vault_address);
        assert_eq!(out.hot_pool_address, outputs[0].hot_pool_address);
    }

    // 4. `load_federation_auto` detects distributed single-key mode on every server.
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    for (idx, gdir) in dirs.iter().enumerate() {
        let loaded = load_federation_auto(gdir, rpc.clone(), Some(Network::Testnet), None).unwrap();
        assert!(loaded.distributed);
        assert_eq!(loaded.peer_urls.len(), 4);
        assert!(loaded.engine.quorum().is_distributed_single_key());
        assert_eq!(
            loaded.engine.quorum().local_guardian_id(),
            Some((idx + 1) as u8)
        );
        // Deterministic genesis timestamp `0` across all independently assembled servers.
        assert_eq!(loaded.engine.info().unwrap().epoch_timestamp, 0);
    }
}

#[tokio::test]
async fn four_server_distributed_http_bft_full_lifecycle_failover_and_catchup() {
    let dir = tempfile::tempdir().unwrap();
    let db_paths: Vec<PathBuf> = (1..=4)
        .map(|i| dir.path().join(format!("g{i}.redb")))
        .collect();
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);

    let (mut nodes, bundles, secrets, peer_url_map) =
        spawn_four_server_cluster(rpc.clone(), &db_paths).await;
    let client = reqwest::Client::new();
    let fed_id = nodes[0].engine.federation_id();

    // 0. Verify peer routes are isolated onto `--peer-bind` (NOT exposed on public port!)
    //    AND forged/unauthenticated peer requests are rejected!
    let pub_peer_check = client
        .get(format!("{}/internal/v1/bft/log", nodes[0].public_url))
        .send()
        .await
        .unwrap();
    assert_eq!(pub_peer_check.status(), 404);

    let forged_fwd = client
        .post(format!("{}/internal/v1/bft/forward", nodes[0].peer_url))
        .json(&ForwardActionRequest {
            federation_id: fed_id,
            from_guardian_id: 2,
            min_view: 0,
            action: BftAction::ResetCircuitBreaker,
            sig: vec![0xDE; 64],
        })
        .send()
        .await
        .unwrap();
    assert!(!forged_fwd.status().is_success());

    let forged_tx_obs = client
        .post(format!("{}/internal/v1/bft/tx-obs", nodes[0].peer_url))
        .json(&TxObsRequest {
            federation_id: fed_id,
            from_guardian_id: 2,
            txids: vec![[0x11; 32]],
            sig: vec![0xAD; 64],
        })
        .send()
        .await
        .unwrap();
    assert!(!forged_tx_obs.status().is_success());

    let forged_melt_sig = client
        .post(format!("{}/internal/v1/bft/melt-sig", nodes[0].peer_url))
        .json(&MeltSigRequest {
            federation_id: fed_id,
            from_guardian_id: 2,
            batch_id: "batch_fake".into(),
            sig: vec![0xBE; 64],
        })
        .send()
        .await
        .unwrap();
    assert!(!forged_melt_sig.status().is_success());

    // 1. Client posts `CreateMintQuote` to a FOLLOWER (not expected leader for seq=1, view=0)!
    let seq1_leader = nodes[0].engine.expected_leader(1, 0);
    let follower_idx = nodes
        .iter()
        .position(|n| n.guardian_id != seq1_leader)
        .unwrap();
    let quote: MintQuote = client
        .post(format!(
            "{}/v1/mint/quote/xsl",
            nodes[follower_idx].public_url
        ))
        .json(&MintQuoteRequest {
            amount_grains: 200_000,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(quote.state, MintQuoteState::Unpaid);

    // 2. Credit L1 deposit, mine 2 blocks (Devnet standard_confirmations=2), and run distributed deposit consensus!
    let (_ver, dep_hash) = parse_bech32m_for_network(&quote.address, Network::Devnet).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 200_000)]);
    rpc.mine_empty_blocks(3);

    let dep_rep = nodes[follower_idx]
        .driver
        .tick_distributed_deposits()
        .await
        .unwrap();
    assert_eq!(dep_rep.quotes_confirmed, 1);

    let paid_quote: MintQuote = client
        .get(format!(
            "{}/v1/mint/quote/xsl/{}",
            nodes[0].public_url, quote.quote_id
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(paid_quote.state, MintQuoteState::Paid);

    // 3. Mint via public HTTP on guardian 3 -> returns MintResponse with >= 3 ML-DSA-65 sigs!
    let secret0: Hash32 = [0xA1; 32];
    let note_id0 = compute_note_id(&secret0);
    let mint_resp: MintResponse = client
        .post(format!("{}/v1/mint/xsl", nodes[2].public_url))
        .json(&MintRequest {
            quote_id: quote.quote_id.clone(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 200_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: note_id0,
                recovery_hint: None,
            }],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mint_resp.leaf_indices, vec![0]);
    assert!(mint_resp.guardian_sigs.len() >= 3);

    // 4. Swap via public HTTP on guardian 4 -> returns SwapResponse with >= 3 ML-DSA-65 sigs!
    let cm0 = compute_commitment(&fed_id, 0, 200_000, &BEARER_LOCK_HASH, &note_id0).unwrap();
    let nf0 = compute_nullifier(&fed_id, 0, &cm0, &secret0);
    let secret1: Hash32 = [0xB2; 32];
    let note_id1 = compute_note_id(&secret1);
    let cm1 = compute_commitment(&fed_id, 0, 199_999, &BEARER_LOCK_HASH, &note_id1).unwrap();
    let swap_bind = compute_swap_bind_digest("req_dist_swap_1", &[]);
    let swap_proof = TestDigestStarkVerifier::make_test_proof(&SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf0],
        out_commitments: vec![cm1],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest: swap_bind,
    });
    let swap_resp: SwapResponse = client
        .post(format!("{}/v1/swap", nodes[3].public_url))
        .json(&SwapRequest {
            request_id: "req_dist_swap_1".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf0],
            out_commitments: vec![cm1],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 1,
            bind_digest: swap_bind,
            stark_proof_b64: BASE64_STD.encode(swap_proof),
            lock_witnesses: vec![],
            recovery_hints: vec![],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(swap_resp.leaf_indices, vec![1]);
    assert!(swap_resp.guardian_sigs.len() >= 3);

    // 5. Melt via public HTTP + distributed SQIsign 3-of-4 partial signature assembly + L1 confirm!
    let rx_hash: Hash32 = [0x77; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let melt_quote: MeltQuote = client
        .post(format!("{}/v1/melt/quote/xsl", nodes[1].public_url))
        .json(&MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let nf1 = compute_nullifier(&fed_id, 0, &cm1, &secret1);
    let secret_chg: Hash32 = [0xC3; 32];
    let cm_chg = compute_commitment(
        &fed_id,
        0,
        94_999,
        &BEARER_LOCK_HASH,
        &compute_note_id(&secret_chg),
    )
    .unwrap();
    let melt_bind = compute_melt_bind_digest_with_refund(
        "req_dist_melt_1",
        &melt_quote.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        100_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let melt_proof = TestDigestStarkVerifier::make_test_proof(&SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: swap_resp.new_root,
        nullifiers: vec![nf1],
        out_commitments: vec![cm_chg],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 105_000,
        fee: 0,
        bind_digest: melt_bind,
    });
    let melt_resp: MeltResponse = client
        .post(format!("{}/v1/melt/xsl", nodes[0].public_url))
        .json(&MeltRequest {
            request_id: "req_dist_melt_1".into(),
            quote_id: melt_quote.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: swap_resp.new_root,
            nullifiers: vec![nf1],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: melt_bind,
            stark_proof_b64: BASE64_STD.encode(melt_proof),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(melt_resp.state, MeltState::Pending);

    // Propose melt batch + collect 3-of-4 single-key SQIsign partial sigs + assemble + broadcast!
    let melt_rep = nodes[0].driver.tick_distributed_melts().await.unwrap();
    assert_eq!(melt_rep.batches_proposed, 1);
    assert_eq!(melt_rep.batches_broadcast, 1);

    // Mine the broadcast L1 melt tx to Devnet standard confirmations (2 blocks) and confirm!
    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(2);
    let confirmed_batches = nodes[2]
        .driver
        .tick_distributed_l1_confirmations()
        .await
        .unwrap();
    assert_eq!(confirmed_batches, 1);

    // Verify L1 recipient received exact 100,000 grains AND all 4 servers converged bit-for-bit!
    let l1_utxos = rpc.utxos(&[rx_hash]).unwrap();
    assert_eq!(l1_utxos.len(), 1);
    assert_eq!(l1_utxos[0].utxo.output.amount, 100_000);

    let root0: MerkleRootResponse = client
        .get(format!("{}/v1/merkle/root/0", nodes[0].public_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(root0.leaf_count, 3);
    assert!(root0.guardian_sigs.len() >= 3);

    for node in &nodes {
        let mr: MerkleRootResponse = client
            .get(format!("{}/v1/merkle/root/0", node.public_url))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(mr.anchor_root, root0.anchor_root);
        assert_eq!(mr.leaf_count, 3);
        assert!(mr.guardian_sigs.len() >= 3);

        let mq: MeltQuote = client
            .get(format!(
                "{}/v1/melt/quote/xsl/{}",
                node.public_url, melt_quote.quote_id
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(mq.state, MeltState::Confirmed);
        assert_eq!(mq.change_leaf_indices, vec![2]);

        let cs: CheckStateResponse = client
            .post(format!("{}/v1/checkstate", node.public_url))
            .json(&CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf0, nf1],
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            cs.states,
            vec![NullifierState::Spent, NullifierState::Spent]
        );
    }

    // 6. LEADER FAILOVER + AUTOMATIC VIEW CHANGE + OFFLINE GUARDIAN CATCH-UP!
    let cur_seq = nodes[0]
        .engine
        .bft_replica_state()
        .unwrap()
        .current_epoch_seq;
    let next_leader_gid = nodes[0].engine.expected_leader(cur_seq + 1, 0);
    let kill_idx = nodes
        .iter()
        .position(|n| n.guardian_id == next_leader_gid)
        .unwrap();

    // Shut down the expected leader for `cur_seq + 1`!
    let killed_db = nodes[kill_idx].db_path.clone();
    let _ = nodes[kill_idx].shutdown_tx.send(true);
    // Drop the dead node's Arc handles so redb file lock is released cleanly before restart.
    let dead_node = nodes.remove(kill_idx);
    drop(dead_node);
    // Give Axum listener a brief moment to close its socket cleanly.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Client sends 2 write requests to surviving servers -> automatic view-change elects online leader!
    let failover_q1: MintQuote = client
        .post(format!("{}/v1/mint/quote/xsl", nodes[0].public_url))
        .json(&MintQuoteRequest {
            amount_grains: 45_000,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(failover_q1.amount_grains, 45_000);

    let failover_q2: MintQuote = client
        .post(format!("{}/v1/mint/quote/xsl", nodes[1].public_url))
        .json(&MintQuoteRequest {
            amount_grains: 55_000,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(failover_q2.amount_grains, 55_000);

    let target_replica = nodes[0].engine.bft_replica_state().unwrap();
    assert_eq!(target_replica.current_epoch_seq, cur_seq + 2);

    // Restart the previously offline guardian from its persisted `redb` file & catch up via `/internal/v1/bft/log`!
    let secret_idx = (next_leader_gid - 1) as usize;
    let (descriptors, quorum, vault_keys) =
        build_single_guardian_setup(Network::Devnet, 3, &bundles, &secrets[secret_idx]).unwrap();
    let mut cfg =
        FederationConfig::default_for_network(Network::Devnet, 3, descriptors, 1_800_000_000);
    cfg.fees.swap_fee_grains = 1;
    cfg.fees.min_melt_fee_reserve_grains = 5_000;
    let restarted_storage = FedStorage::open(&killed_db).unwrap();
    let restarted_engine = Arc::new(
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            restarted_storage,
            rpc.clone(),
            TestDigestStarkVerifier,
        )
        .unwrap(),
    );
    let restarted_driver = DistributedBftDriver::new(
        Arc::clone(&restarted_engine),
        peer_url_map,
        Some(Duration::from_millis(800)),
    )
    .unwrap();

    assert_eq!(
        restarted_engine
            .bft_replica_state()
            .unwrap()
            .current_epoch_seq,
        cur_seq
    );
    let replayed = restarted_driver.sync_from_peers().await.unwrap();
    assert_eq!(replayed, 2);
    let caught_up = restarted_engine.bft_replica_state().unwrap();
    assert_eq!(
        caught_up.current_epoch_seq,
        target_replica.current_epoch_seq
    );
    assert_eq!(caught_up.last_epoch_hash, target_replica.last_epoch_hash);
    assert_eq!(
        restarted_engine
            .get_mint_quote(&failover_q1.quote_id)
            .unwrap()
            .amount_grains,
        45_000
    );
    assert_eq!(
        restarted_engine
            .get_mint_quote(&failover_q2.quote_id)
            .unwrap()
            .amount_grains,
        55_000
    );

    for node in &nodes {
        let _ = node.shutdown_tx.send(true);
    }
}
