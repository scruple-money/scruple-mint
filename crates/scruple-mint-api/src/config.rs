//! Persistent federation initialization and daemon bootstrap helpers for `scruple-mint`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use scruple_cash_core::{
    compute_federation_id, derive_multisig_pubkey, validate_federation_quorum, CustodyMode,
    FeePolicy, GuardianDescriptor, Hash32, L1Policy, MintLimits, Network, PK_LEN,
    SUITE_PQ_STARK_BLAKE3,
};
use scruple_mint_fed::{
    FedError, FedResult, FedStorage, FederationConfig, FederationEngine, GuardianBftKeypair,
    GuardianQuorum, HotSignerPolicy, ScrupleCashZkVerifier, ScrupleL1Rpc, VaultKeyManager,
    COLD_VAULT_ACCOUNT, HOT_POOL_ACCOUNT,
};

pub const FEDERATION_CONFIG_FILE: &str = "federation.json";
pub const GUARDIAN_KEYS_FILE: &str = "guardian_keys.json";
pub const STATE_DB_FILE: &str = "federation.redb";

/// Parameters for initializing a fresh federation data directory.
#[derive(Debug, Clone)]
pub struct InitFederationParams {
    pub network: Network,
    pub mode: CustodyMode,
    pub threshold: u8,
    pub guardians_total: u8,
    pub base_url: String,
    pub hot_pool_cap_grains: u64,
    pub hot_hourly_rate_limit_grains: u64,
    pub hot_daily_rate_limit_grains: u64,
    pub cold_pool_size: u32,
    /// When `false`, refuse to overwrite an existing `federation.json` or `guardian_keys.json`.
    pub force: bool,
}

/// Public federation configuration persisted in `<data-dir>/federation.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationFileConfig {
    pub federation_id_hex: String,
    pub network: Network,
    pub suite_id: u8,
    pub custody_mode: CustodyMode,
    pub threshold: u8,
    pub guardians: Vec<GuardianDescriptor>,
    pub fees: FeePolicy,
    pub limits: MintLimits,
    pub l1_policy: L1Policy,
    pub hot_signer_policy: HotSignerPolicy,
    pub initial_epoch_timestamp: u64,
    /// Optional persisted tuning fields (M3; backward-compatible defaults for older JSON files).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mint_quote_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub melt_quote_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rbf_retry_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rbf_fee_step_grains: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_sunset_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tree_age_epochs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_clock_step_secs: Option<u64>,
    /// Pre-derived air-gapped Cold Reserve SQIsign pubkey batches (`index -> hex(pk83)[]`).
    pub cold_pubkey_batches: BTreeMap<u32, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredBftKey {
    pub guardian_id: u8,
    pub mldsa65_pk_hex: String,
    /// 32-byte deterministic ML-DSA-65 seed (or legacy raw secret key bytes).
    #[serde(alias = "mldsa65_sk_hex")]
    pub mldsa65_seed_hex: String,
}

/// Online guardian signing keys persisted in `<data-dir>/guardian_keys.json` (mode `0600`).
/// Cold Reserve private keys are NEVER written to online daemon storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianKeysFile {
    pub bft_keys: Vec<StoredBftKey>,
    pub hot_master_seeds_hex: Vec<String>,
}

/// Summary returned after `init_federation_dir`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitFederationOutput {
    pub federation_id: String,
    pub network: Network,
    pub custody_mode: CustodyMode,
    pub threshold: u8,
    pub guardians_total: u8,
    pub cold_vault_address: String,
    pub hot_pool_address: String,
    pub data_dir: PathBuf,
    /// Air-gapped Cold Reserve master seeds (hex, 64 bytes each) printed ONCE on init so operators
    /// can back them up offline; never stored in `guardian_keys.json`.
    pub cold_master_seeds_once_hex: Vec<String>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_800_000_000)
}

fn write_file_atomic(path: &Path, bytes: &[u8], secret: bool) -> FedResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| FedError::Storage(e.to_string()))?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).map_err(|e| FedError::Storage(e.to_string()))?;
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(&tmp, perms).map_err(|e| FedError::Storage(e.to_string()))?;
    }
    #[cfg(not(unix))]
    let _ = secret;
    fs::rename(&tmp, path).map_err(|e| FedError::Storage(e.to_string()))?;
    Ok(())
}

/// Initialize a new federation directory with ML-DSA-65 BFT keypairs, pre-derived Cold Reserve
/// SQIsign pubkey batches, online Hot Pool seeds, `federation.json`, `guardian_keys.json`, and
/// the initial `federation.redb` database.
pub fn init_federation_dir(
    data_dir: &Path,
    params: InitFederationParams,
) -> FedResult<InitFederationOutput> {
    validate_federation_quorum(params.mode, params.threshold, params.guardians_total)?;
    // M4: Refuse to clobber existing federation keys/config unless `--force` is explicitly set.
    let cfg_path = data_dir.join(FEDERATION_CONFIG_FILE);
    let keys_path = data_dir.join(GUARDIAN_KEYS_FILE);
    if !params.force && (cfg_path.exists() || keys_path.exists()) {
        return Err(FedError::Conflict(format!(
            "refusing to overwrite existing federation files in {} (pass --force to re-initialize)",
            data_dir.display()
        )));
    }
    fs::create_dir_all(data_dir).map_err(|e| FedError::Storage(e.to_string()))?;

    let mut descriptors = Vec::with_capacity(params.guardians_total as usize);
    let mut bft_keys = Vec::with_capacity(params.guardians_total as usize);
    let mut cold_seeds: Vec<Zeroizing<[u8; 64]>> =
        Vec::with_capacity(params.guardians_total as usize);
    let mut hot_seeds: Vec<[u8; 64]> = Vec::with_capacity(params.guardians_total as usize);

    for gid in 0..params.guardians_total {
        let mut bft_seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(bft_seed.as_mut());
        let kp = GuardianBftKeypair::from_seed(gid, &bft_seed);

        // Derive sk bytes cleanly by reconstructing via fips204 deterministic seed or store seed-derived bytes.
        // We re-derive exact pk/sk using `fips204::ml_dsa_65::KG::keygen_from_seed`? `GuardianBftKeypair`
        // keeps `secret_key` private, so we serialize the 32-byte deterministic seed in `mldsa65_sk_hex`!
        let mut cold_seed = Zeroizing::new([0u8; 64]);
        let mut hot_seed = [0u8; 64];
        OsRng.fill_bytes(cold_seed.as_mut());
        OsRng.fill_bytes(&mut hot_seed);

        let cold_master_pk = derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0);
        let hot_master_pk = derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0);

        let url = if params.guardians_total == 1 {
            params.base_url.clone()
        } else {
            format!("{}/g{gid}", params.base_url.trim_end_matches('/'))
        };

        descriptors.push(GuardianDescriptor {
            guardian_id: gid,
            name: format!("guardian-{gid}"),
            url,
            mldsa65_pk: kp.public_key.to_vec(),
            cold_master_pk,
            hot_master_pk,
        });
        bft_keys.push(StoredBftKey {
            guardian_id: gid,
            mldsa65_pk_hex: hex::encode(kp.public_key),
            // 32-byte deterministic seed used with `GuardianBftKeypair::from_seed`
            mldsa65_seed_hex: hex::encode(*bft_seed),
        });
        cold_seeds.push(cold_seed);
        hot_seeds.push(hot_seed);
    }

    let pool_size = params.cold_pool_size.max(8);
    let mut cold_pubkey_batches = BTreeMap::new();
    let mut cold_raw_batches = BTreeMap::new();
    for idx in 0..pool_size {
        let mut hex_pks = Vec::with_capacity(cold_seeds.len());
        let mut raw_pks = Vec::with_capacity(cold_seeds.len());
        for seed in &cold_seeds {
            let pk = derive_multisig_pubkey(seed, COLD_VAULT_ACCOUNT, idx);
            hex_pks.push(hex::encode(pk));
            raw_pks.push(pk);
        }
        cold_pubkey_batches.insert(idx, hex_pks);
        cold_raw_batches.insert(idx, raw_pks);
    }

    let now = unix_now();
    let mut fed_cfg = FederationConfig::default_for_network(
        params.network,
        params.threshold,
        descriptors.clone(),
        now,
    );
    fed_cfg.custody_mode = params.mode;
    fed_cfg.hot_signer_policy.hot_pool_cap_grains = params.hot_pool_cap_grains;
    fed_cfg.hot_signer_policy.hot_hourly_rate_limit_grains = params.hot_hourly_rate_limit_grains;
    fed_cfg.hot_signer_policy.hot_daily_rate_limit_grains = params.hot_daily_rate_limit_grains;

    let fed_id = compute_federation_id(
        params.threshold,
        params.guardians_total,
        SUITE_PQ_STARK_BLAKE3,
        &descriptors,
    )?;

    let file_cfg = FederationFileConfig {
        federation_id_hex: hex::encode(fed_id),
        network: fed_cfg.network,
        suite_id: fed_cfg.suite_id,
        custody_mode: fed_cfg.custody_mode,
        threshold: fed_cfg.threshold,
        guardians: fed_cfg.guardians.clone(),
        fees: fed_cfg.fees.clone(),
        limits: fed_cfg.limits.clone(),
        l1_policy: fed_cfg.l1_policy.clone(),
        hot_signer_policy: fed_cfg.hot_signer_policy.clone(),
        initial_epoch_timestamp: now,
        mint_quote_ttl_secs: Some(fed_cfg.mint_quote_ttl_secs),
        melt_quote_ttl_secs: Some(fed_cfg.melt_quote_ttl_secs),
        rbf_retry_interval_secs: Some(fed_cfg.rbf_retry_interval_secs),
        rbf_fee_step_grains: Some(fed_cfg.rbf_fee_step_grains),
        tree_sunset_secs: Some(fed_cfg.tree_sunset_secs),
        max_tree_age_epochs: fed_cfg.max_tree_age_epochs,
        max_clock_step_secs: Some(fed_cfg.max_clock_step_secs),
        cold_pubkey_batches,
    };

    let keys_file = GuardianKeysFile {
        bft_keys,
        hot_master_seeds_hex: hot_seeds.iter().map(hex::encode).collect(),
    };

    let mut vault_keys = VaultKeyManager::from_cold_pubkeys_and_hot_seeds(
        params.network,
        params.threshold,
        params.guardians_total,
        cold_raw_batches,
        hot_seeds,
    )?;
    let cold_addr = vault_keys
        .derive_address(scruple_mint_fed::VaultTier::ColdReserve, 0)?
        .address;
    let hot_addr = vault_keys
        .derive_address(scruple_mint_fed::VaultTier::HotPayoutPool, 0)?
        .address;

    let cfg_json =
        serde_json::to_vec_pretty(&file_cfg).map_err(|e| FedError::Storage(e.to_string()))?;
    let keys_json =
        serde_json::to_vec_pretty(&keys_file).map_err(|e| FedError::Storage(e.to_string()))?;

    write_file_atomic(&data_dir.join(FEDERATION_CONFIG_FILE), &cfg_json, false)?;
    write_file_atomic(&data_dir.join(GUARDIAN_KEYS_FILE), &keys_json, true)?;

    // Initialize the `redb` database eagerly so `status` / `serve` can open it immediately.
    let _storage = FedStorage::open(data_dir.join(STATE_DB_FILE))?;

    let cold_master_seeds_once_hex = cold_seeds.iter().map(|s| hex::encode(s.as_ref())).collect();

    Ok(InitFederationOutput {
        federation_id: hex::encode(fed_id),
        network: params.network,
        custody_mode: params.mode,
        threshold: params.threshold,
        guardians_total: params.guardians_total,
        cold_vault_address: cold_addr,
        hot_pool_address: hot_addr,
        data_dir: data_dir.to_path_buf(),
        cold_master_seeds_once_hex,
    })
}

/// Load a `FederationEngine<R, ScrupleCashZkVerifier>` from an initialized `--data-dir`.
pub fn load_federation_engine<R: ScrupleL1Rpc>(
    data_dir: &Path,
    rpc: R,
    expected_network: Option<Network>,
    policy_overrides: Option<PolicyOverrides>,
) -> FedResult<FederationEngine<R, ScrupleCashZkVerifier>> {
    let cfg_bytes = fs::read(data_dir.join(FEDERATION_CONFIG_FILE)).map_err(|e| {
        FedError::Storage(format!(
            "failed to read {} (run `scruple-mint init-federation` first): {e}",
            data_dir.join(FEDERATION_CONFIG_FILE).display()
        ))
    })?;
    let file_cfg: FederationFileConfig =
        serde_json::from_slice(&cfg_bytes).map_err(|e| FedError::Storage(e.to_string()))?;

    if let Some(net) = expected_network {
        if file_cfg.network != net {
            return Err(FedError::InvalidRequest(format!(
                "data-dir is configured for network {}, but --network {net} was requested",
                file_cfg.network
            )));
        }
    }

    let keys_bytes = fs::read(data_dir.join(GUARDIAN_KEYS_FILE))
        .map_err(|e| FedError::Storage(format!("failed to read guardian keys: {e}")))?;
    let keys_file: GuardianKeysFile =
        serde_json::from_slice(&keys_bytes).map_err(|e| FedError::Storage(e.to_string()))?;

    let mut local_signers = Vec::with_capacity(keys_file.bft_keys.len());
    for bk in &keys_file.bft_keys {
        let seed_bytes = hex::decode(&bk.mldsa65_seed_hex)
            .map_err(|e| FedError::Storage(format!("invalid BFT key hex: {e}")))?;
        let kp = if seed_bytes.len() == 32 {
            let seed: Hash32 = seed_bytes.try_into().unwrap();
            GuardianBftKeypair::from_seed(bk.guardian_id, &seed)
        } else {
            let pk_bytes = hex::decode(&bk.mldsa65_pk_hex)
                .map_err(|e| FedError::Storage(format!("invalid BFT pk hex: {e}")))?;
            GuardianBftKeypair::from_bytes(bk.guardian_id, &pk_bytes, &seed_bytes)?
        };
        local_signers.push(kp);
    }

    let quorum = GuardianQuorum::new(file_cfg.threshold, &file_cfg.guardians, local_signers)?;

    let mut cold_batches: BTreeMap<u32, Vec<[u8; PK_LEN]>> = BTreeMap::new();
    for (idx, hex_list) in &file_cfg.cold_pubkey_batches {
        let mut pks = Vec::with_capacity(hex_list.len());
        for h in hex_list {
            let raw = hex::decode(h)
                .map_err(|e| FedError::Storage(format!("invalid cold pubkey hex: {e}")))?;
            let pk: [u8; PK_LEN] = raw
                .try_into()
                .map_err(|_| FedError::Storage("cold pubkey must be 83 bytes".into()))?;
            pks.push(pk);
        }
        cold_batches.insert(*idx, pks);
    }

    let mut hot_seeds = Vec::with_capacity(keys_file.hot_master_seeds_hex.len());
    for h in &keys_file.hot_master_seeds_hex {
        let raw =
            hex::decode(h).map_err(|e| FedError::Storage(format!("invalid hot seed hex: {e}")))?;
        let seed: [u8; 64] = raw
            .try_into()
            .map_err(|_| FedError::Storage("hot master seed must be 64 bytes".into()))?;
        hot_seeds.push(seed);
    }

    let n = u8::try_from(file_cfg.guardians.len())
        .map_err(|_| FedError::InvalidRequest("too many guardians".into()))?;
    validate_federation_quorum(file_cfg.custody_mode, file_cfg.threshold, n)?;
    let vault_keys = VaultKeyManager::from_cold_pubkeys_and_hot_seeds(
        file_cfg.network,
        file_cfg.threshold,
        n,
        cold_batches,
        hot_seeds,
    )?;

    let mut fed_cfg = FederationConfig::default_for_network(
        file_cfg.network,
        file_cfg.threshold,
        file_cfg.guardians,
        file_cfg.initial_epoch_timestamp,
    );
    fed_cfg.suite_id = file_cfg.suite_id;
    fed_cfg.custody_mode = file_cfg.custody_mode;
    fed_cfg.fees = file_cfg.fees;
    fed_cfg.limits = file_cfg.limits;
    fed_cfg.l1_policy = file_cfg.l1_policy;
    fed_cfg.hot_signer_policy = file_cfg.hot_signer_policy;
    if let Some(v) = file_cfg.mint_quote_ttl_secs {
        fed_cfg.mint_quote_ttl_secs = v;
    }
    if let Some(v) = file_cfg.melt_quote_ttl_secs {
        fed_cfg.melt_quote_ttl_secs = v;
    }
    if let Some(v) = file_cfg.rbf_retry_interval_secs {
        fed_cfg.rbf_retry_interval_secs = v;
    }
    if let Some(v) = file_cfg.rbf_fee_step_grains {
        fed_cfg.rbf_fee_step_grains = v;
    }
    if let Some(v) = file_cfg.tree_sunset_secs {
        fed_cfg.tree_sunset_secs = v;
    }
    if file_cfg.max_tree_age_epochs.is_some() {
        fed_cfg.max_tree_age_epochs = file_cfg.max_tree_age_epochs;
    }
    if let Some(v) = file_cfg.max_clock_step_secs {
        fed_cfg.max_clock_step_secs = v;
    }

    if let Some(ov) = policy_overrides {
        if let Some(cap) = ov.hot_pool_cap_grains {
            fed_cfg.hot_signer_policy.hot_pool_cap_grains = cap;
        }
        if let Some(hourly) = ov.hot_hourly_rate_limit_grains {
            fed_cfg.hot_signer_policy.hot_hourly_rate_limit_grains = hourly;
        }
        if let Some(daily) = ov.hot_daily_rate_limit_grains {
            fed_cfg.hot_signer_policy.hot_daily_rate_limit_grains = daily;
        }
    }

    let storage = FedStorage::open(data_dir.join(STATE_DB_FILE))?;
    FederationEngine::new(
        fed_cfg,
        quorum,
        vault_keys,
        storage,
        rpc,
        ScrupleCashZkVerifier,
    )
}

/// Optional CLI overrides for Hot Pool signer limits when starting `scruple-mint serve`.
#[derive(Debug, Clone, Default)]
pub struct PolicyOverrides {
    pub hot_pool_cap_grains: Option<u64>,
    pub hot_hourly_rate_limit_grains: Option<u64>,
    pub hot_daily_rate_limit_grains: Option<u64>,
}
