use std::time::Instant;

use scruple_cash_core::crypto::{
    compute_commitment, compute_melt_bind_digest, compute_note_id, compute_nullifier,
    compute_swap_bind_digest, Hash32, BEARER_LOCK_HASH,
};
use scruple_cash_core::merkle::IncrementalMerkleTree;
use scruple_cash_core::params::MAX_NOTE_AMOUNT_EXCLUSIVE;
use scruple_cash_zk::{
    prove_swap_melt, verify_swap_melt, InputNoteWitness, OutputNoteWitness, StarkProofBytes,
    SwapMeltPublicInputs, SwapMeltWitness, ZkError,
};

fn test_fed_id() -> Hash32 {
    *blake3::hash(b"scruple-test-federation-v1").as_bytes()
}

fn secret_from(seed: u8) -> Hash32 {
    *blake3::hash(&[b's', seed]).as_bytes()
}

fn lock_from(seed: u8) -> Hash32 {
    *blake3::hash(&[b'l', seed]).as_bytes()
}

struct BuiltTx {
    pub_inputs: SwapMeltPublicInputs,
    witness: SwapMeltWitness,
}

fn build_valid_tx(
    in_tree_id: u32,
    out_tree_id: u32,
    in_specs: &[(u8, u64, Hash32)],
    out_specs: &[(u8, u64, Hash32)],
    melt_amount: u64,
    fee: u64,
    bind_digest: Hash32,
) -> BuiltTx {
    let fed_id = test_fed_id();
    let mut tree = IncrementalMerkleTree::new(in_tree_id);

    // Insert some decoy leaves first so leaf_index has both 0 and 1 bits across levels.
    for d in 0..5u8 {
        let decoy_cm = *blake3::hash(&[b'd', d]).as_bytes();
        tree.append(&decoy_cm).unwrap();
    }

    let mut leaf_indices = Vec::new();
    let mut nullifiers = Vec::new();
    let mut in_lock_hashes = Vec::new();

    for &(seed, amount, lock_hash) in in_specs {
        let secret = secret_from(seed);
        let note_id = compute_note_id(&secret);
        let cm = compute_commitment(&fed_id, in_tree_id, amount, &lock_hash, &note_id).unwrap();
        let nf = compute_nullifier(&fed_id, in_tree_id, &cm, &secret);
        let idx = tree.append(&cm).unwrap();
        leaf_indices.push(idx);
        nullifiers.push(nf);
        in_lock_hashes.push(lock_hash);
    }

    let anchor_root = tree.root();
    let mut inputs = Vec::new();
    for (i, &(seed, amount, _)) in in_specs.iter().enumerate() {
        let path = tree.proof(leaf_indices[i]).unwrap().as_array().unwrap();
        inputs.push(InputNoteWitness {
            secret: secret_from(seed),
            amount,
            leaf_index: leaf_indices[i],
            merkle_path: path,
        });
    }

    let mut out_commitments = Vec::new();
    let mut outputs = Vec::new();
    for &(seed, amount, lock_hash) in out_specs {
        let out_secret = secret_from(seed);
        let out_note_id = compute_note_id(&out_secret);
        let out_cm =
            compute_commitment(&fed_id, out_tree_id, amount, &lock_hash, &out_note_id).unwrap();
        out_commitments.push(out_cm);
        outputs.push(OutputNoteWitness {
            out_note_id,
            out_amount: amount,
            out_lock_hash: lock_hash,
        });
    }

    let pub_inputs = SwapMeltPublicInputs {
        federation_id: fed_id,
        in_tree_id,
        out_tree_id,
        anchor_root,
        nullifiers,
        out_commitments,
        in_lock_hashes,
        melt_amount,
        fee,
        bind_digest,
    };

    BuiltTx {
        pub_inputs,
        witness: SwapMeltWitness { inputs, outputs },
    }
}

#[test]
fn valid_1in_1out_swap_and_tamper_suite() {
    let bind_digest = compute_swap_bind_digest("req_swap_001", &[]);
    let tx = build_valid_tx(
        0,
        0,
        &[(1, 100_000, BEARER_LOCK_HASH)],
        &[(2, 99_999, BEARER_LOCK_HASH)],
        0,
        1,
        bind_digest,
    );

    let t0 = Instant::now();
    let proof = prove_swap_melt(&tx.pub_inputs, &tx.witness).expect("valid 1-in 1-out proof");
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(
        proof.len() <= StarkProofBytes::MAX_LEN,
        "proof {} B exceeds 65,536 B cap",
        proof.len()
    );

    let t1 = Instant::now();
    verify_swap_melt(&tx.pub_inputs, &proof).expect("valid proof must verify");
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[1-in 1-out swap] prove={prove_ms:.1} ms, verify={verify_ms:.2} ms, size={} B ({:.1} KB)",
        proof.len(),
        proof.len() as f64 / 1024.0
    );

    // 1. Tamper bind_digest (flip 1 bit) -> MUST FAIL!
    let mut bad_bind = tx.pub_inputs.clone();
    bad_bind.bind_digest[0] ^= 0x01;
    assert!(verify_swap_melt(&bad_bind, &proof).is_err());

    // 2. Tamper anchor_root -> MUST FAIL!
    let mut bad_root = tx.pub_inputs.clone();
    bad_root.anchor_root[31] ^= 0x80;
    assert!(verify_swap_melt(&bad_root, &proof).is_err());

    // 3. Tamper nullifier -> MUST FAIL!
    let mut bad_nf = tx.pub_inputs.clone();
    bad_nf.nullifiers[0][15] ^= 0x04;
    assert!(verify_swap_melt(&bad_nf, &proof).is_err());

    // 4. Tamper out_commitment -> MUST FAIL!
    let mut bad_out = tx.pub_inputs.clone();
    bad_out.out_commitments[0][7] ^= 0x02;
    assert!(verify_swap_melt(&bad_out, &proof).is_err());

    // 5. Tamper in_lock_hashes -> MUST FAIL!
    let mut bad_lock = tx.pub_inputs.clone();
    bad_lock.in_lock_hashes[0][0] ^= 0x01;
    assert!(verify_swap_melt(&bad_lock, &proof).is_err());

    // 6. Tamper fee / melt_amount -> MUST FAIL!
    let mut bad_fee = tx.pub_inputs.clone();
    bad_fee.fee += 1;
    assert!(verify_swap_melt(&bad_fee, &proof).is_err());

    let mut bad_melt = tx.pub_inputs.clone();
    bad_melt.melt_amount = 1;
    assert!(verify_swap_melt(&bad_melt, &proof).is_err());

    // 7. Tamper in_tree_id / out_tree_id -> MUST FAIL!
    let mut bad_in_tree = tx.pub_inputs.clone();
    bad_in_tree.in_tree_id = 1;
    assert!(verify_swap_melt(&bad_in_tree, &proof).is_err());

    let mut bad_out_tree = tx.pub_inputs.clone();
    bad_out_tree.out_tree_id = 1;
    assert!(verify_swap_melt(&bad_out_tree, &proof).is_err());

    // 8. Tamper federation_id -> MUST FAIL!
    let mut bad_fed = tx.pub_inputs.clone();
    bad_fed.federation_id[0] ^= 0x40;
    assert!(verify_swap_melt(&bad_fed, &proof).is_err());

    // 9. Tamper proof byte -> MUST FAIL!
    let mut bad_proof_bytes = proof.as_bytes().to_vec();
    let mid = bad_proof_bytes.len() / 2;
    bad_proof_bytes[mid] ^= 0x01;
    let bad_proof = StarkProofBytes(bad_proof_bytes);
    assert!(verify_swap_melt(&tx.pub_inputs, &bad_proof).is_err());
}

#[test]
fn valid_cross_tree_swap_with_locked_input() {
    let bind_digest = compute_swap_bind_digest("req_cross_tree_002", &[]);
    let p2pk_lock = lock_from(42);
    let tx = build_valid_tx(
        0, // retired in_tree_id = 0
        1, // active out_tree_id = 1
        &[(10, 500_000, p2pk_lock)],
        &[
            (11, 300_000, BEARER_LOCK_HASH),
            (12, 199_999, lock_from(99)),
        ],
        0,
        1,
        bind_digest,
    );

    let t0 = Instant::now();
    let proof = prove_swap_melt(&tx.pub_inputs, &tx.witness).expect("cross-tree proof");
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(proof.len() <= StarkProofBytes::MAX_LEN);

    let t1 = Instant::now();
    verify_swap_melt(&tx.pub_inputs, &proof).expect("cross-tree verify");
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[1-in 2-out cross-tree] prove={prove_ms:.1} ms, verify={verify_ms:.2} ms, size={} B ({:.1} KB)",
        proof.len(),
        proof.len() as f64 / 1024.0
    );
}

#[test]
fn valid_zero_output_melt_with_bind_digest() {
    let addr_hash = *blake3::hash(b"recipient-l1-addr").as_bytes();
    let refund_nid = compute_note_id(&secret_from(77));
    let bind_digest = compute_melt_bind_digest(
        "req_melt_001",
        "quote_melt_001",
        1,
        &addr_hash,
        50_000,
        &refund_nid,
        &BEARER_LOCK_HASH,
        &[],
    );
    let tx = build_valid_tx(
        2,
        2,
        &[(20, 51_000, BEARER_LOCK_HASH)],
        &[], // 0 outputs (full melt with change == 0)
        50_000,
        1_000,
        bind_digest,
    );

    let t0 = Instant::now();
    let proof = prove_swap_melt(&tx.pub_inputs, &tx.witness).expect("0-out melt proof");
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(proof.len() <= StarkProofBytes::MAX_LEN);

    let t1 = Instant::now();
    verify_swap_melt(&tx.pub_inputs, &proof).expect("0-out melt verify");
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[1-in 0-out melt] prove={prove_ms:.1} ms, verify={verify_ms:.2} ms, size={} B ({:.1} KB)",
        proof.len(),
        proof.len() as f64 / 1024.0
    );

    // Redirecting melt destination changes bind_digest -> MUST FAIL!
    let attacker_addr = *blake3::hash(b"attacker-l1-addr").as_bytes();
    let mut redirected = tx.pub_inputs.clone();
    redirected.bind_digest = compute_melt_bind_digest(
        "req_melt_001",
        "quote_melt_001",
        1,
        &attacker_addr,
        50_000,
        &refund_nid,
        &BEARER_LOCK_HASH,
        &[],
    );
    assert!(verify_swap_melt(&redirected, &proof).is_err());
}

#[test]
fn valid_max_4in_4out_large_amounts_no_overflow() {
    // Test near-2^62 amounts so sum(in) > 2^63 (tests 64-bit limb carry across 2^32 and 2^62!)
    let big_a: u64 = (1u64 << 61) + 0xFFFF_FFFF; // triggers low-32 carry!
    let big_b: u64 = (1u64 << 61) + 0x8000_0001;
    let big_c: u64 = (1u64 << 60) + 123_456_789;
    let big_d: u64 = (1u64 << 60) + 987_654_321;
    // Total = 3 * 2^61 + 0x1_8000_0000 + 1_111_111_110 > 2^62 (proves no field wraparound!)
    let total_in: u128 =
        u128::from(big_a) + u128::from(big_b) + u128::from(big_c) + u128::from(big_d);
    let melt = 1_000_000u64;
    let fee = 500u64;
    let out1 = big_a - 10_000;
    let out2 = big_b + 5_000;
    let out3 = big_c - 5_000;
    let out4 = (total_in
        - u128::from(out1)
        - u128::from(out2)
        - u128::from(out3)
        - u128::from(melt)
        - u128::from(fee)) as u64;
    assert!(out4 < MAX_NOTE_AMOUNT_EXCLUSIVE);

    let bind_digest = compute_swap_bind_digest("req_max_4x4", &[]);
    let tx = build_valid_tx(
        3,
        4,
        &[
            (31, big_a, BEARER_LOCK_HASH),
            (32, big_b, lock_from(1)),
            (33, big_c, BEARER_LOCK_HASH),
            (34, big_d, lock_from(2)),
        ],
        &[
            (41, out1, BEARER_LOCK_HASH),
            (42, out2, lock_from(3)),
            (43, out3, BEARER_LOCK_HASH),
            (44, out4, lock_from(4)),
        ],
        melt,
        fee,
        bind_digest,
    );

    let t0 = Instant::now();
    let proof = prove_swap_melt(&tx.pub_inputs, &tx.witness).expect("4-in 4-out proof");
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(
        proof.len() <= StarkProofBytes::MAX_LEN,
        "4-in 4-out proof {} B exceeds 65,536 B cap",
        proof.len()
    );

    let t1 = Instant::now();
    verify_swap_melt(&tx.pub_inputs, &proof).expect("4-in 4-out verify");
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[4-in 4-out max] prove={prove_ms:.1} ms, verify={verify_ms:.2} ms, size={} B ({:.1} KB)",
        proof.len(),
        proof.len() as f64 / 1024.0
    );
}

#[test]
fn secret_reuse_produces_distinct_cm_bound_nullifiers_and_proves_cleanly() {
    let fed_id = test_fed_id();
    let reused_secret = secret_from(55);
    let note_id = compute_note_id(&reused_secret);
    let cm1 = compute_commitment(&fed_id, 0, 10_000, &BEARER_LOCK_HASH, &note_id).unwrap();
    let cm2 = compute_commitment(&fed_id, 0, 20_000, &BEARER_LOCK_HASH, &note_id).unwrap();
    let nf1 = compute_nullifier(&fed_id, 0, &cm1, &reused_secret);
    let nf2 = compute_nullifier(&fed_id, 0, &cm2, &reused_secret);
    assert_ne!(
        nf1, nf2,
        "cm-bound nullifiers must never collide on secret reuse"
    );

    let mut tree = IncrementalMerkleTree::new(0);
    let idx1 = tree.append(&cm1).unwrap();
    let idx2 = tree.append(&cm2).unwrap();
    let out_nid = compute_note_id(&secret_from(56));
    let out_cm = compute_commitment(&fed_id, 0, 29_999, &BEARER_LOCK_HASH, &out_nid).unwrap();

    let pub_inputs = SwapMeltPublicInputs {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: tree.root(),
        nullifiers: vec![nf1, nf2],
        out_commitments: vec![out_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest: compute_swap_bind_digest("req_reused_secret", &[]),
    };
    let witness = SwapMeltWitness {
        inputs: vec![
            InputNoteWitness {
                secret: reused_secret,
                amount: 10_000,
                leaf_index: idx1,
                merkle_path: tree.proof(idx1).unwrap().as_array().unwrap(),
            },
            InputNoteWitness {
                secret: reused_secret,
                amount: 20_000,
                leaf_index: idx2,
                merkle_path: tree.proof(idx2).unwrap().as_array().unwrap(),
            },
        ],
        outputs: vec![OutputNoteWitness {
            out_note_id: out_nid,
            out_amount: 29_999,
            out_lock_hash: BEARER_LOCK_HASH,
        }],
    };
    let proof = prove_swap_melt(&pub_inputs, &witness).expect("reused-secret 2-in 1-out proof");
    verify_swap_melt(&pub_inputs, &proof).expect("verify");
}

#[test]
fn rejects_invalid_witnesses_and_bounds() {
    let bind_digest = compute_swap_bind_digest("req_neg", &[]);
    let base = build_valid_tx(
        0,
        0,
        &[(60, 10_000, BEARER_LOCK_HASH)],
        &[(61, 9_999, BEARER_LOCK_HASH)],
        0,
        1,
        bind_digest,
    );

    // 1. Value inflation (out > in)
    let mut inflated = base.witness.clone();
    inflated.outputs[0].out_amount = 10_000;
    assert!(matches!(
        prove_swap_melt(&base.pub_inputs, &inflated),
        Err(ZkError::ValueConservationFailed { .. })
    ));

    // 2. Zero-amount output note forbidden
    let mut zero_out = base.witness.clone();
    zero_out.outputs[0].out_amount = 0;
    let mut zero_pub = base.pub_inputs.clone();
    zero_pub.fee = 10_000;
    assert!(matches!(
        prove_swap_melt(&zero_pub, &zero_out),
        Err(ZkError::InvalidNoteAmount(0))
    ));

    // 3. Overflow amount >= 2^62 forbidden
    let mut overflow_w = base.witness.clone();
    overflow_w.inputs[0].amount = MAX_NOTE_AMOUNT_EXCLUSIVE;
    assert!(matches!(
        prove_swap_melt(&base.pub_inputs, &overflow_w),
        Err(ZkError::InvalidNoteAmount(_))
    ));

    // 4. Wrong nullifier
    let mut wrong_nf = base.pub_inputs.clone();
    wrong_nf.nullifiers[0][0] ^= 0xff;
    assert!(matches!(
        prove_swap_melt(&wrong_nf, &base.witness),
        Err(ZkError::NullifierMismatch(0))
    ));

    // 5. Bad Merkle path
    let mut bad_path = base.witness.clone();
    bad_path.inputs[0].merkle_path[13][0] ^= 0x01;
    assert!(matches!(
        prove_swap_melt(&base.pub_inputs, &bad_path),
        Err(ZkError::MerklePathMismatch(0))
    ));

    // 6. Duplicate nullifiers rejected
    let mut dup_nf = base.pub_inputs.clone();
    dup_nf.nullifiers.push(dup_nf.nullifiers[0]);
    dup_nf.in_lock_hashes.push(BEARER_LOCK_HASH);
    assert!(matches!(
        prove_swap_melt(&dup_nf, &base.witness),
        Err(ZkError::DuplicateNullifier)
    ));

    // 7. Oversized proof rejected before deserialization
    let huge = StarkProofBytes(vec![0u8; StarkProofBytes::MAX_LEN + 1]);
    assert!(matches!(
        verify_swap_melt(&base.pub_inputs, &huge),
        Err(ZkError::ProofTooLarge(_, _))
    ));
}

#[test]
fn valid_leaf_index_zero_one_grain_swap() {
    // Edge case: leaf_index == 0 (all 28 direction bits == 0) and minimal 1-grain note!
    let fed_id = test_fed_id();
    let secret = secret_from(91);
    let note_id = compute_note_id(&secret);
    let cm = compute_commitment(&fed_id, 0, 2, &BEARER_LOCK_HASH, &note_id).unwrap();
    let nf = compute_nullifier(&fed_id, 0, &cm, &secret);
    let mut tree = IncrementalMerkleTree::new(0);
    let leaf_index = tree.append(&cm).unwrap();
    assert_eq!(leaf_index, 0);

    let out_nid = compute_note_id(&secret_from(92));
    let out_cm = compute_commitment(&fed_id, 0, 1, &BEARER_LOCK_HASH, &out_nid).unwrap();

    let pub_inputs = SwapMeltPublicInputs {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: tree.root(),
        nullifiers: vec![nf],
        out_commitments: vec![out_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest: compute_swap_bind_digest("req_leaf0_1grain", &[]),
    };
    let witness = SwapMeltWitness {
        inputs: vec![InputNoteWitness {
            secret,
            amount: 2,
            leaf_index: 0,
            merkle_path: tree.proof(0).unwrap().as_array().unwrap(),
        }],
        outputs: vec![OutputNoteWitness {
            out_note_id: out_nid,
            out_amount: 1,
            out_lock_hash: BEARER_LOCK_HASH,
        }],
    };
    let proof = prove_swap_melt(&pub_inputs, &witness).expect("leaf_index=0 1-grain proof");
    verify_swap_melt(&pub_inputs, &proof).expect("verify leaf_index=0 1-grain proof");
}

#[test]
fn air_constraints_reject_malicious_prover_forgeries() {
    use scruple_cash_zk::air::{
        AirPublicInputs, SwapMeltAir, COL_AMT_HI, COL_AMT_LO, COL_AUX, COL_BIND_ACC, COL_BITS_A,
        COL_BITS_Z, COL_OUT_SUM_LO, NUM_COLS, SLOT_LEN,
    };
    use scruple_cash_zk::default_proof_options;
    use scruple_cash_zk::trace::build_swap_melt_trace;
    use winterfell::math::{fields::f64::BaseElement, FieldElement};
    use winterfell::{Air, EvaluationFrame, Trace, TraceInfo};

    let bind_digest = compute_swap_bind_digest("req_soundness", &[]);
    let tx = build_valid_tx(
        0,
        0,
        &[(71, 50_000, BEARER_LOCK_HASH)],
        &[(72, 49_999, BEARER_LOCK_HASH)],
        0,
        1,
        bind_digest,
    );
    let valid_trace = build_swap_melt_trace(&tx.pub_inputs, &tx.witness).unwrap();
    let trace_info = TraceInfo::new(NUM_COLS, valid_trace.length());
    let air = SwapMeltAir::new(
        trace_info,
        AirPublicInputs {
            inner: tx.pub_inputs.clone(),
        },
        default_proof_options(),
    );
    let periodic_cols = air.get_periodic_column_values();

    let eval_row = |trace: &winterfell::TraceTable<BaseElement>, row: usize| -> Vec<BaseElement> {
        let mut frame = EvaluationFrame::<BaseElement>::new(NUM_COLS);
        for c in 0..NUM_COLS {
            frame.current_mut()[c] = trace.get(c, row);
            frame.next_mut()[c] = trace.get(c, row + 1);
        }
        let step = row % SLOT_LEN;
        let p_vals: Vec<BaseElement> = periodic_cols.iter().map(|col| col[step]).collect();
        let mut out = vec![BaseElement::ZERO; air.context().num_transition_constraints()];
        air.evaluate_transition(&frame, &p_vals, &mut out);
        out
    };

    // Baseline: every single row of a valid trace has 0 residual on all 163 constraints.
    for row in 0..valid_trace.length() - 1 {
        let res = eval_row(&valid_trace, row);
        assert!(
            res.iter().all(|&x| x == BaseElement::ZERO),
            "valid trace violated constraint at row {row}"
        );
    }

    // Malicious prover attack 1: attempt zero-amount input note at s_cm0 step 233
    let cm0_s233 = SLOT_LEN + 233;
    let mut forged_zero = valid_trace.clone();
    forged_zero.set(COL_AMT_LO, cm0_s233, BaseElement::ZERO);
    forged_zero.set(COL_AMT_HI, cm0_s233, BaseElement::ZERO);
    for b in 0..32 {
        forged_zero.set(COL_BITS_A + b, cm0_s233, BaseElement::ZERO);
        forged_zero.set(COL_BITS_Z + b, cm0_s233, BaseElement::ZERO);
    }
    forged_zero.set(COL_AUX, cm0_s233, BaseElement::ONE);
    let res = eval_row(&forged_zero, cm0_s233);
    assert_ne!(
        res[128],
        BaseElement::ZERO,
        "AIR must reject zero-amount note"
    );

    // Malicious prover attack 2: attempt amount >= 2^62 (set bit 30 of amt_hi -> 2^62)
    let mut forged_overflow = valid_trace.clone();
    forged_overflow.set(COL_AMT_HI, cm0_s233, BaseElement::new(1u64 << 30));
    forged_overflow.set(COL_BITS_Z + 30, cm0_s233, BaseElement::ONE);
    let res = eval_row(&forged_overflow, cm0_s233);
    assert_ne!(
        res[126],
        BaseElement::ZERO,
        "AIR must reject amount >= 2^62"
    );

    // Malicious prover attack 3: attempt value inflation at final conservation row (step 254 of last s_out1)
    let last_out1_s254 = 63 * SLOT_LEN + 254;
    let mut forged_inflate = valid_trace.clone();
    let old_out = forged_inflate.get(COL_OUT_SUM_LO, last_out1_s254);
    forged_inflate.set(COL_OUT_SUM_LO, last_out1_s254, old_out + BaseElement::ONE);
    let res = eval_row(&forged_inflate, last_out1_s254);
    assert_ne!(
        res[138],
        BaseElement::ZERO,
        "AIR must reject value conservation mismatch"
    );

    // Malicious prover attack 4: tamper bind_acc on row 1 (attempt to decouple bind_digest)
    let mut forged_bind = valid_trace.clone();
    let old_acc = forged_bind.get(COL_BIND_ACC, 1);
    forged_bind.set(COL_BIND_ACC, 1, old_acc + BaseElement::ONE);
    let res = eval_row(&forged_bind, 0);
    assert_ne!(
        res[123],
        BaseElement::ZERO,
        "AIR must reject tampered bind_digest fold"
    );
}
