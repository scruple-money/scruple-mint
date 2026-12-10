use rand::rngs::OsRng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sqisign_rs::{CompressedSignature, Level1, PublicKey, SigningKey};
use sqisign_verify::ec::basis::{ec_curve_to_basis_2f_from_hint, ec_curve_to_basis_2f_to_hint};
use sqisign_verify::ec::point::ec_dbl_iter;
use sqisign_verify::ec::EcCurve;
use sqisign_verify::precomp::EXTRA_TORSION;
use sqisign_verify::sqisign::{level1 as sqisign_level1_params, public_key_from_bytes};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CoreError, CoreResult};

/// SQIsign Round-3 Level 1 public key size in bytes.
pub const PK_LEN: usize = 83;

/// SQIsign Round-3 Level 1 compressed signature size in bytes.
pub const SIG_LEN: usize = 176;

/// Maximum attempts for `sign_message` to recover from negligible internal rejection events.
const MAX_SIGN_ATTEMPTS: usize = 4;

/// Generate a fresh SQIsign Round-3 Level 1 keypair using OS randomness.
/// Returns `(pubkey_bytes [83], Zeroizing<secret_key_bytes>)`.
pub fn generate_keypair() -> ([u8; PK_LEN], Zeroizing<Vec<u8>>) {
    let mut rng = OsRng;
    let (pk, sk): (PublicKey<Level1>, SigningKey<Level1>) = sqisign_rs::generate(&mut rng);
    let pk_arr: [u8; PK_LEN] = pk
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("83-byte Level1 pk");
    (pk_arr, sk.to_bytes())
}

/// Deterministically derive a SQIsign Round-3 Level 1 keypair from a 32-byte seed,
/// matching `scruple::crypto::generate_keypair_from_seed` bit-for-bit.
pub fn generate_keypair_from_seed(mut seed: [u8; 32]) -> ([u8; PK_LEN], Zeroizing<Vec<u8>>) {
    let mut rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    let (pk, sk): (PublicKey<Level1>, SigningKey<Level1>) = sqisign_rs::generate(&mut rng);
    let pk_arr: [u8; PK_LEN] = pk
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("83-byte Level1 pk");
    (pk_arr, sk.to_bytes())
}

/// Derive a 32-byte child keygen seed from a 64-byte BIP-39 master seed and a
/// 32-bit derivation index using domain-separated BLAKE3 (`scruple-hd-v1`).
pub fn derive_child_seed(master_seed: &[u8; 64], index: u32) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"scruple-hd-v1");
    hasher.update(master_seed);
    hasher.update(&index.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Derive a 32-byte child keygen seed for a deterministic multisig HD keypool slot
/// `(account, index)`, matching `scruple::crypto::derive_multisig_child_seed` bit-for-bit.
pub fn derive_multisig_child_seed(master_seed: &[u8; 64], account: u32, index: u32) -> [u8; 32] {
    if account == 0 && index == 0 {
        return derive_child_seed(master_seed, 0);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"scruple-ms-hd-v1");
    hasher.update(master_seed);
    hasher.update(&account.to_le_bytes());
    hasher.update(&index.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Deterministically derive a SQIsign Round-3 Level 1 keypair for multisig HD `(account, index)`.
pub fn derive_multisig_keypair(
    master_seed: &[u8; 64],
    account: u32,
    index: u32,
) -> ([u8; PK_LEN], Zeroizing<Vec<u8>>) {
    let child_seed = Zeroizing::new(derive_multisig_child_seed(master_seed, account, index));
    generate_keypair_from_seed(*child_seed)
}

/// Deterministically derive ONLY the 83-byte SQIsign Level 1 public key for multisig HD
/// `(account, index)`, immediately zeroizing the temporary secret key.
pub fn derive_multisig_pubkey(master_seed: &[u8; 64], account: u32, index: u32) -> [u8; PK_LEN] {
    let (pk, _sk) = derive_multisig_keypair(master_seed, account, index);
    pk
}

/// Sign a message using a serialized SQIsign Level 1 secret key, returning a 176-byte compressed sig.
pub fn sign_message(sk_bytes: &[u8], msg: &[u8]) -> CoreResult<[u8; SIG_LEN]> {
    let sk =
        SigningKey::<Level1>::from_bytes(sk_bytes).map_err(|_| CoreError::InvalidSecretKey)?;
    let mut rng = OsRng;
    for _ in 0..MAX_SIGN_ATTEMPTS {
        if let Ok(sig) = sk.sign(msg, &mut rng) {
            let compressed = sig.compress();
            let bytes = compressed.to_bytes();
            if let Ok(arr) = <[u8; SIG_LEN]>::try_from(bytes.as_slice()) {
                return Ok(arr);
            }
        }
    }
    Err(CoreError::SigningFailed)
}

/// Fast O(1) pre-check rejecting non-canonical SQIsign basis hints before full verification.
pub fn check_signature_hints_fast(
    pk_bytes: &[u8; PK_LEN],
    sig_bytes: &[u8; SIG_LEN],
) -> CoreResult<()> {
    let pk =
        PublicKey::<Level1>::from_bytes(pk_bytes).map_err(|_| CoreError::InvalidPublicKey)?;
    let sig = CompressedSignature::<Level1>::from_bytes(sig_bytes)
        .map_err(|_| CoreError::InvalidSignatureEncoding)?;

    let pk_inner = pk.inner();
    if !bool::from(pk_inner.curve.a.ct_is_zero()) && (pk_inner.hint_pk >> 1) == 0 {
        return Err(CoreError::NonCanonicalHint);
    }

    let sig_inner = sig.inner();
    if !bool::from(sig_inner.e_aux_a.ct_is_zero()) && (sig_inner.hint_aux >> 1) == 0 {
        return Err(CoreError::NonCanonicalHint);
    }
    if (sig_inner.hint_chall >> 1) == 0 {
        return Err(CoreError::NonCanonicalHint);
    }
    Ok(())
}

/// Verify that an 83-byte SQIsign Level 1 public key encodes a genuine supersingular curve
/// with a canonical `hint_pk` and full independent `E[2^(CHALLENGE_BITS + 2)]` torsion basis.
pub fn validate_public_key_curve(pk_bytes: &[u8; PK_LEN]) -> CoreResult<()> {
    let params = sqisign_level1_params();
    let pk =
        public_key_from_bytes::<Level1>(&params, pk_bytes).ok_or(CoreError::InvalidPublicKey)?;
    if !EcCurve::<Level1>::verify_a(&pk.curve.a) {
        return Err(CoreError::InvalidPublicKey);
    }
    let f_chall = params.challenge_bits + EXTRA_TORSION;
    if bool::from(pk.curve.a.ct_is_zero()) {
        return if pk.hint_pk == 0 {
            Ok(())
        } else {
            Err(CoreError::InvalidPublicKey)
        };
    }

    let hint_a = (pk.hint_pk & 1) == 1;
    let hint_p = pk.hint_pk >> 1;
    if hint_p == 0 || hint_a != bool::from(pk.curve.a.is_square()) {
        return Err(CoreError::InvalidPublicKey);
    }

    let mut curve = pk.curve.clone();
    let basis = ec_curve_to_basis_2f_from_hint(&mut curve, f_chall, pk.hint_pk)
        .ok_or(CoreError::InvalidPublicKey)?;
    let steps = (f_chall - 1) as usize;
    let p_half = ec_dbl_iter(&basis.p, steps, &mut curve);
    let q_half = ec_dbl_iter(&basis.q, steps, &mut curve);
    if !bool::from(p_half.is_two_torsion(&curve))
        || !bool::from(q_half.is_two_torsion(&curve))
        || bool::from(p_half.ct_equal(&q_half))
    {
        return Err(CoreError::InvalidPublicKey);
    }

    let mut canonical_curve = pk.curve.clone();
    let (_canonical_basis, expected_hint) =
        ec_curve_to_basis_2f_to_hint(&mut canonical_curve, f_chall, 0)
            .ok_or(CoreError::InvalidPublicKey)?;
    if pk.hint_pk != expected_hint {
        return Err(CoreError::InvalidPublicKey);
    }
    Ok(())
}

/// Verify a 176-byte compressed SQIsign Level 1 signature against an 83-byte public key.
pub fn verify_signature(
    pk_bytes: &[u8; PK_LEN],
    msg: &[u8],
    sig_bytes: &[u8; SIG_LEN],
) -> CoreResult<()> {
    let pk =
        PublicKey::<Level1>::from_bytes(pk_bytes).map_err(|_| CoreError::InvalidPublicKey)?;
    let sig = CompressedSignature::<Level1>::from_bytes(sig_bytes)
        .map_err(|_| CoreError::InvalidSignatureEncoding)?;
    pk.verify_compressed(msg, &sig)
        .map_err(|_| CoreError::VerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqisign_roundtrip_and_deterministic_derivation() {
        let seed = [0x42u8; 32];
        let (pk1, sk1) = generate_keypair_from_seed(seed);
        let (pk2, sk2) = generate_keypair_from_seed(seed);
        assert_eq!(pk1, pk2);
        assert_eq!(sk1, sk2);

        validate_public_key_curve(&pk1).expect("valid supersingular pubkey");

        let msg = b"sip-0002 sqisign test message";
        let sig = sign_message(&sk1, msg).expect("sign");
        check_signature_hints_fast(&pk1, &sig).expect("canonical hints");
        verify_signature(&pk1, msg, &sig).expect("verify");
        assert!(verify_signature(&pk1, b"tampered", &sig).is_err());

        // Account 0, index 0 matches scruple-hd-v1 child 0.
        let master = [0x11u8; 64];
        assert_eq!(
            derive_multisig_child_seed(&master, 0, 0),
            derive_child_seed(&master, 0)
        );
        assert_ne!(
            derive_multisig_child_seed(&master, 0, 1),
            derive_child_seed(&master, 1)
        );
    }
}
