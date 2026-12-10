use std::collections::BTreeMap;

use bip39::{Language, Mnemonic};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{Hash32, HintTag, DOMAIN_HINT, DOMAIN_SECRET};
use crate::error::{CoreError, CoreResult};
use crate::params::validate_note_amount;
use crate::protocol::RecoveryHintEnvelope;

/// Fixed plaintext byte size of a recovery hint (`u64_le(amount) || lock_hash_32` = 40 B).
pub const HINT_PLAINTEXT_LEN: usize = 8 + 32;
/// Fixed ciphertext byte size of an AEAD recovery hint (`40 B plaintext + 16 B Poly1305 tag` = 56 B).
pub const HINT_CIPHERTEXT_LEN: usize = HINT_PLAINTEXT_LEN + 16;

/// Domain separation sub-tag for deriving the 32-byte ChaCha20-Poly1305 `hint_key`.
const HINT_SUBTAG_KEY: u8 = 0x01;
/// Domain separation sub-tag for deriving the 16-byte unlinkable `hint_tag`.
const HINT_SUBTAG_TAG: u8 = 0x02;
/// Domain separation sub-tag for deriving the 12-byte AEAD `hint_nonce`.
const HINT_SUBTAG_NONCE: u8 = 0x03;

/// Generate a fresh 24-word BIP-39 English mnemonic using OS randomness.
pub fn generate_mnemonic_24() -> CoreResult<Mnemonic> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(entropy.as_mut());
    Mnemonic::from_entropy_in(Language::English, entropy.as_ref())
        .map_err(|e| CoreError::InvalidMnemonic(e.to_string()))
}

/// Parse and validate a BIP-39 English mnemonic phrase (requiring 24 words).
pub fn parse_mnemonic_24(phrase: &str) -> CoreResult<Mnemonic> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
        .map_err(|e| CoreError::InvalidMnemonic(e.to_string()))?;
    if mnemonic.word_count() != 24 {
        return Err(CoreError::InvalidMnemonic(format!(
            "expected 24-word BIP-39 mnemonic, got {} words",
            mnemonic.word_count()
        )));
    }
    Ok(mnemonic)
}

/// Derive the 64-byte BIP-39 master seed from a mnemonic and optional passphrase.
pub fn mnemonic_to_master_seed(mnemonic: &Mnemonic, passphrase: &str) -> Zeroizing<[u8; 64]> {
    Zeroizing::new(mnemonic.to_seed(passphrase))
}

/// Deterministically derive a 32-byte note `secret_i` from the 64-byte Scruple BIP-39 master seed
/// per SIP-0002 v1.1 §3.6:
///
/// `secret_i = BLAKE3("scruple-ecash-secret-v1" || master_seed_64 || fed_id_32 || u32_le(tree_id) || u32_le(counter))`
pub fn derive_note_secret(
    master_seed: &[u8; 64],
    fed_id: &Hash32,
    tree_id: u32,
    counter: u32,
) -> Zeroizing<Hash32> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_SECRET);
    hasher.update(master_seed);
    hasher.update(fed_id);
    hasher.update(&tree_id.to_le_bytes());
    hasher.update(&counter.to_le_bytes());
    Zeroizing::new(*hasher.finalize().as_bytes())
}

/// Derive the 32-byte ChaCha20-Poly1305 recovery hint encryption key (kept strictly secret):
///
/// `hint_key_i = BLAKE3("scruple-ecash-hint-v1" || 0x01 || secret_i)`
pub fn derive_hint_key(secret: &Hash32) -> Zeroizing<Hash32> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_HINT);
    hasher.update(&[HINT_SUBTAG_KEY]);
    hasher.update(secret);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

/// Derive the 16-byte unlinkable recovery hint lookup tag (leaks zero key bits):
///
/// `hint_tag_i = BLAKE3("scruple-ecash-hint-v1" || 0x02 || secret_i)[0..16]`
pub fn derive_hint_tag(secret: &Hash32) -> HintTag {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_HINT);
    hasher.update(&[HINT_SUBTAG_TAG]);
    hasher.update(secret);
    let digest = hasher.finalize();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest.as_bytes()[..16]);
    tag
}

/// Derive the 12-byte ChaCha20-Poly1305 nonce for a unique `secret_i`:
///
/// `hint_nonce_i = BLAKE3("scruple-ecash-hint-v1" || 0x03 || secret_i)[0..12]`
pub fn derive_hint_nonce(secret: &Hash32) -> [u8; 12] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_HINT);
    hasher.update(&[HINT_SUBTAG_NONCE]);
    hasher.update(secret);
    let digest = hasher.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&digest.as_bytes()[..12]);
    nonce
}

/// Plaintext fields recovered from an encrypted recovery hint (`u64_le(amount) || lock_hash_32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryHintPlaintext {
    pub amount: u64,
    pub lock_hash: Hash32,
}

impl RecoveryHintPlaintext {
    pub fn to_bytes(&self) -> CoreResult<[u8; HINT_PLAINTEXT_LEN]> {
        validate_note_amount(self.amount)?;
        let mut out = [0u8; HINT_PLAINTEXT_LEN];
        out[..8].copy_from_slice(&self.amount.to_le_bytes());
        out[8..].copy_from_slice(&self.lock_hash);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> CoreResult<Self> {
        if bytes.len() != HINT_PLAINTEXT_LEN {
            return Err(CoreError::HintDecryptionFailed);
        }
        let amount = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        validate_note_amount(amount)?;
        let mut lock_hash = [0u8; 32];
        lock_hash.copy_from_slice(&bytes[8..]);
        Ok(Self { amount, lock_hash })
    }
}

/// Encrypt a recovery hint using ChaCha20-Poly1305 under `secret` per SIP-0002 v1.1 §3.6,
/// returning a `RecoveryHintEnvelope { tag, ciphertext }`.
pub fn encrypt_recovery_hint(
    secret: &Hash32,
    amount: u64,
    lock_hash: &Hash32,
) -> CoreResult<RecoveryHintEnvelope> {
    let pt = RecoveryHintPlaintext {
        amount,
        lock_hash: *lock_hash,
    }
    .to_bytes()?;
    let key_bytes = derive_hint_key(secret);
    let tag = derive_hint_tag(secret);
    let nonce_bytes = derive_hint_nonce(secret);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes.as_ref()));
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), pt.as_ref())
        .map_err(|_| CoreError::HintEncryptionFailed)?;

    Ok(RecoveryHintEnvelope { tag, ciphertext })
}

/// Decrypt a recovery hint ciphertext using the derived `secret` per SIP-0002 v1.1 §3.6.
pub fn decrypt_recovery_hint(
    secret: &Hash32,
    ciphertext: &[u8],
) -> CoreResult<RecoveryHintPlaintext> {
    if ciphertext.len() != HINT_CIPHERTEXT_LEN {
        return Err(CoreError::HintDecryptionFailed);
    }
    let key_bytes = derive_hint_key(secret);
    let nonce_bytes = derive_hint_nonce(secret);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes.as_ref()));
    let pt = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext)
        .map_err(|_| CoreError::HintDecryptionFailed)?;

    RecoveryHintPlaintext::from_bytes(&pt)
}

/// Persisted monotonic HD derivation counter tracker per `(federation_id, tree_id)`.
///
/// Enforces the SIP-0002 v1.1 §3.6 normative rule: counters MUST monotonically increase and
/// MUST NEVER reset to `0` after a BIP-39 restore (with a configurable safety margin).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonotonicCounterTracker {
    /// Keyed by `"{fed_id_hex}:{tree_id}"` -> next unused `u32` counter.
    next_counters: BTreeMap<String, u32>,
}

impl MonotonicCounterTracker {
    /// Recommended safety margin added above `max_discovered_counter + 1` on restore.
    pub const RESTORE_SAFETY_MARGIN: u32 = 16;

    pub fn new() -> Self {
        Self::default()
    }

    fn key(fed_id: &Hash32, tree_id: u32) -> String {
        format!("{}:{tree_id}", hex::encode(fed_id))
    }

    /// Return the next counter that will be allocated for `(fed_id, tree_id)` without advancing it.
    pub fn peek(&self, fed_id: &Hash32, tree_id: u32) -> u32 {
        self.next_counters
            .get(&Self::key(fed_id, tree_id))
            .copied()
            .unwrap_or(0)
    }

    /// Allocate the next monotonic counter for `(fed_id, tree_id)` and strictly increment it.
    pub fn allocate_next(&mut self, fed_id: &Hash32, tree_id: u32) -> CoreResult<u32> {
        let k = Self::key(fed_id, tree_id);
        let cur = self.next_counters.get(&k).copied().unwrap_or(0);
        let next = cur.checked_add(1).ok_or(CoreError::CounterExhausted)?;
        self.next_counters.insert(k, next);
        Ok(cur)
    }

    /// Ensure the persisted next counter for `(fed_id, tree_id)` is at least `min_next`
    /// (never moves backward).
    pub fn advance_to_at_least(&mut self, fed_id: &Hash32, tree_id: u32, min_next: u32) {
        let k = Self::key(fed_id, tree_id);
        let entry = self.next_counters.entry(k).or_insert(0);
        if *entry < min_next {
            *entry = min_next;
        }
    }

    /// Update the tracker after a BIP-39 restore discovered notes up to `max_discovered_counter`,
    /// advancing to `max_discovered_counter + 1 + safety_margin` (never moving backward).
    pub fn record_restored_max(
        &mut self,
        fed_id: &Hash32,
        tree_id: u32,
        max_discovered_counter: u32,
        safety_margin: u32,
    ) -> CoreResult<u32> {
        let target = max_discovered_counter
            .checked_add(1)
            .and_then(|v| v.checked_add(safety_margin))
            .ok_or(CoreError::CounterExhausted)?;
        self.advance_to_at_least(fed_id, tree_id, target);
        Ok(self.peek(fed_id, tree_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{compute_commitment, compute_note_id, compute_nullifier, BEARER_LOCK_HASH};

    #[test]
    fn bip39_derivation_and_encrypted_hint_roundtrip() {
        let mnemonic = generate_mnemonic_24().unwrap();
        let phrase = mnemonic.to_string();
        let parsed = parse_mnemonic_24(&phrase).unwrap();
        assert_eq!(parsed.to_string(), phrase);

        let master_seed = mnemonic_to_master_seed(&parsed, "");
        let fed_id = [0xAAu8; 32];

        let s0 = derive_note_secret(&master_seed, &fed_id, 0, 0);
        let s0_again = derive_note_secret(&master_seed, &fed_id, 0, 0);
        let s1 = derive_note_secret(&master_seed, &fed_id, 0, 1);
        let s0_tree1 = derive_note_secret(&master_seed, &fed_id, 1, 0);

        assert_eq!(*s0, *s0_again);
        assert_ne!(*s0, *s1);
        assert_ne!(*s0, *s0_tree1);

        // Encrypt & decrypt recovery hint.
        let lock_hash = [0x44u8; 32];
        let env = encrypt_recovery_hint(&s0, 123_456, &lock_hash).unwrap();
        assert_eq!(env.tag, derive_hint_tag(&s0));
        assert_eq!(env.ciphertext.len(), HINT_CIPHERTEXT_LEN);

        // Hint tag does NOT leak key prefix and is unlinkable to nullifier.
        let key = derive_hint_key(&s0);
        assert_ne!(&env.tag[..], &key[..16]);
        let cm =
            compute_commitment(&fed_id, 0, 123_456, &lock_hash, &compute_note_id(&s0)).unwrap();
        let nf = compute_nullifier(&fed_id, 0, &cm, &s0);
        assert_ne!(&env.tag[..], &nf[..16]);

        let recovered = decrypt_recovery_hint(&s0, &env.ciphertext).unwrap();
        assert_eq!(recovered.amount, 123_456);
        assert_eq!(recovered.lock_hash, lock_hash);

        // Wrong secret fails decryption.
        assert!(decrypt_recovery_hint(&s1, &env.ciphertext).is_err());

        // Tampered ciphertext fails Poly1305 authentication.
        let mut tampered = env.ciphertext.clone();
        tampered[0] ^= 0x01;
        assert!(decrypt_recovery_hint(&s0, &tampered).is_err());

        // Zero amount rejected when encrypting hint.
        assert!(encrypt_recovery_hint(&s0, 0, &BEARER_LOCK_HASH).is_err());
    }

    #[test]
    fn monotonic_counter_tracker_never_resets_backward() {
        let mut tracker = MonotonicCounterTracker::new();
        let fed = [0x11u8; 32];

        assert_eq!(tracker.allocate_next(&fed, 0).unwrap(), 0);
        assert_eq!(tracker.allocate_next(&fed, 0).unwrap(), 1);
        assert_eq!(tracker.peek(&fed, 0), 2);

        // Restore finds counter 40 -> advances to 40 + 1 + 16 = 57.
        let next = tracker
            .record_restored_max(&fed, 0, 40, MonotonicCounterTracker::RESTORE_SAFETY_MARGIN)
            .unwrap();
        assert_eq!(next, 57);
        assert_eq!(tracker.allocate_next(&fed, 0).unwrap(), 57);
        assert_eq!(tracker.peek(&fed, 0), 58);

        // Smaller advance cannot move counter backward.
        tracker.advance_to_at_least(&fed, 0, 10);
        assert_eq!(tracker.peek(&fed, 0), 58);

        // Separate tree_id has independent counter.
        assert_eq!(tracker.allocate_next(&fed, 1).unwrap(), 0);

        // JSON roundtrip persistence.
        let json = serde_json::to_string(&tracker).unwrap();
        let loaded: MonotonicCounterTracker = serde_json::from_str(&json).unwrap();
        assert_eq!(loaded, tracker);
    }
}
