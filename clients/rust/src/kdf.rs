//! Key derivation functions using HKDF-SHA256.
//!
//! Key schedule rule (Section 7): the ordering key Ko is the HKDF salt of
//! every derivation that follows the handshake. Secrets being ratcheted are
//! the input keying material, and the info string carries public context only.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};

use crate::error::{Dice52Error, Result};
use crate::types::{
    CKR_INFO, CKS_INFO, HANDSHAKE_SS_INFO, HYBRID_SS_INFO, KEM_CONTEXT_INFO, KEY_LEN,
    KO_COMMIT_KEY_INFO, KO_COMMIT_PREFIX, KO_ENHANCED_INFO, KO_INFO, MK_INFO, PSK_LEN,
    RATCHET_CONFIRM_INFO, RESUMPTION_PSK_INFO, RK_INFO, RK_RATCHET_INFO, TRANSCRIPT_INFO, VERSION,
};

/// Derives a key using HKDF-SHA256 with no salt (Section 3.3)
fn hkdf_expand(secret: &[u8], info: &[u8]) -> [u8; KEY_LEN] {
    let hk = Hkdf::<Sha256>::new(None, secret);
    let mut out = [0u8; KEY_LEN];
    hk.expand(info, &mut out)
        .expect("HKDF expansion should not fail with valid length");
    out
}

/// HKDF expand with salt.
/// An empty salt is equivalent to a salt of 32 zero bytes (RFC 5869).
fn hkdf_expand_with_salt<const N: usize>(secret: &[u8], salt: &[u8], info: &[u8]) -> [u8; N] {
    let hk = Hkdf::<Sha256>::new(Some(salt), secret);
    let mut out = [0u8; N];
    hk.expand(info, &mut out)
        .expect("HKDF expansion should not fail");
    out
}

/// Hashes the public values of one hybrid encapsulation (Section 3.1)
///
/// KC = SHA-256("Dice52-KEM-Context" || KEMPub_r || ECDHPub_r || CT_pq || ECDHPub_e)
///
/// # Arguments
/// * `kem_pub_recipient` - Recipient's ML-KEM public key
/// * `ecdh_pub_recipient` - Recipient's X25519 public key
/// * `kyber_ct` - ML-KEM ciphertext
/// * `ecdh_pub_sender` - Sender's ephemeral X25519 public key
///
/// # Returns
/// KEM context hash
pub fn kem_context(
    kem_pub_recipient: &[u8],
    ecdh_pub_recipient: &[u8],
    kyber_ct: &[u8],
    ecdh_pub_sender: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(KEM_CONTEXT_INFO);
    hasher.update(kem_pub_recipient);
    hasher.update(ecdh_pub_recipient);
    hasher.update(kyber_ct);
    hasher.update(ecdh_pub_sender);
    hasher.finalize().into()
}

/// Derives hybrid shared secret from ML-KEM and X25519 shared secrets, bound
/// to the public values of the exchange (Section 3.1)
///
/// SS_hybrid = HKDF(SS_pq || SS_ecdh, "Dice52-Hybrid-SS" || KC)
///
/// # Arguments
/// * `ss_pq` - Post-quantum (ML-KEM) shared secret
/// * `ss_ecdh` - Classical (X25519) shared secret
/// * `kem_context` - Hash of the public values of the exchange
///
/// # Returns
/// Combined hybrid shared secret
pub fn derive_hybrid_shared_secret(
    ss_pq: &[u8],
    ss_ecdh: &[u8],
    kem_context: &[u8],
) -> [u8; KEY_LEN] {
    let mut combined = ss_pq.to_vec();
    combined.extend_from_slice(ss_ecdh);
    let mut info = HYBRID_SS_INFO.to_vec();
    info.extend_from_slice(kem_context);
    hkdf_expand(&combined, &info)
}

/// Hashes both identities and every handshake value (Section 6.4)
///
/// TH = SHA-256("Dice52-Transcript" || IK_i || IK_r || KEMPub_r || ECDHPub_r || CT_pq || ECDHPub_i)
///
/// # Arguments
/// * `id_pub_initiator` - Initiator's identity public key (IK)
/// * `id_pub_responder` - Responder's identity public key (IK)
/// * `kem_pub_responder` - Responder's ML-KEM public key
/// * `ecdh_pub_responder` - Responder's X25519 public key
/// * `kyber_ct` - ML-KEM ciphertext
/// * `ecdh_pub_initiator` - Initiator's ephemeral X25519 public key
///
/// # Returns
/// Transcript hash
pub fn transcript_hash(
    id_pub_initiator: &[u8],
    id_pub_responder: &[u8],
    kem_pub_responder: &[u8],
    ecdh_pub_responder: &[u8],
    kyber_ct: &[u8],
    ecdh_pub_initiator: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(TRANSCRIPT_INFO);
    hasher.update(id_pub_initiator);
    hasher.update(id_pub_responder);
    hasher.update(kem_pub_responder);
    hasher.update(ecdh_pub_responder);
    hasher.update(kyber_ct);
    hasher.update(ecdh_pub_initiator);
    hasher.finalize().into()
}

/// Binds the hybrid shared secret to the handshake transcript, and so to
/// both identities (Section 6.4)
///
/// SS₀ = HKDF(SS_hybrid, "Dice52-Handshake-SS" || TH)
///
/// # Arguments
/// * `ss_hybrid` - Hybrid shared secret
/// * `transcript_hash` - Handshake transcript hash
///
/// # Returns
/// Handshake secret
pub fn derive_handshake_secret(ss_hybrid: &[u8], transcript_hash: &[u8]) -> [u8; KEY_LEN] {
    let mut info = HANDSHAKE_SS_INFO.to_vec();
    info.extend_from_slice(transcript_hash);
    hkdf_expand(ss_hybrid, &info)
}

/// Derives the ordering key for a new root key (Section 7, 12.5)
///
/// Ko = HKDF(IKM = RK, salt = Ko_prev, "Dice52-Ko")
///
/// # Arguments
/// * `rk` - Root key
/// * `prev_ko` - Previous Ko. At the handshake this is the pre-shared key, or empty
///
/// # Returns
/// New Ko
pub fn derive_ko(rk: &[u8], prev_ko: &[u8]) -> [u8; KEY_LEN] {
    hkdf_expand_with_salt(rk, prev_ko, KO_INFO)
}

/// Derives RK and Ko from the handshake secret (Section 7)
///
/// With a PSK, Ko and every key derived under it stay secret even if the
/// hybrid KEM is broken.
///
/// # Arguments
/// * `ss` - Handshake secret
/// * `psk` - Optional 32-byte pre-shared key that seeds Ko
///
/// # Returns
/// Tuple of (root_key, ko), or an error if the PSK is not 32 bytes
pub fn derive_initial_keys(
    ss: &[u8],
    psk: Option<&[u8]>,
) -> Result<([u8; KEY_LEN], [u8; KEY_LEN])> {
    let psk = psk.unwrap_or(&[]);
    if !psk.is_empty() && psk.len() != PSK_LEN {
        return Err(Dice52Error::ConfigError(
            "psk must be exactly 32 bytes".into(),
        ));
    }
    let rk = hkdf_expand(ss, RK_INFO);
    let ko = derive_ko(&rk, psk);
    Ok((rk, ko))
}

/// Initializes CKs and CKr from RK and Ko (Section 8)
///
/// # Arguments
/// * `rk` - Root key
/// * `ko` - Ko value
///
/// # Returns
/// Tuple of (chain_key_send, chain_key_receive)
pub fn init_chain_keys(rk: &[u8], ko: &[u8]) -> ([u8; KEY_LEN], [u8; KEY_LEN]) {
    // CKs = HKDF(IKM = RK, salt = Ko, "Dice52-CKs")
    let cks = hkdf_expand_with_salt(rk, ko, CKS_INFO);

    // CKr = HKDF(IKM = RK, salt = Ko, "Dice52-CKr")
    let ckr = hkdf_expand_with_salt(rk, ko, CKR_INFO);

    (cks, ckr)
}

/// Performs the root key step of a PQ ratchet (Section 12.5)
///
/// # Arguments
/// * `old_rk` - Previous root key
/// * `ss` - New shared secret from ratchet
/// * `ko` - Current Ko value
///
/// # Returns
/// New root key
pub fn ratchet_rk(old_rk: &[u8], ss: &[u8], ko: &[u8]) -> [u8; KEY_LEN] {
    // RK = HKDF(IKM = RK || SSᵣ, salt = Ko, "Dice52-RK-Ratchet")
    let mut combined = old_rk.to_vec();
    combined.extend_from_slice(ss);
    hkdf_expand_with_salt(&combined, ko, RK_RATCHET_INFO)
}

/// Derives the tag that proves the responder of a ratchet holds the new keys
/// (Section 12.5). The initiator checks it before it replaces its own keys, so
/// a response from anyone else changes nothing.
///
/// Confirm = HKDF(IKM = RK', salt = Ko', "Dice52-Ratchet-Confirm")
///
/// # Arguments
/// * `new_rk` - Root key after the ratchet
/// * `new_ko` - Ko value after the ratchet
///
/// # Returns
/// Key confirmation tag
pub fn ratchet_confirm(new_rk: &[u8], new_ko: &[u8]) -> [u8; KEY_LEN] {
    hkdf_expand_with_salt(new_rk, new_ko, RATCHET_CONFIRM_INFO)
}

/// Encodes the AEAD associated data of a message (Section 10.1)
///
/// AD = Version || Epoch || MessageNumber || dir
///
/// # Arguments
/// * `epoch` - Epoch number
/// * `n` - Message number
/// * `dir` - Role byte of the sender. A receiver passes its peer's role and
///   never takes it from the message.
///
/// # Returns
/// Associated data (18 bytes)
pub fn associated_data(epoch: u64, n: u64, dir: u8) -> Vec<u8> {
    let mut ad = vec![VERSION];
    ad.extend_from_slice(&epoch.to_be_bytes());
    ad.extend_from_slice(&n.to_be_bytes());
    ad.push(dir);
    ad
}

/// Derives the next chain key and a direction-bound message key (Section 9)
///
/// CK_next || MK = HKDF(IKM = CK, salt = Ko, "Dice52-MK" || dir || n)
///
/// # Arguments
/// * `ck` - Current chain key
/// * `ko` - Ko value
/// * `n` - Message number
/// * `dir` - Role byte of the sender
///
/// # Returns
/// Tuple of (next_chain_key, message_key)
pub fn ck_to_mk(ck: &[u8], ko: &[u8], n: u64, dir: u8) -> ([u8; KEY_LEN], [u8; KEY_LEN]) {
    let mut info = MK_INFO.to_vec();
    info.push(dir);
    info.extend_from_slice(&n.to_be_bytes());

    let out: [u8; 64] = hkdf_expand_with_salt(ck, ko, &info);

    let mut next_ck = [0u8; KEY_LEN];
    let mut mk = [0u8; KEY_LEN];
    next_ck.copy_from_slice(&out[..32]);
    mk.copy_from_slice(&out[32..]);

    (next_ck, mk)
}

// ============================================================================
// Ko Enhancement Functions (Section 7.1)
// ============================================================================

/// Derives the temporary key one role uses to encrypt its commit and reveal
/// messages (Section 7.1.2). Each role has its own key, so the two parties
/// never encrypt under the same key and nonce.
///
/// TK_role = HKDF(IKM = RK, salt = Ko, "Dice52-Ko-CommitKey" || role || epoch)
///
/// # Arguments
/// * `rk` - Root key
/// * `ko` - Ko value
/// * `role` - Role byte of the party that encrypts with this key
/// * `epoch` - Current epoch
///
/// # Returns
/// Temporary key for encrypting commits and reveals
pub fn derive_ko_commit_key(rk: &[u8], ko: &[u8], role: u8, epoch: u64) -> [u8; KEY_LEN] {
    let mut info = KO_COMMIT_KEY_INFO.to_vec();
    info.push(role);
    info.extend_from_slice(&epoch.to_be_bytes());
    hkdf_expand_with_salt(rk, ko, &info)
}

/// Creates a commitment to entropy, bound to the sender's role, the session
/// and the epoch (Section 7.1.2)
///
/// Commit = SHA-256("Dice52-Ko-Commit" || role || SessionID || epoch || R)
///
/// # Arguments
/// * `session_id` - Session identifier
/// * `role` - Role byte of the committing party
/// * `epoch` - Current epoch
/// * `entropy` - Local random entropy (32 bytes)
///
/// # Returns
/// SHA-256 commitment
pub fn commit_entropy(session_id: u32, role: u8, epoch: u64, entropy: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(KO_COMMIT_PREFIX);
    hasher.update([role]);
    hasher.update(session_id.to_be_bytes());
    hasher.update(epoch.to_be_bytes());
    hasher.update(entropy);
    hasher.finalize().into()
}

/// Verifies an entropy commitment (Section 7.1.3)
///
/// # Arguments
/// * `session_id` - Session identifier
/// * `role` - Role byte of the committing party
/// * `epoch` - Current epoch
/// * `entropy` - Revealed entropy
/// * `commit` - Previously received commitment
///
/// # Returns
/// True if commitment is valid
pub fn verify_commit(session_id: u32, role: u8, epoch: u64, entropy: &[u8], commit: &[u8]) -> bool {
    let expected = commit_entropy(session_id, role, epoch, entropy);
    constant_time_eq(&expected, commit)
}

/// Constant-time equality comparison
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut result = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        result |= x ^ y;
    }
    result == 0
}

/// Mixes the entropy contributed by both parties into Ko (Section 7.1.4)
///
/// Ko = HKDF(IKM = R_initiator || R_responder, salt = Ko, "Dice52-Ko-Enhanced")
///
/// # Arguments
/// * `ko` - Current Ko
/// * `r_initiator` - Initiator's random contribution
/// * `r_responder` - Responder's random contribution
///
/// # Returns
/// Enhanced Ko with independent entropy
pub fn derive_enhanced_ko(ko: &[u8], r_initiator: &[u8], r_responder: &[u8]) -> [u8; KEY_LEN] {
    let mut combined = r_initiator.to_vec();
    combined.extend_from_slice(r_responder);
    hkdf_expand_with_salt(&combined, ko, KO_ENHANCED_INFO)
}

/// Exports a secret for use as the PSK of a later session between the same
/// two parties (Section 7.3)
///
/// PSK_next = HKDF(IKM = RK, salt = Ko, "Dice52-Resumption-PSK")
///
/// # Arguments
/// * `rk` - Root key
/// * `ko` - Ko value
///
/// # Returns
/// Resumption PSK
pub fn derive_resumption_psk(rk: &[u8], ko: &[u8]) -> [u8; KEY_LEN] {
    hkdf_expand_with_salt(rk, ko, RESUMPTION_PSK_INFO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{IDENTITY_PUBLIC_KEY_SIZE, ROLE_INITIATOR, ROLE_RESPONDER};

    #[test]
    fn test_derive_initial_keys() {
        let ss = [0u8; 32];
        let (rk, ko) = derive_initial_keys(&ss, None).unwrap();
        assert_eq!(rk.len(), KEY_LEN);
        assert_eq!(ko.len(), KEY_LEN);
        // Keys should be different
        assert_ne!(rk, ko);
    }

    #[test]
    fn test_psk_seeds_ko() {
        let ss = [1u8; 32];
        let psk = [2u8; PSK_LEN];

        let (rk1, ko1) = derive_initial_keys(&ss, None).unwrap();
        let (rk2, ko2) = derive_initial_keys(&ss, Some(&psk)).unwrap();
        // RK should not depend on the PSK
        assert_eq!(rk1, rk2);
        // Ko should depend on the PSK
        assert_ne!(ko1, ko2);

        // No PSK is the all-zero PSK
        let (_, ko3) = derive_initial_keys(&ss, Some(&[0u8; PSK_LEN])).unwrap();
        assert_eq!(ko1, ko3);

        // A PSK of the wrong length is an error, not a silent downgrade
        assert!(derive_initial_keys(&ss, Some(b"too short")).is_err());
    }

    #[test]
    fn test_init_chain_keys() {
        let rk = [1u8; KEY_LEN];
        let ko = [2u8; KEY_LEN];
        let (cks, ckr) = init_chain_keys(&rk, &ko);
        assert_eq!(cks.len(), KEY_LEN);
        assert_eq!(ckr.len(), KEY_LEN);
        // Chain keys should be different
        assert_ne!(cks, ckr);
    }

    #[test]
    fn test_commit_verify() {
        let session_id = 12345u32;
        let epoch = 3u64;
        let entropy = [42u8; 32];
        let commit = commit_entropy(session_id, ROLE_INITIATOR, epoch, &entropy);

        // Verification should succeed with correct entropy
        assert!(verify_commit(
            session_id,
            ROLE_INITIATOR,
            epoch,
            &entropy,
            &commit
        ));

        // Verification should fail with wrong entropy
        let wrong_entropy = [99u8; 32];
        assert!(!verify_commit(
            session_id,
            ROLE_INITIATOR,
            epoch,
            &wrong_entropy,
            &commit
        ));

        // Verification should fail with wrong session_id
        assert!(!verify_commit(
            99999,
            ROLE_INITIATOR,
            epoch,
            &entropy,
            &commit
        ));

        // Verification should fail with the other role
        assert!(!verify_commit(
            session_id,
            ROLE_RESPONDER,
            epoch,
            &entropy,
            &commit
        ));

        // Verification should fail with another epoch
        assert!(!verify_commit(
            session_id,
            ROLE_INITIATOR,
            epoch + 1,
            &entropy,
            &commit
        ));
    }

    #[test]
    fn test_derive_enhanced_ko() {
        let ko_base = [1u8; 32];
        let r_init = [2u8; 32];
        let r_resp = [3u8; 32];

        let enhanced = derive_enhanced_ko(&ko_base, &r_init, &r_resp);
        assert_eq!(enhanced.len(), KEY_LEN);

        // Should be deterministic
        let enhanced2 = derive_enhanced_ko(&ko_base, &r_init, &r_resp);
        assert_eq!(enhanced, enhanced2);

        // Different inputs should produce different outputs
        let enhanced3 = derive_enhanced_ko(&ko_base, &r_resp, &r_init);
        assert_ne!(enhanced, enhanced3);
        let enhanced4 = derive_enhanced_ko(&[4u8; 32], &r_init, &r_resp);
        assert_ne!(enhanced, enhanced4);
    }

    #[test]
    fn test_derive_ko_commit_key() {
        let rk = [5u8; 32];
        let ko = [6u8; 32];
        let tk = derive_ko_commit_key(&rk, &ko, ROLE_INITIATOR, 0);
        assert_eq!(tk.len(), KEY_LEN);

        // Should be deterministic
        let tk2 = derive_ko_commit_key(&rk, &ko, ROLE_INITIATOR, 0);
        assert_eq!(tk, tk2);

        // Each role, epoch and Ko gets its own key
        assert_ne!(tk, derive_ko_commit_key(&rk, &ko, ROLE_RESPONDER, 0));
        assert_ne!(tk, derive_ko_commit_key(&rk, &ko, ROLE_INITIATOR, 1));
        assert_ne!(tk, derive_ko_commit_key(&rk, &[7u8; 32], ROLE_INITIATOR, 0));
    }

    /// Known-answer vectors for the key schedule (RFC Appendix A). Every client
    /// implementation checks the same values.
    #[test]
    fn test_known_answer_vectors() {
        fn check(name: &str, got: &[u8], want: &str) {
            let hex: String = got.iter().map(|b| format!("{:02x}", b)).collect();
            assert_eq!(hex, want, "{}", name);
        }

        let (ss_pq, ss_ecdh) = ([0x01u8; 32], [0x02u8; 32]);
        let (kem_pub, ecdh_pub_r) = ([0x03u8; 1184], [0x04u8; 32]);
        let (kyber_ct, ecdh_pub_i) = ([0x05u8; 1088], [0x06u8; 32]);
        let (id_i, id_r) = (
            [0x07u8; IDENTITY_PUBLIC_KEY_SIZE],
            [0x08u8; IDENTITY_PUBLIC_KEY_SIZE],
        );
        let (psk, r_i, r_r, ss_ratchet) = ([0x09u8; 32], [0x0au8; 32], [0x0bu8; 32], [0x0cu8; 32]);
        let (session_id, epoch, n, dir) = (0x01020304u32, 0u64, 5u64, ROLE_INITIATOR);

        let kc = kem_context(&kem_pub, &ecdh_pub_r, &kyber_ct, &ecdh_pub_i);
        check(
            "kem_context",
            &kc,
            "ebf6908a757a552d616be2e7a33dd685e37d347bc733b73c45c3b893943a854e",
        );

        let ss_hybrid = derive_hybrid_shared_secret(&ss_pq, &ss_ecdh, &kc);
        check(
            "ss_hybrid",
            &ss_hybrid,
            "2f91202633235a49ca23eb2573ddd53daaf53cab6e619d5a7696841a2466d5ad",
        );

        let th = transcript_hash(&id_i, &id_r, &kem_pub, &ecdh_pub_r, &kyber_ct, &ecdh_pub_i);
        check(
            "transcript_hash",
            &th,
            "dc19854570d443d4640e113e9f6d82162f0d8e2a91ab9e73398b9f79346d047b",
        );

        let ss0 = derive_handshake_secret(&ss_hybrid, &th);
        check(
            "ss0",
            &ss0,
            "276fde9578d5fc682ad0d2a718a9d9de31df8ac49cadc35c633037ce4916328f",
        );

        let (rk, ko_no_psk) = derive_initial_keys(&ss0, None).unwrap();
        check(
            "rk",
            &rk,
            "67e288ca554f24a93fc00ca8de46464b5d073847ef8ac608886dd36df2c18915",
        );
        check(
            "ko_no_psk",
            &ko_no_psk,
            "767ae26e0fa0f1521e47881a432e84ec1c7e2e39e366fc91a73d7d161253fcf5",
        );

        let (_, ko) = derive_initial_keys(&ss0, Some(&psk)).unwrap();
        check(
            "ko",
            &ko,
            "cdcf880089e3ba4474cb31d8c0a9cafecd4305a36df0863bb29e6bb7a4f57095",
        );

        let (cks, ckr) = init_chain_keys(&rk, &ko);
        check(
            "cks",
            &cks,
            "66a92507bab110fd0b3c202f2c5fb63934561f11b93b19933bc71620bfd44cc9",
        );
        check(
            "ckr",
            &ckr,
            "786123816c9ec3f47b84e81559c667199fb9f82e2d48850def487e98400ee136",
        );

        check(
            "associated_data",
            &associated_data(epoch, n, dir),
            "030000000000000000000000000000000501",
        );

        let (ck_next, mk) = ck_to_mk(&cks, &ko, n, dir);
        check(
            "ck_next",
            &ck_next,
            "bb10ed44318760afe18f478d8202e9c93d14f0b0d98212cad7a3aebcd435f4a4",
        );
        check(
            "mk",
            &mk,
            "1cef43405771368fcfe124e98a8b002c4857e8e79ae915014fb063ac903aabfd",
        );

        check(
            "tk_initiator",
            &derive_ko_commit_key(&rk, &ko, ROLE_INITIATOR, epoch),
            "a18c68adc59ecfce7a3d928f6b8c948ab4ec883dc1280e1215176fe38a1929a5",
        );
        check(
            "tk_responder",
            &derive_ko_commit_key(&rk, &ko, ROLE_RESPONDER, epoch),
            "0fef373853f95036971163f68f08f59cb7a45e4cc52181e36c8718fb1bd904c2",
        );
        check(
            "commit_initiator",
            &commit_entropy(session_id, ROLE_INITIATOR, epoch, &r_i),
            "d36f44eb6cf083f091f53c55cf46cb810a1d1784cfd835d8d2de29afa8dae226",
        );

        let ko_enhanced = derive_enhanced_ko(&ko, &r_i, &r_r);
        check(
            "ko_enhanced",
            &ko_enhanced,
            "819b2fb48dcf3344c7e2f2fb30f998817ae172286b07219b38a040f6f3b9ffee",
        );

        let rk_ratchet = ratchet_rk(&rk, &ss_ratchet, &ko_enhanced);
        check(
            "rk_ratchet",
            &rk_ratchet,
            "54d7aaadf047ee4d97a47469e285ab76903958f3744f748a0d8b8d61ee30b8f3",
        );

        let ko_ratchet = derive_ko(&rk_ratchet, &ko_enhanced);
        check(
            "ko_ratchet",
            &ko_ratchet,
            "077867b7c0371fcdeadfde56f4896253e85d971078811ef880a5ffe70ddba04a",
        );

        check(
            "ratchet_confirm",
            &ratchet_confirm(&rk_ratchet, &ko_ratchet),
            "11d4d96364d1a7689f2581b8e7e433a499eb934fc2acb78282fbf01a1ebb3e11",
        );
        check(
            "resumption_psk",
            &derive_resumption_psk(&rk_ratchet, &ko_ratchet),
            "e1935b0830a596b6b4d6c75b434c5e2ae163e140caac06ba5d339b7368b717bc",
        );
    }
}
