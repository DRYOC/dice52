//! Handshake protocol using hybrid KEM (ML-KEM-768 + X25519) and hybrid
//! signatures (ML-DSA-65 + Ed25519).

use ed25519_dalek::{Signature, Signer, SigningKey};
use pqcrypto_mldsa::mldsa65;
use pqcrypto_mlkem::mlkem768;
use pqcrypto_traits::kem::{Ciphertext, PublicKey as KemPublicKey, SharedSecret};
use pqcrypto_traits::sign::DetachedSignature;
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::crypto::{rand_bytes, zero_bytes};
use crate::error::{Dice52Error, Result};
use crate::kdf::{
    derive_handshake_secret, derive_hybrid_shared_secret, kem_context, transcript_hash,
};
use crate::types::{
    HandshakeMessage, IdentityPrivateKey, IdentityPublicKey, SIGNATURE_SIZE, SIG_CONTEXT_HANDSHAKE,
    SIG_CONTEXT_PREKEY,
};

/// Result of hybrid encapsulation
pub struct HybridEncapsulateResult {
    /// Combined hybrid shared secret
    pub ss_hybrid: Vec<u8>,
    /// ML-KEM ciphertext
    pub kyber_ct: Vec<u8>,
    /// Our X25519 public key
    pub ecdh_pub: Vec<u8>,
    /// Our X25519 private key (for session storage)
    pub ecdh_priv: Vec<u8>,
}

/// Generate a new X25519 key pair
pub fn generate_x25519_keypair() -> (Vec<u8>, Vec<u8>) {
    let secret = X25519StaticSecret::random_from_rng(OsRng);
    let public = X25519PublicKey::from(&secret);
    (public.as_bytes().to_vec(), secret.as_bytes().to_vec())
}

/// Compute X25519 shared secret
pub fn x25519_shared_secret(our_priv: &[u8], peer_pub: &[u8]) -> Result<Vec<u8>> {
    if our_priv.len() != 32 || peer_pub.len() != 32 {
        return Err(Dice52Error::KemError("invalid X25519 key length".into()));
    }

    let mut priv_bytes = [0u8; 32];
    let mut pub_bytes = [0u8; 32];
    priv_bytes.copy_from_slice(our_priv);
    pub_bytes.copy_from_slice(peer_pub);

    let secret = X25519StaticSecret::from(priv_bytes);
    let public = X25519PublicKey::from(pub_bytes);
    let shared = secret.diffie_hellman(&public);

    Ok(shared.as_bytes().to_vec())
}

/// Signs data with both keys of a hybrid identity (Section 3.2):
/// Sig = Sig_mldsa || Sig_ed25519
pub(crate) fn sign(id_priv: &IdentityPrivateKey, data: &[u8]) -> Vec<u8> {
    // Pure ML-DSA with an empty context string and hedged signing (FIPS 204)
    let mut sig = mldsa65::detached_sign(data, &id_priv.mldsa)
        .as_bytes()
        .to_vec();
    sig.extend_from_slice(&id_priv.ed25519.sign(data).to_bytes());
    sig
}

/// Accepts a hybrid signature only if both of its halves verify, so a forger
/// has to break ML-DSA and Ed25519 (Section 3.2)
pub(crate) fn verify(id_pub: &IdentityPublicKey, data: &[u8], sig: &[u8]) -> bool {
    if sig.len() != SIGNATURE_SIZE {
        return false;
    }
    let (mldsa_sig, ed25519_sig) = sig.split_at(mldsa65::signature_bytes());

    mldsa65::DetachedSignature::from_bytes(mldsa_sig)
        .is_ok_and(|sig| mldsa65::verify_detached_signature(&sig, data, &id_pub.mldsa).is_ok())
        && Signature::from_slice(ed25519_sig)
            .is_ok_and(|sig| id_pub.ed25519.verify_strict(data, &sig).is_ok())
}

/// Sign the responder's ML-KEM and X25519 public keys with its identity key (Section 4.1)
///
/// The initiator verifies this signature before it encapsulates, so it never
/// sends a secret to keys the responder does not own.
/// Signed data: "Dice52-PQ-Signature/prekey" || KEMPub || ECDHPub
///
/// # Arguments
/// * `id_priv` - Responder's identity private key for signing
/// * `kem_pub` - Responder's ML-KEM public key
/// * `ecdh_pub` - Responder's X25519 public key
///
/// # Returns
/// Hybrid signature over the prekeys
pub fn sign_prekeys(
    id_priv: &IdentityPrivateKey,
    kem_pub: &mlkem768::PublicKey,
    ecdh_pub: &[u8],
) -> Vec<u8> {
    let mut to_sign = SIG_CONTEXT_PREKEY.to_vec();
    to_sign.extend_from_slice(kem_pub.as_bytes());
    to_sign.extend_from_slice(ecdh_pub);

    sign(id_priv, &to_sign)
}

/// Verify the responder's signature over its prekeys (Section 4.1)
///
/// # Arguments
/// * `id_pub` - Responder's identity public key for verification
/// * `kem_pub` - Responder's ML-KEM public key
/// * `ecdh_pub` - Responder's X25519 public key
/// * `sig` - Signature to verify
///
/// # Returns
/// True if the signature is valid
pub fn verify_prekeys(
    id_pub: &IdentityPublicKey,
    kem_pub: &mlkem768::PublicKey,
    ecdh_pub: &[u8],
    sig: &[u8],
) -> bool {
    let mut to_verify = SIG_CONTEXT_PREKEY.to_vec();
    to_verify.extend_from_slice(kem_pub.as_bytes());
    to_verify.extend_from_slice(ecdh_pub);

    verify(id_pub, &to_verify, sig)
}

/// Initiator handshake: verify the peer's prekeys, hybrid encapsulation to them
/// and sign the handshake transcript (Section 6.2)
///
/// # Arguments
/// * `peer_kem` - Peer's ML-KEM public key
/// * `peer_ecdh` - Peer's X25519 public key
/// * `prekey_sig` - Peer's signature over `peer_kem` and `peer_ecdh`
/// * `peer_id` - Peer's identity public key for verification
/// * `id_priv` - Our identity private key for signing
/// * `id_pub` - Our identity public key
///
/// # Returns
/// Tuple of (handshake_message, handshake_secret, our_ecdh_private_key)
pub fn initiator_handshake(
    peer_kem: &mlkem768::PublicKey,
    peer_ecdh: &[u8],
    prekey_sig: &[u8],
    peer_id: &IdentityPublicKey,
    id_priv: &IdentityPrivateKey,
    id_pub: &IdentityPublicKey,
) -> Result<(HandshakeMessage, Vec<u8>, Vec<u8>)> {
    // Verify the peer's prekey signature
    if !verify_prekeys(peer_id, peer_kem, peer_ecdh, prekey_sig) {
        return Err(Dice52Error::InvalidPrekeySignature);
    }

    // Generate ephemeral X25519 key pair
    let (ecdh_pub, ecdh_priv) = generate_x25519_keypair();

    // ML-KEM encapsulation
    let (ss_pq, ct) = mlkem768::encapsulate(peer_kem);

    // X25519 key agreement
    let ss_ecdh = x25519_shared_secret(&ecdh_priv, peer_ecdh)?;

    // Derive hybrid shared secret, bound to the public values of the exchange
    let ct_bytes = ct.as_bytes();
    let ss_hybrid = derive_hybrid_shared_secret(
        ss_pq.as_bytes(),
        &ss_ecdh,
        &kem_context(peer_kem.as_bytes(), peer_ecdh, ct_bytes, &ecdh_pub),
    );

    // Sign the transcript hash, which covers both identities,
    // the peer's prekeys and both handshake values
    let th = transcript_hash(
        &id_pub.to_bytes(),
        &peer_id.to_bytes(),
        peer_kem.as_bytes(),
        peer_ecdh,
        ct_bytes,
        &ecdh_pub,
    );
    let mut to_sign = SIG_CONTEXT_HANDSHAKE.to_vec();
    to_sign.extend_from_slice(&th);

    let sig = sign(id_priv, &to_sign);

    // Bind the shared secret to the transcript
    let ss = derive_handshake_secret(&ss_hybrid, &th);

    Ok((
        HandshakeMessage {
            kyber_ct: ct_bytes.to_vec(),
            ecdh_pub,
            sig,
        },
        ss.to_vec(),
        ecdh_priv,
    ))
}

/// Responder handshake: verify signature and hybrid decapsulation (Section 6.3)
///
/// # Arguments
/// * `msg` - Received handshake message
/// * `kem_priv` - Our ML-KEM private key
/// * `kem_pub` - Our ML-KEM public key
/// * `ecdh_priv` - Our X25519 private key
/// * `ecdh_pub` - Our X25519 public key
/// * `peer_id` - Peer's identity public key for verification
/// * `id_pub` - Our identity public key
///
/// # Returns
/// Handshake secret
pub fn responder_handshake(
    msg: &HandshakeMessage,
    kem_priv: &mlkem768::SecretKey,
    kem_pub: &mlkem768::PublicKey,
    ecdh_priv: &[u8],
    ecdh_pub: &[u8],
    peer_id: &IdentityPublicKey,
    id_pub: &IdentityPublicKey,
) -> Result<Vec<u8>> {
    // Verify signature over the transcript hash
    let th = transcript_hash(
        &peer_id.to_bytes(),
        &id_pub.to_bytes(),
        kem_pub.as_bytes(),
        ecdh_pub,
        &msg.kyber_ct,
        &msg.ecdh_pub,
    );
    let mut to_verify = SIG_CONTEXT_HANDSHAKE.to_vec();
    to_verify.extend_from_slice(&th);

    if !verify(peer_id, &to_verify, &msg.sig) {
        return Err(Dice52Error::InvalidHandshakeSignature);
    }

    // Decapsulate ML-KEM
    let ct = mlkem768::Ciphertext::from_bytes(&msg.kyber_ct)
        .map_err(|_| Dice52Error::KemError("invalid ciphertext".into()))?;

    let ss_pq = mlkem768::decapsulate(&ct, kem_priv);

    // X25519 key agreement
    let ss_ecdh = x25519_shared_secret(ecdh_priv, &msg.ecdh_pub)?;

    // Derive hybrid shared secret, then bind it to the transcript
    let ss_hybrid = derive_hybrid_shared_secret(
        ss_pq.as_bytes(),
        &ss_ecdh,
        &kem_context(kem_pub.as_bytes(), ecdh_pub, &msg.kyber_ct, &msg.ecdh_pub),
    );

    Ok(derive_handshake_secret(&ss_hybrid, &th).to_vec())
}

/// Initiator hybrid encapsulate: Alice encapsulates to Bob's public keys
///
/// This is the unauthenticated hybrid KEM on its own: it binds neither identity.
/// Use [`initiator_handshake`] to establish a session.
///
/// # Arguments
/// * `peer_kem` - Peer's ML-KEM public key
/// * `peer_ecdh` - Peer's X25519 public key
///
/// # Returns
/// HybridEncapsulateResult containing hybrid shared secret, ciphertexts, and keys
pub fn initiator_hybrid_encapsulate(
    peer_kem: &mlkem768::PublicKey,
    peer_ecdh: &[u8],
) -> Result<HybridEncapsulateResult> {
    // Generate ephemeral X25519 key pair
    let (ecdh_pub, ecdh_priv) = generate_x25519_keypair();

    // ML-KEM encapsulation
    let (ss_pq, ct) = mlkem768::encapsulate(peer_kem);

    // X25519 key agreement
    let ss_ecdh = x25519_shared_secret(&ecdh_priv, peer_ecdh)?;

    // Derive hybrid shared secret
    let ss_hybrid = derive_hybrid_shared_secret(
        ss_pq.as_bytes(),
        &ss_ecdh,
        &kem_context(peer_kem.as_bytes(), peer_ecdh, ct.as_bytes(), &ecdh_pub),
    );

    Ok(HybridEncapsulateResult {
        ss_hybrid: ss_hybrid.to_vec(),
        kyber_ct: ct.as_bytes().to_vec(),
        ecdh_pub,
        ecdh_priv,
    })
}

/// Responder hybrid decapsulate: Bob decapsulates using his private keys
///
/// # Arguments
/// * `kem_priv` - Our ML-KEM private key
/// * `kem_pub` - Our ML-KEM public key, which the shared secret is bound to
/// * `ecdh_priv` - Our X25519 private key
/// * `ecdh_pub` - Our X25519 public key, which the shared secret is bound to
/// * `kyber_ct` - Received ML-KEM ciphertext
/// * `peer_ecdh_pub` - Peer's X25519 public key
///
/// # Returns
/// Hybrid shared secret
pub fn responder_hybrid_decapsulate(
    kem_priv: &mlkem768::SecretKey,
    kem_pub: &mlkem768::PublicKey,
    ecdh_priv: &[u8],
    ecdh_pub: &[u8],
    kyber_ct: &[u8],
    peer_ecdh_pub: &[u8],
) -> Result<Vec<u8>> {
    // Decapsulate ML-KEM
    let ct = mlkem768::Ciphertext::from_bytes(kyber_ct)
        .map_err(|_| Dice52Error::KemError("invalid ciphertext".into()))?;

    let ss_pq = mlkem768::decapsulate(&ct, kem_priv);

    // X25519 key agreement
    let ss_ecdh = x25519_shared_secret(ecdh_priv, peer_ecdh_pub)?;

    // Derive hybrid shared secret
    let ss_hybrid = derive_hybrid_shared_secret(
        ss_pq.as_bytes(),
        &ss_ecdh,
        &kem_context(kem_pub.as_bytes(), ecdh_pub, kyber_ct, peer_ecdh_pub),
    );

    Ok(ss_hybrid.to_vec())
}

// Legacy functions for backwards compatibility (ML-KEM-only)

/// Initiator encapsulate: Alice encapsulates to Bob's public key (ML-KEM-only, legacy)
///
/// # Arguments
/// * `peer_pub` - Peer's ML-KEM public key
///
/// # Returns
/// Tuple of (shared_secret, ciphertext)
pub fn initiator_encapsulate(peer_pub: &mlkem768::PublicKey) -> (Vec<u8>, Vec<u8>) {
    let (ss, ct) = mlkem768::encapsulate(peer_pub);
    (ss.as_bytes().to_vec(), ct.as_bytes().to_vec())
}

/// Responder decapsulate: Bob decapsulates using his private key (ML-KEM-only, legacy)
///
/// # Arguments
/// * `our_priv` - Our ML-KEM private key
/// * `ct` - Received ciphertext
///
/// # Returns
/// Shared secret
pub fn responder_decapsulate(our_priv: &mlkem768::SecretKey, ct: &[u8]) -> Result<Vec<u8>> {
    let ct = mlkem768::Ciphertext::from_bytes(ct)
        .map_err(|_| Dice52Error::KemError("invalid ciphertext".into()))?;

    let ss = mlkem768::decapsulate(&ct, our_priv);
    Ok(ss.as_bytes().to_vec())
}

/// Generate a new ML-KEM-768 key pair
pub fn generate_kem_keypair() -> (mlkem768::PublicKey, mlkem768::SecretKey) {
    mlkem768::keypair()
}

/// Generate a new ML-DSA-65 key pair
pub fn generate_signing_keypair() -> (mldsa65::PublicKey, mldsa65::SecretKey) {
    mldsa65::keypair()
}

/// Generate a hybrid identity key pair: one ML-DSA key and one Ed25519
/// key (Section 4)
pub fn generate_identity() -> (IdentityPublicKey, IdentityPrivateKey) {
    let (mldsa_pub, mldsa_priv) = generate_signing_keypair();

    let mut seed = rand_bytes(32);
    let ed25519 = SigningKey::from_bytes(seed.as_slice().try_into().expect("seed is 32 bytes"));
    zero_bytes(&mut seed);

    (
        IdentityPublicKey {
            mldsa: mldsa_pub,
            ed25519: ed25519.verifying_key(),
        },
        IdentityPrivateKey {
            mldsa: mldsa_priv,
            ed25519,
        },
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::types::IDENTITY_PUBLIC_KEY_SIZE;

    /// One party's long-term identity key and prekeys
    pub struct TestParty {
        pub kem_pub: mlkem768::PublicKey,
        pub kem_priv: mlkem768::SecretKey,
        pub ecdh_pub: Vec<u8>,
        pub ecdh_priv: Vec<u8>,
        pub id_pub: IdentityPublicKey,
        pub id_priv: IdentityPrivateKey,
    }

    pub fn new_test_party() -> TestParty {
        let (kem_pub, kem_priv) = generate_kem_keypair();
        let (ecdh_pub, ecdh_priv) = generate_x25519_keypair();
        let (id_pub, id_priv) = generate_identity();

        TestParty {
            kem_pub,
            kem_priv,
            ecdh_pub,
            ecdh_priv,
            id_pub,
            id_priv,
        }
    }

    /// Runs the authenticated handshake from alice to bob and returns the
    /// handshake secret each side derived
    pub fn run_handshake(alice: &TestParty, bob: &TestParty) -> (Vec<u8>, Vec<u8>) {
        let prekey_sig = sign_prekeys(&bob.id_priv, &bob.kem_pub, &bob.ecdh_pub);
        let (msg, ss_alice, _ecdh_priv) = initiator_handshake(
            &bob.kem_pub,
            &bob.ecdh_pub,
            &prekey_sig,
            &bob.id_pub,
            &alice.id_priv,
            &alice.id_pub,
        )
        .unwrap();
        let ss_bob = responder_handshake(
            &msg,
            &bob.kem_priv,
            &bob.kem_pub,
            &bob.ecdh_priv,
            &bob.ecdh_pub,
            &alice.id_pub,
            &bob.id_pub,
        )
        .unwrap();

        (ss_alice, ss_bob)
    }

    #[test]
    fn test_x25519_key_exchange() {
        let (pub_a, priv_a) = generate_x25519_keypair();
        let (pub_b, priv_b) = generate_x25519_keypair();

        let ss_a = x25519_shared_secret(&priv_a, &pub_b).unwrap();
        let ss_b = x25519_shared_secret(&priv_b, &pub_a).unwrap();

        assert_eq!(ss_a, ss_b);
    }

    #[test]
    fn test_encapsulate_decapsulate() {
        let (pub_key, priv_key) = generate_kem_keypair();
        let (ss1, ct) = initiator_encapsulate(&pub_key);
        let ss2 = responder_decapsulate(&priv_key, &ct).unwrap();
        assert_eq!(ss1, ss2);
    }

    #[test]
    fn test_hybrid_encapsulate_decapsulate() {
        let (kem_pub, kem_priv) = generate_kem_keypair();
        let (ecdh_pub, ecdh_priv) = generate_x25519_keypair();

        let result = initiator_hybrid_encapsulate(&kem_pub, &ecdh_pub).unwrap();

        let ss2 = responder_hybrid_decapsulate(
            &kem_priv,
            &kem_pub,
            &ecdh_priv,
            &ecdh_pub,
            &result.kyber_ct,
            &result.ecdh_pub,
        )
        .unwrap();

        assert_eq!(result.ss_hybrid, ss2);

        // The same component secrets under a different KEM context give a different key
        let (other_ecdh_pub, _) = generate_x25519_keypair();
        let a = derive_hybrid_shared_secret(
            &ss2,
            &ss2,
            &kem_context(b"pk", &ecdh_pub, &result.kyber_ct, &result.ecdh_pub),
        );
        let b = derive_hybrid_shared_secret(
            &ss2,
            &ss2,
            &kem_context(b"pk", &other_ecdh_pub, &result.kyber_ct, &result.ecdh_pub),
        );
        assert_ne!(a, b);
    }

    #[test]
    fn test_hybrid_handshake() {
        let alice = new_test_party();
        let bob = new_test_party();

        // Both parties should derive the same handshake secret
        let (ss_alice, ss_bob) = run_handshake(&alice, &bob);
        assert_eq!(ss_alice, ss_bob);
    }

    #[test]
    fn test_handshake_rejects_bad_prekey_signature() {
        let alice = new_test_party();
        let bob = new_test_party();
        let eve = new_test_party();

        let initiate = |kem_pub: &mlkem768::PublicKey, ecdh_pub: &[u8], prekey_sig: &[u8]| {
            initiator_handshake(
                kem_pub,
                ecdh_pub,
                prekey_sig,
                &bob.id_pub,
                &alice.id_priv,
                &alice.id_pub,
            )
        };

        // Prekeys signed by someone other than the claimed responder
        let eve_sig = sign_prekeys(&eve.id_priv, &bob.kem_pub, &bob.ecdh_pub);
        assert!(matches!(
            initiate(&bob.kem_pub, &bob.ecdh_pub, &eve_sig),
            Err(Dice52Error::InvalidPrekeySignature)
        ));

        // A valid signature must not cover substituted prekeys
        let bob_sig = sign_prekeys(&bob.id_priv, &bob.kem_pub, &bob.ecdh_pub);
        assert!(matches!(
            initiate(&bob.kem_pub, &eve.ecdh_pub, &bob_sig),
            Err(Dice52Error::InvalidPrekeySignature)
        ));
        assert!(matches!(
            initiate(&eve.kem_pub, &bob.ecdh_pub, &bob_sig),
            Err(Dice52Error::InvalidPrekeySignature)
        ));
    }

    #[test]
    fn test_handshake_rejects_tampered_message() {
        let alice = new_test_party();
        let bob = new_test_party();

        let prekey_sig = sign_prekeys(&bob.id_priv, &bob.kem_pub, &bob.ecdh_pub);
        let (mut msg, _ss, _ecdh_priv) = initiator_handshake(
            &bob.kem_pub,
            &bob.ecdh_pub,
            &prekey_sig,
            &bob.id_pub,
            &alice.id_priv,
            &alice.id_pub,
        )
        .unwrap();

        msg.ecdh_pub[0] ^= 0x01;
        let result = responder_handshake(
            &msg,
            &bob.kem_priv,
            &bob.kem_pub,
            &bob.ecdh_priv,
            &bob.ecdh_pub,
            &alice.id_pub,
            &bob.id_pub,
        );
        assert!(matches!(
            result,
            Err(Dice52Error::InvalidHandshakeSignature)
        ));
    }

    /// An attacker who replaces Alice's signature with their own must not end up
    /// with Bob holding Alice's key under the attacker's name (unknown key-share).
    #[test]
    fn test_handshake_binds_identities() {
        let alice = new_test_party();
        let bob = new_test_party();
        let eve = new_test_party();

        let prekey_sig = sign_prekeys(&bob.id_priv, &bob.kem_pub, &bob.ecdh_pub);
        let (msg, ss_alice, _ecdh_priv) = initiator_handshake(
            &bob.kem_pub,
            &bob.ecdh_pub,
            &prekey_sig,
            &bob.id_pub,
            &alice.id_priv,
            &alice.id_pub,
        )
        .unwrap();

        // Eve signs the same handshake values as herself
        let th = transcript_hash(
            &eve.id_pub.to_bytes(),
            &bob.id_pub.to_bytes(),
            bob.kem_pub.as_bytes(),
            &bob.ecdh_pub,
            &msg.kyber_ct,
            &msg.ecdh_pub,
        );
        let mut to_sign = SIG_CONTEXT_HANDSHAKE.to_vec();
        to_sign.extend_from_slice(&th);
        let forged = HandshakeMessage {
            sig: sign(&eve.id_priv, &to_sign),
            ..msg
        };

        // Bob accepts it as a handshake from Eve, but derives a different secret
        let ss_bob = responder_handshake(
            &forged,
            &bob.kem_priv,
            &bob.kem_pub,
            &bob.ecdh_priv,
            &bob.ecdh_pub,
            &eve.id_pub,
            &bob.id_pub,
        )
        .unwrap();
        assert_ne!(ss_alice, ss_bob);
    }

    /// A hybrid signature verifies only if both halves do (Section 3.2), so
    /// holding one of a party's two signing keys is not enough to sign as it.
    #[test]
    fn test_hybrid_signature_needs_both_halves() {
        let victim = new_test_party();
        let forger = new_test_party();
        let data = b"signed data";

        let sig = sign(&victim.id_priv, data);
        assert_eq!(sig.len(), SIGNATURE_SIZE);
        assert_eq!(victim.id_pub.to_bytes().len(), IDENTITY_PUBLIC_KEY_SIZE);
        assert!(
            verify(&victim.id_pub, data, &sig),
            "a genuine signature must verify"
        );
        assert!(
            !verify(&victim.id_pub, b"other data", &sig),
            "signature verified over other data"
        );

        // An identity key survives its encoding, at the right length only
        let ik = victim.id_pub.to_bytes();
        assert!(
            IdentityPublicKey::from_bytes(&ik).is_ok_and(|parsed| verify(&parsed, data, &sig)),
            "a parsed identity key must verify the same signature"
        );
        assert!(
            IdentityPublicKey::from_bytes(&ik[1..]).is_err(),
            "a truncated identity key was parsed"
        );

        for (name, half) in [
            (
                "Ed25519",
                IdentityPrivateKey {
                    mldsa: forger.id_priv.mldsa,
                    ed25519: victim.id_priv.ed25519.clone(),
                },
            ),
            (
                "ML-DSA",
                IdentityPrivateKey {
                    mldsa: victim.id_priv.mldsa,
                    ed25519: forger.id_priv.ed25519.clone(),
                },
            ),
        ] {
            assert!(
                !verify(&victim.id_pub, data, &sign(&half, data)),
                "the victim's {name} key alone was enough to sign as the victim"
            );
        }

        for i in [0, SIGNATURE_SIZE - 1] {
            let mut bad = sig.clone();
            bad[i] ^= 0x01;
            assert!(
                !verify(&victim.id_pub, data, &bad),
                "signature verified with byte {i} altered"
            );
        }
        assert!(
            !verify(&victim.id_pub, data, &sig[..sig.len() - 1]),
            "a truncated signature verified"
        );
    }
}
