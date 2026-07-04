// Copyright © Aptos Foundation
// SPDX-License-Identifier: Apache-2.0

use crate as aptos_crypto;
use crate::{
    ml_dsa::{
        MlDsa44PrivateKey, MlDsa44PublicKey, MlDsa44Signature, ML_DSA_44_PRIVATE_KEY_LENGTH,
        ML_DSA_44_PUBLIC_KEY_LENGTH, ML_DSA_44_SIGNATURE_LENGTH,
    },
    test_utils::{random_serializable_struct, uniform_keypair_strategy, TestAptosCrypto},
    traits::*,
};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use core::convert::TryFrom;
use proptest::prelude::*;
use rand::{rngs::StdRng, SeedableRng};
use serde::{Deserialize, Serialize};

#[derive(CryptoHasher, BCSCryptoHash, Serialize, Deserialize)]
struct CryptoHashable(pub usize);

fn keypair_from_seed(seed: [u8; 32]) -> (MlDsa44PrivateKey, MlDsa44PublicKey) {
    let mut rng = StdRng::from_seed(seed);
    let private_key = MlDsa44PrivateKey::generate(&mut rng);
    let public_key = MlDsa44PublicKey::from(&private_key);
    (private_key, public_key)
}

#[test]
fn test_sign_verify_struct_roundtrip() {
    let (private_key, public_key) = keypair_from_seed([1u8; 32]);
    let message = TestAptosCrypto("Hello, ML-DSA!".to_string());

    let signature = private_key.sign(&message).unwrap();
    assert!(signature.verify(&message, &public_key).is_ok());
    // The VerifyingKey entry point must agree with the Signature one.
    assert!(public_key
        .verify_struct_signature(&message, &signature)
        .is_ok());
}

#[test]
fn test_verify_fails_with_wrong_key() {
    let (private_key, _) = keypair_from_seed([2u8; 32]);
    let (_, other_public_key) = keypair_from_seed([3u8; 32]);
    let message = TestAptosCrypto("Hello, ML-DSA!".to_string());

    let signature = private_key.sign(&message).unwrap();
    assert!(signature.verify(&message, &other_public_key).is_err());
}

#[test]
fn test_verify_fails_with_modified_message() {
    let (private_key, public_key) = keypair_from_seed([4u8; 32]);

    let signature = private_key.sign(&CryptoHashable(1)).unwrap();
    assert!(signature.verify(&CryptoHashable(1), &public_key).is_ok());
    assert!(signature.verify(&CryptoHashable(2), &public_key).is_err());
}

#[test]
fn test_sign_verify_arbitrary_bytes() {
    let (private_key, public_key) = keypair_from_seed([5u8; 32]);
    let message = b"arbitrary bytes, not a CryptoHash struct";

    let signature = private_key.sign_arbitrary_message(message);
    assert!(signature.verify_arbitrary_msg(message, &public_key).is_ok());
    assert!(signature
        .verify_arbitrary_msg(b"different bytes", &public_key)
        .is_err());
}

/// Same 32-byte seed must yield byte-identical private keys, public keys and (deterministic signing) signatures.
#[test]
fn test_seed_determinism() {
    let seed = [42u8; ML_DSA_44_PRIVATE_KEY_LENGTH];
    let sk_a = MlDsa44PrivateKey::try_from(seed.as_ref()).unwrap();
    let sk_b = MlDsa44PrivateKey::try_from(seed.as_ref()).unwrap();

    // The serialized private key is exactly the seed.
    assert_eq!(sk_a.to_bytes(), seed);
    assert_eq!(sk_a, sk_b);
    assert_eq!(
        MlDsa44PublicKey::from(&sk_a).to_bytes(),
        MlDsa44PublicKey::from(&sk_b).to_bytes()
    );

    let message = TestAptosCrypto("determinism".to_string());
    let sig_a = sk_a.sign(&message).unwrap();
    let sig_b = sk_b.sign(&message).unwrap();
    assert_eq!(sig_a.to_bytes(), sig_b.to_bytes());
}

#[test]
fn test_bcs_roundtrip() {
    let (private_key, public_key) = keypair_from_seed([6u8; 32]);
    let message = TestAptosCrypto("bcs".to_string());
    let signature = private_key.sign(&message).unwrap();

    let sk_bytes = bcs::to_bytes(&private_key).unwrap();
    let pk_bytes = bcs::to_bytes(&public_key).unwrap();
    let sig_bytes = bcs::to_bytes(&signature).unwrap();

    // BCS length = ULEB128 length prefix + raw material (1-byte prefix for 32, 2-byte for 1312/2420). The 2.4 KB wire size of every transaction signature is the headline cost of this scheme.
    assert_eq!(sk_bytes.len(), ML_DSA_44_PRIVATE_KEY_LENGTH + 1);
    assert_eq!(pk_bytes.len(), ML_DSA_44_PUBLIC_KEY_LENGTH + 2);
    assert_eq!(sig_bytes.len(), ML_DSA_44_SIGNATURE_LENGTH + 2);

    assert_eq!(
        bcs::from_bytes::<MlDsa44PrivateKey>(&sk_bytes).unwrap(),
        private_key
    );
    assert_eq!(
        bcs::from_bytes::<MlDsa44PublicKey>(&pk_bytes).unwrap(),
        public_key
    );
    assert_eq!(
        bcs::from_bytes::<MlDsa44Signature>(&sig_bytes).unwrap(),
        signature
    );
}

#[test]
fn test_encoded_string_roundtrip() {
    let (private_key, public_key) = keypair_from_seed([7u8; 32]);

    let sk_str = private_key.to_encoded_string().unwrap();
    assert_eq!(
        MlDsa44PrivateKey::from_encoded_string(&sk_str).unwrap(),
        private_key
    );

    let pk_str = public_key.to_encoded_string().unwrap();
    assert_eq!(
        MlDsa44PublicKey::from_encoded_string(&pk_str).unwrap(),
        public_key
    );

    // AIP-80 string carries the scheme prefix and round-trips as well.
    let aip80 = private_key.to_aip_80_string().unwrap();
    assert!(aip80.starts_with("ml-dsa-44-priv-"));
    assert_eq!(
        MlDsa44PrivateKey::from_encoded_string(&aip80).unwrap(),
        private_key
    );
}

#[test]
fn test_wrong_length_rejection() {
    for len in [
        0,
        ML_DSA_44_PRIVATE_KEY_LENGTH - 1,
        ML_DSA_44_PRIVATE_KEY_LENGTH + 1,
        4096,
    ] {
        let bytes = vec![1u8; len];
        assert_eq!(
            MlDsa44PrivateKey::try_from(bytes.as_slice()).unwrap_err(),
            CryptoMaterialError::WrongLengthError
        );
    }
    for len in [
        0,
        ML_DSA_44_PUBLIC_KEY_LENGTH - 1,
        ML_DSA_44_PUBLIC_KEY_LENGTH + 1,
        4096,
    ] {
        let bytes = vec![1u8; len];
        assert_eq!(
            MlDsa44PublicKey::try_from(bytes.as_slice()).unwrap_err(),
            CryptoMaterialError::WrongLengthError
        );
    }
    for len in [
        0,
        ML_DSA_44_SIGNATURE_LENGTH - 1,
        ML_DSA_44_SIGNATURE_LENGTH + 1,
        4096,
    ] {
        let bytes = vec![1u8; len];
        assert_eq!(
            MlDsa44Signature::try_from(bytes.as_slice()).unwrap_err(),
            CryptoMaterialError::WrongLengthError
        );
    }
}

/// Flipping any byte of a valid signature must never yield a signature that still verifies: it must be rejected either at decoding (structural/canonicity checks) or at verification.
#[test]
fn test_corrupted_signature_rejected() {
    let (private_key, public_key) = keypair_from_seed([8u8; 32]);
    let message = TestAptosCrypto("corruption".to_string());
    let signature = private_key.sign(&message).unwrap();
    let good_bytes = signature.to_bytes();

    // Head (c_tilde region), middle (z region), and tail (hint region — the part whose
    // non-canonical encodings caused GHSA-5x2r-hc65-25f9 in the underlying crate).
    for idx in [0, good_bytes.len() / 2, good_bytes.len() - 1] {
        let mut bad_bytes = good_bytes;
        bad_bytes[idx] ^= 0x01;
        let still_valid = match MlDsa44Signature::try_from(bad_bytes.as_ref()) {
            Ok(bad_sig) => bad_sig.verify(&message, &public_key).is_ok(),
            Err(_) => false,
        };
        assert!(!still_valid, "corrupted byte {} still verified", idx);
    }
}

/// Our length constants must match the sizes the ml-dsa dependency actually encodes to.
#[test]
fn test_constants_match_dependency() {
    assert_eq!(
        ::ml_dsa::EncodedVerifyingKey::<::ml_dsa::MlDsa44>::default().len(),
        ML_DSA_44_PUBLIC_KEY_LENGTH
    );
    assert_eq!(
        ::ml_dsa::EncodedSignature::<::ml_dsa::MlDsa44>::default().len(),
        ML_DSA_44_SIGNATURE_LENGTH
    );
    assert_eq!(
        ::ml_dsa::Seed::default().len(),
        ML_DSA_44_PRIVATE_KEY_LENGTH
    );
}

#[test]
fn test_batch_verify() {
    let message = TestAptosCrypto("batch".to_string());
    let mut keys_and_signatures = vec![];
    for i in 10u8..13u8 {
        let (private_key, public_key) = keypair_from_seed([i; 32]);
        let signature = private_key.sign(&message).unwrap();
        keys_and_signatures.push((public_key, signature));
    }
    assert!(
        MlDsa44Signature::batch_verify(&message, keys_and_signatures.clone()).is_ok()
    );

    // Swapping one signature for another key's must fail the batch.
    let (sig_a, sig_b) = (
        keys_and_signatures[0].1.clone(),
        keys_and_signatures[1].1.clone(),
    );
    keys_and_signatures[0].1 = sig_b;
    keys_and_signatures[1].1 = sig_a;
    assert!(MlDsa44Signature::batch_verify(&message, keys_and_signatures).is_err());
}

#[test]
fn test_genesis_and_dummy_are_wellformed() {
    let genesis_key = MlDsa44PrivateKey::genesis();
    let mut expected_seed = [0u8; ML_DSA_44_PRIVATE_KEY_LENGTH];
    expected_seed[ML_DSA_44_PRIVATE_KEY_LENGTH - 1] = 1;
    assert_eq!(genesis_key.to_bytes(), expected_seed);

    let dummy = MlDsa44Signature::dummy_signature();
    // A dummy signature is decodable and canonical, even though it verifies against nothing
    // in particular.
    assert!(MlDsa44Signature::try_from(dummy.to_bytes().as_ref()).is_ok());
}

// Proptest cases are capped: unlike the ed25519 tests (default 256 cases), each ML-DSA case runs a full lattice keygen + sign + verify, which is slow in unoptimized test builds.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(20))]

    #[test]
    fn test_keys_custom_serialization(
        keypair in uniform_keypair_strategy::<MlDsa44PrivateKey, MlDsa44PublicKey>()
    ) {
        let sk_bytes = keypair.private_key.to_bytes();
        let sk = MlDsa44PrivateKey::try_from(&sk_bytes[..]).unwrap();
        prop_assert_eq!(sk, keypair.private_key);

        let pk_bytes = keypair.public_key.to_bytes();
        let pk = MlDsa44PublicKey::try_from(&pk_bytes[..]).unwrap();
        prop_assert_eq!(&pk, &keypair.public_key);
        // BCS of a deserialized key equals BCS of the original.
        prop_assert_eq!(
            bcs::to_bytes(&pk).unwrap(),
            bcs::to_bytes(&keypair.public_key).unwrap()
        );
    }

    #[test]
    fn test_signature_verification_from_struct(
        message in random_serializable_struct(),
        keypair in uniform_keypair_strategy::<MlDsa44PrivateKey, MlDsa44PublicKey>()
    ) {
        let signature = keypair.private_key.sign(&message).unwrap();
        prop_assert!(signature.verify(&message, &keypair.public_key).is_ok());

        // The serialized signature round-trips and still verifies.
        let sig = MlDsa44Signature::try_from(signature.to_bytes().as_ref()).unwrap();
        prop_assert!(sig.verify(&message, &keypair.public_key).is_ok());
    }

    #[test]
    fn test_signature_verification_from_arbitrary(
        message in proptest::collection::vec(any::<u8>(), 1..512),
        keypair in uniform_keypair_strategy::<MlDsa44PrivateKey, MlDsa44PublicKey>()
    ) {
        let signature = keypair.private_key.sign_arbitrary_message(&message);
        prop_assert!(signature.verify_arbitrary_msg(&message, &keypair.public_key).is_ok());
    }

    /// The FIPS 204 public key encoding is bijective: every 1312-byte string must decode successfully and re-encode to itself. 
    // This pins down the reason MlDsa44PublicKey deserialization performs a length check only.
    #[test]
    fn test_random_pk_bytes_decode_bijectively(
        bytes in proptest::collection::vec(any::<u8>(), ML_DSA_44_PUBLIC_KEY_LENGTH..=ML_DSA_44_PUBLIC_KEY_LENGTH)
    ) {
        let pk = MlDsa44PublicKey::try_from(bytes.as_slice()).unwrap();
        let reencoded = pk.to_bytes();
        prop_assert_eq!(&reencoded[..], bytes.as_slice());
    }

    /// Random signature-length byte strings must never panic: they either decode (and then re-encode canonically) or are cleanly rejected.
    #[test]
    fn test_random_sig_bytes_no_panic(
        bytes in proptest::collection::vec(any::<u8>(), ML_DSA_44_SIGNATURE_LENGTH..=ML_DSA_44_SIGNATURE_LENGTH)
    ) {
        if let Ok(sig) = MlDsa44Signature::try_from(bytes.as_slice()) {
            let reencoded = sig.to_bytes();
            prop_assert_eq!(&reencoded[..], bytes.as_slice());
        }
    }
}
