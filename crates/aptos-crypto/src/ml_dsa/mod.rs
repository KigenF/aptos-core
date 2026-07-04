// Copyright © Aptos Foundation
// SPDX-License-Identifier: Apache-2.0

//! This module provides an API for the ML-DSA-44 post-quantum signature scheme, the module-lattice-based digital signature standard defined in [FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) (based on CRYSTALS-Dilithium).
//!
//! ML-DSA-44 targets NIST security category 2, matching the ~128-bit classical security level of the chain's existing Ed25519 accounts while additionally resisting quantum attackers. 
// It is prototyped here as the first step of a post-quantum migration of account signatures.
//!
//! Two properties of this implementation are deliberate choices:
//!
//! * **Private keys serialize as the 32-byte seed ξ** (FIPS 204 §3.6.3 sanctions seed-only storage), not the 2560-byte expanded key. 
//! This matches the Ed25519 convention in this crate, keeps BCS/AIP-80 material small, and makes key comparison trivial. 
//! The expanded form is derived once at deserialization time and cached in memory, because ML-DSA key expansion is a full `KeyGen` (unlike Ed25519's single hash).
//! * **Signing uses the deterministic variant with an empty context string** (a FIPS 204-approved option), matching the deterministic-signing posture of every other scheme in this crate and the RNG-less [`crate::traits::SigningKey::sign`] API. 
//! The hedged variant — preferable where fault/side-channel attacks are in scope — would require an RNG-taking signing API; see the ML-DSA integration notes in the repository's `ANSWERS.md`.
//!
//! Signature deserialization rejects non-canonical encodings (decode → re-encode equality), so at most one byte representation of any signature is accepted.
//!
//! # Examples
//!
//! ```
//! use aptos_crypto_derive::{CryptoHasher, BCSCryptoHash};
//! use aptos_crypto::{
//!     ml_dsa::*,
//!     traits::{Signature, SigningKey, Uniform},
//!     test_utils::KeyPair
//! };
//! use rand_core::OsRng;
//! use serde::{Serialize, Deserialize};
//!
//! #[derive(Serialize, Deserialize, CryptoHasher, BCSCryptoHash)]
//! pub struct TestCryptoDocTest(String);
//! let message = TestCryptoDocTest("Test message".to_string());
//!
//! let mut rng = OsRng;
//! let kp = KeyPair::<MlDsa44PrivateKey, MlDsa44PublicKey>::generate(&mut rng);
//!
//! let signature = kp.private_key.sign(&message).unwrap();
//! assert!(signature.verify(&message, &kp.public_key).is_ok());
//! ```

/// The length of a serialized MlDsa44PrivateKey: the 32-byte seed ξ of FIPS 204 Algorithm 6.
/// Note that the *expanded* FIPS 204 private key is 2560 bytes; this crate serializes the seed.
pub const ML_DSA_44_PRIVATE_KEY_LENGTH: usize = 32;
/// The length of a serialized MlDsa44PublicKey (FIPS 204 Table 2).
pub const ML_DSA_44_PUBLIC_KEY_LENGTH: usize = 1312;
/// The length of a serialized MlDsa44Signature (FIPS 204 Table 2).
pub const ML_DSA_44_SIGNATURE_LENGTH: usize = 2420;

pub mod ml_dsa_keys;
pub mod ml_dsa_sigs;

#[cfg(any(test, feature = "fuzzing"))]
pub use ml_dsa_keys::keypair_strategy;
pub use ml_dsa_keys::{MlDsa44PrivateKey, MlDsa44PublicKey};
pub use ml_dsa_sigs::MlDsa44Signature;
