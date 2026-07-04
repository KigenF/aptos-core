// Copyright © Aptos Foundation
// SPDX-License-Identifier: Apache-2.0

//! This file implements traits for ML-DSA-44 private keys and public keys.

use crate::{
    ml_dsa::{ML_DSA_44_PRIVATE_KEY_LENGTH, ML_DSA_44_PUBLIC_KEY_LENGTH},
    traits::*,
};
use aptos_crypto_derive::{DeserializeKey, SerializeKey, SilentDebug, SilentDisplay};
use core::convert::TryFrom;
// The external `ml-dsa` crate types are aliased to avoid clashing with this crate's `SigningKey`/`VerifyingKey` traits. 
// Note: `ml-dsa` implements the `signature 3.x` trait crate while this workspace pins `signature 2.x` elsewhere — only inherent methods of the `ml-dsa` types are used here, never its `signature` traits.
use ::ml_dsa::{
    EncodedVerifyingKey, MlDsa44, Seed, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use std::fmt;

/// An ML-DSA-44 private key
#[derive(DeserializeKey, SerializeKey, SilentDebug, SilentDisplay)]
pub struct MlDsa44PrivateKey(pub(crate) MlDsaSigningKey<MlDsa44>);

#[cfg(feature = "assert-private-keys-not-cloneable")]
static_assertions::assert_not_impl_any!(MlDsa44PrivateKey: Clone);

#[cfg(any(test, feature = "cloneable-private-keys"))]
impl Clone for MlDsa44PrivateKey {
    fn clone(&self) -> Self {
        let serialized: &[u8] = &(self.to_bytes());
        MlDsa44PrivateKey::try_from(serialized).unwrap()
    }
}

/// An ML-DSA-44 public key
#[derive(DeserializeKey, Clone, SerializeKey)]
pub struct MlDsa44PublicKey(pub(crate) MlDsaVerifyingKey<MlDsa44>);

impl MlDsa44PrivateKey {
    /// The length of a serialized MlDsa44PrivateKey (the 32-byte seed ξ).
    pub const LENGTH: usize = ML_DSA_44_PRIVATE_KEY_LENGTH;

    /// Serialize an MlDsa44PrivateKey as its 32-byte seed ξ, the FIPS 204 §3.6.3-sanctioned compact representation (the expanded private key is 2560 bytes and is re-derived deterministically from the seed).
    pub fn to_bytes(&self) -> [u8; ML_DSA_44_PRIVATE_KEY_LENGTH] {
        let mut bytes = [0u8; ML_DSA_44_PRIVATE_KEY_LENGTH];
        bytes.copy_from_slice(self.0.as_seed().as_slice());
        bytes
    }

    /// Deserialize an MlDsa44PrivateKey from its seed, without any validation checks apart from expected seed size. 
    // Key expansion (FIPS 204 Algorithm 6, `ML-DSA.KeyGen_internal`) happens  here, once, so that subsequent signing does not pay for it.
    fn from_bytes_unchecked(
        bytes: &[u8],
    ) -> std::result::Result<MlDsa44PrivateKey, CryptoMaterialError> {
        let seed =
            Seed::try_from(bytes).map_err(|_| CryptoMaterialError::WrongLengthError)?;
        Ok(MlDsa44PrivateKey(MlDsaSigningKey::from_seed(&seed)))
    }
}

impl MlDsa44PublicKey {
    /// The length of a serialized MlDsa44PublicKey.
    pub const LENGTH: usize = ML_DSA_44_PUBLIC_KEY_LENGTH;

    /// Serialize an MlDsa44PublicKey (FIPS 204 Algorithm 22, `pkEncode`).
    pub fn to_bytes(&self) -> [u8; ML_DSA_44_PUBLIC_KEY_LENGTH] {
        let mut bytes = [0u8; ML_DSA_44_PUBLIC_KEY_LENGTH];
        bytes.copy_from_slice(self.0.encode().as_slice());
        bytes
    }

    /// Deserialize an MlDsa44PublicKey, checking expected key size only. 
    // The FIPS 204 public key encoding is bijective — every 1312-byte string decodes to a valid key — so unlike Ed25519 (small-subgroup points) there is no additional validity or canonicity check to perform.
    pub(crate) fn from_bytes_unchecked(
        bytes: &[u8],
    ) -> std::result::Result<MlDsa44PublicKey, CryptoMaterialError> {
        let enc = EncodedVerifyingKey::<MlDsa44>::try_from(bytes)
            .map_err(|_| CryptoMaterialError::WrongLengthError)?;
        Ok(MlDsa44PublicKey(MlDsaVerifyingKey::decode(&enc)))
    }
}

///////////////////////
// PrivateKey Traits //
///////////////////////

impl PrivateKey for MlDsa44PrivateKey {
    type PublicKeyMaterial = MlDsa44PublicKey;
}

impl Uniform for MlDsa44PrivateKey {
    fn generate<R>(rng: &mut R) -> Self
    where
        R: ::rand::RngCore + ::rand::CryptoRng,
    {
        // Draw the 32-byte seed from the caller's RNG and expand it ourselves. 
        // This keeps this crate on its own rand/rand_core versions: the `ml-dsa` crate's RNG-taking APIs are bound to rand_core 0.10, which is a different major than the workspace pins.
        let mut seed = [0u8; ML_DSA_44_PRIVATE_KEY_LENGTH];
        rng.fill_bytes(&mut seed);
        MlDsa44PrivateKey(MlDsaSigningKey::from_seed(&Seed::from(seed)))
    }
}

impl PartialEq<Self> for MlDsa44PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for MlDsa44PrivateKey {}

impl TryFrom<&[u8]> for MlDsa44PrivateKey {
    type Error = CryptoMaterialError;

    /// Deserialize an MlDsa44PrivateKey from its 32-byte seed. Every 32-byte string is a valid seed, so correct length is the only requirement.
    fn try_from(bytes: &[u8]) -> std::result::Result<MlDsa44PrivateKey, CryptoMaterialError> {
        MlDsa44PrivateKey::from_bytes_unchecked(bytes)
    }
}

impl Length for MlDsa44PrivateKey {
    fn length(&self) -> usize {
        Self::LENGTH
    }
}

impl ValidCryptoMaterial for MlDsa44PrivateKey {
    const AIP_80_PREFIX: &'static str = "ml-dsa-44-priv-";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }
}

impl Genesis for MlDsa44PrivateKey {
    fn genesis() -> Self {
        let mut buf = [0u8; ML_DSA_44_PRIVATE_KEY_LENGTH];
        buf[ML_DSA_44_PRIVATE_KEY_LENGTH - 1] = 1;
        Self::try_from(buf.as_ref()).unwrap()
    }
}

//////////////////////
// PublicKey Traits //
//////////////////////

impl From<&MlDsa44PrivateKey> for MlDsa44PublicKey {
    fn from(private_key: &MlDsa44PrivateKey) -> Self {
        // The ml-dsa SigningKey precomputes its VerifyingKey at construction, so this is a copy, not a key derivation.
        let verifying_key: &MlDsaVerifyingKey<MlDsa44> = private_key.0.as_ref();
        MlDsa44PublicKey(verifying_key.clone())
    }
}

impl PublicKey for MlDsa44PublicKey {
    type PrivateKeyMaterial = MlDsa44PrivateKey;
}

impl std::hash::Hash for MlDsa44PublicKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let encoded_pubkey = self.to_bytes();
        state.write(&encoded_pubkey);
    }
}

impl PartialEq for MlDsa44PublicKey {
    fn eq(&self, other: &MlDsa44PublicKey) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for MlDsa44PublicKey {}

impl fmt::Display for MlDsa44PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.to_bytes()))
    }
}

impl fmt::Debug for MlDsa44PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsa44PublicKey({})", self)
    }
}

impl TryFrom<&[u8]> for MlDsa44PublicKey {
    type Error = CryptoMaterialError;

    /// Deserialize an MlDsa44PublicKey. Correct length is the only requirement (see [`MlDsa44PublicKey::from_bytes_unchecked`]).
    fn try_from(bytes: &[u8]) -> std::result::Result<MlDsa44PublicKey, CryptoMaterialError> {
        MlDsa44PublicKey::from_bytes_unchecked(bytes)
    }
}

impl Length for MlDsa44PublicKey {
    fn length(&self) -> usize {
        ML_DSA_44_PUBLIC_KEY_LENGTH
    }
}

impl ValidCryptoMaterial for MlDsa44PublicKey {
    const AIP_80_PREFIX: &'static str = "ml-dsa-44-pub-";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }
}
