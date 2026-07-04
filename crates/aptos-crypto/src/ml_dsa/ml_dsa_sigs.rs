// Copyright © Aptos Foundation
// SPDX-License-Identifier: Apache-2.0

//! This file implements traits for ML-DSA-44 signatures.

use crate::{
    hash::CryptoHash,
    ml_dsa::{MlDsa44PrivateKey, MlDsa44PublicKey, ML_DSA_44_SIGNATURE_LENGTH},
    traits::*,
};
use anyhow::{anyhow, Result};
use aptos_crypto_derive::{DeserializeKey, SerializeKey};
use core::convert::TryFrom;
use ::ml_dsa::{EncodedSignature, MlDsa44, Signature as MlDsaSignature};
use serde::Serialize;
use std::fmt;

/// An ML-DSA-44 signature
#[derive(DeserializeKey, Clone, SerializeKey)]
pub struct MlDsa44Signature(pub(crate) MlDsaSignature<MlDsa44>);

#[cfg(any(test, feature = "fuzzing"))]
impl<'a> arbitrary::Arbitrary<'a> for MlDsa44Signature {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let bytes: [u8; ML_DSA_44_SIGNATURE_LENGTH] = u.arbitrary()?;
        MlDsa44Signature::from_bytes_unchecked(&bytes)
            .map_err(|_| arbitrary::Error::IncorrectFormat)
    }
}

impl MlDsa44Signature {
    /// The length of an MlDsa44Signature.
    pub const LENGTH: usize = ML_DSA_44_SIGNATURE_LENGTH;

    /// Serialize an MlDsa44Signature (FIPS 204 Algorithm 26, `sigEncode`).
    pub fn to_bytes(&self) -> [u8; ML_DSA_44_SIGNATURE_LENGTH] {
        let mut bytes = [0u8; ML_DSA_44_SIGNATURE_LENGTH];
        bytes.copy_from_slice(self.0.encode().as_slice());
        bytes
    }

    /// Deserialize an MlDsa44Signature, checking expected size and FIPS 204 `sigDecode`  well-formedness (z infinity-norm bound, hint weight/ordering), but without the re-encoding canonicity check performed by the `TryFrom<&[u8]>` implementation.
    pub(crate) fn from_bytes_unchecked(
        bytes: &[u8],
    ) -> std::result::Result<MlDsa44Signature, CryptoMaterialError> {
        let enc = EncodedSignature::<MlDsa44>::try_from(bytes)
            .map_err(|_| CryptoMaterialError::WrongLengthError)?;
        match MlDsaSignature::decode(&enc) {
            Some(sig) => Ok(MlDsa44Signature(sig)),
            None => Err(CryptoMaterialError::DeserializationError),
        }
    }

    /// Check that `bytes` is the canonical encoding of the signature it decodes to, by re-encoding and comparing.
    /// ML-DSA is designed to be strongly unforgeable (no signature malleability), but that guarantee only holds if the implementation rejects non-canonical encodings — the `ml-dsa` crate itself accepted malleable hint encodings before 0.1.0-rc.4 (GHSA-5x2r-hc65-25f9). 
    // This check makes the wrapper's guarantee independent of the dependency's decoder: at most one byte representation of any signature is accepted, mirroring the role of `Ed25519Signature::check_s_malleability`.
    pub fn check_canonical_encoding(bytes: &[u8]) -> std::result::Result<(), CryptoMaterialError> {
        MlDsa44Signature::try_from(bytes).map(|_| ())
    }

    /// Return a well-formed signature over an unrelated fixed message (for test only). 
    // Unlike Ed25519, an all-zero byte string is not a decodable ML-DSA signature, so this signs with the [`Genesis`] key instead.
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn dummy_signature() -> Self {
        let key = MlDsa44PrivateKey::genesis();
        SigningKey::sign_arbitrary_message(&key, b"aptos ML-DSA-44 dummy signature")
    }
}

//////////////////////
// Signature Traits //
//////////////////////

impl Signature for MlDsa44Signature {
    type SigningKeyMaterial = MlDsa44PrivateKey;
    type VerifyingKeyMaterial = MlDsa44PublicKey;

    fn verify<T: CryptoHash + Serialize>(
        &self,
        message: &T,
        public_key: &MlDsa44PublicKey,
    ) -> Result<()> {
        Self::verify_arbitrary_msg(self, &signing_message(message)?, public_key)
    }

    /// Checks that `self` is valid for an arbitrary &[u8] `message` using `public_key` (FIPS 204 `ML-DSA.Verify` with an empty context string). 
    // No additional canonicity check is needed here: an in-memory `MlDsa44Signature` is either the output of signing or was deserialized through `TryFrom<&[u8]>`, which already rejects non-canonical encodings.
    fn verify_arbitrary_msg(&self, message: &[u8], public_key: &MlDsa44PublicKey) -> Result<()> {
        if public_key.0.verify_with_context(message, &[], &self.0) {
            Ok(())
        } else {
            Err(anyhow!("ML-DSA-44 signature verification failed"))
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }
}

impl Length for MlDsa44Signature {
    fn length(&self) -> usize {
        ML_DSA_44_SIGNATURE_LENGTH
    }
}

impl ValidCryptoMaterial for MlDsa44Signature {
    const AIP_80_PREFIX: &'static str = "ml-dsa-44-sig-";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }
}

impl std::hash::Hash for MlDsa44Signature {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let encoded_signature = self.to_bytes();
        state.write(&encoded_signature);
    }
}

impl TryFrom<&[u8]> for MlDsa44Signature {
    type Error = CryptoMaterialError;

    /// Deserialize an MlDsa44Signature, rejecting non-canonical encodings (see
    /// [`MlDsa44Signature::check_canonical_encoding`]).
    fn try_from(bytes: &[u8]) -> std::result::Result<MlDsa44Signature, CryptoMaterialError> {
        let sig = MlDsa44Signature::from_bytes_unchecked(bytes)?;
        if sig.to_bytes()[..] != *bytes {
            return Err(CryptoMaterialError::CanonicalRepresentationError);
        }
        Ok(sig)
    }
}

impl PartialEq for MlDsa44Signature {
    fn eq(&self, other: &MlDsa44Signature) -> bool {
        self.to_bytes()[..] == other.to_bytes()[..]
    }
}

impl Eq for MlDsa44Signature {}

impl fmt::Display for MlDsa44Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.to_bytes()))
    }
}

impl fmt::Debug for MlDsa44Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsa44Signature({})", self)
    }
}
