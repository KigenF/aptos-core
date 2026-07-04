// Copyright © Aptos Foundation
// SPDX-License-Identifier: Apache-2.0

//! NIST ACVP known-answer tests for ML-DSA-44 (FIPS 204).
//!
//! The fixture `test_vectors/ml_dsa_44_acvp.json` is a subset of the official NIST ACVP-Server vectors, `ML-DSA-{keyGen,sigGen,sigVer}-FIPS204` `internalProjection.json` (<https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files>), parameter set ML-DSA-44, extracted 2026-07-04. 
//! 
//! Selection rules:
//!
//! - `key_gen`: the first 5 AFT cases (seed ξ → expected pk and expanded sk);
//! - `sig_gen`: from the deterministic / external-interface / pure (no pre-hash) / no-external-μ / no-corner-case group — empty-context cases first, then lowest tcIds, 5 total;
//! - `sig_ver`: from the external / pure group — all passing cases, one failing case per distinct failure reason, and every empty-context case.
//!
//! Coverage note: ACVP sigGen vectors carry the *expanded* 2560-byte private key, while the wrapper types (by design) only construct keys from 32-byte seeds. 
//! sigGen is therefore exercised against the `ml-dsa` dependency via `ExpandedSigningKey::from_expanded`, pinning down the exact signing mode this module uses (deterministic, external interface, pure).
//! The wrapper's own paths are covered end-to-end by keyGen (seed → pk, plus expanded-sk equality) and by the empty-context sigGen/sigVer cases, which additionally run through `MlDsa44PublicKey` / `MlDsa44Signature`.

use crate::{
    ml_dsa::{MlDsa44PrivateKey, MlDsa44PublicKey, MlDsa44Signature},
    traits::*,
};
use ::ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa44,
    Signature as MlDsaSignature, VerifyingKey as MlDsaVerifyingKey,
};
use core::convert::TryFrom;
use serde::Deserialize;

#[derive(Deserialize)]
struct KatFile {
    #[serde(rename = "source")]
    _source: String,
    key_gen: Vec<KeyGenTc>,
    sig_gen: Vec<SigGenTc>,
    sig_ver: Vec<SigVerTc>,
}

#[derive(Deserialize)]
struct KeyGenTc {
    tc_id: u32,
    seed: String,
    pk: String,
    sk: String,
}

#[derive(Deserialize)]
struct SigGenTc {
    tc_id: u32,
    sk: String,
    pk: String,
    message: String,
    context: String,
    signature: String,
}

#[derive(Deserialize)]
struct SigVerTc {
    tc_id: u32,
    pk: String,
    message: String,
    context: String,
    signature: String,
    passed: bool,
    reason: String,
}

fn load_kat() -> KatFile {
    serde_json::from_str(include_str!("../../test_vectors/ml_dsa_44_acvp.json"))
        .expect("KAT fixture must parse")
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("KAT fixture hex must decode")
}

/// KeyGen KATs, entirely through the wrapper: the ACVP seed must expand to the expected public key (and the expected expanded private key) via `MlDsa44PrivateKey::try_from`.
#[test]
fn test_acvp_key_gen() {
    let kat = load_kat();
    assert!(!kat.key_gen.is_empty());
    for tc in &kat.key_gen {
        let private_key = MlDsa44PrivateKey::try_from(unhex(&tc.seed).as_slice()).unwrap();
        let public_key = MlDsa44PublicKey::from(&private_key);
        assert_eq!(
            public_key.to_bytes().to_vec(),
            unhex(&tc.pk),
            "keyGen tcId {}: public key mismatch",
            tc.tc_id
        );
        assert_eq!(
            private_key.0.expanded_key().to_expanded().to_vec(),
            unhex(&tc.sk),
            "keyGen tcId {}: expanded private key mismatch",
            tc.tc_id
        );
    }
}

/// SigGen KATs: deterministic signing over the expanded ACVP private key must reproduce the expected signature byte-for-byte. For the empty-context case the NIST-produced signature is additionally pushed through the wrapper's deserialization + verification path.
#[test]
fn test_acvp_sig_gen() {
    let kat = load_kat();
    assert!(!kat.sig_gen.is_empty());
    let mut wrapper_checked = 0;
    for tc in &kat.sig_gen {
        let sk_bytes = unhex(&tc.sk);
        let message = unhex(&tc.message);
        let context = unhex(&tc.context);
        let expected_sig = unhex(&tc.signature);

        let enc = ExpandedSigningKeyBytes::<MlDsa44>::try_from(sk_bytes.as_slice()).unwrap();
        let expanded = ExpandedSigningKey::<MlDsa44>::from_expanded(&enc);
        let sig = expanded.sign_deterministic(&message, &context).unwrap();
        assert_eq!(
            sig.encode().to_vec(),
            expected_sig,
            "sigGen tcId {}: signature mismatch",
            tc.tc_id
        );

        if context.is_empty() {
            // This is exactly the mode the wrapper signs in, so the NIST signature must deserialize canonically and verify through the wrapper types.
            let public_key = MlDsa44PublicKey::try_from(unhex(&tc.pk).as_slice()).unwrap();
            let wrapper_sig = MlDsa44Signature::try_from(expected_sig.as_slice()).unwrap();
            assert!(
                wrapper_sig
                    .verify_arbitrary_msg(&message, &public_key)
                    .is_ok(),
                "sigGen tcId {}: wrapper verification failed",
                tc.tc_id
            );
            wrapper_checked += 1;
        }
    }
    assert!(wrapper_checked > 0, "no empty-context sigGen case exercised the wrapper");
}

/// SigVer KATs: the verifier must accept exactly the cases NIST marks as passing, including rejecting signatures with modified commitment/z/hint components. 
// Empty-context cases are additionally checked through the wrapper types.
#[test]
fn test_acvp_sig_ver() {
    let kat = load_kat();
    assert!(kat.sig_ver.iter().any(|t| t.passed));
    assert!(kat.sig_ver.iter().any(|t| !t.passed));
    for tc in &kat.sig_ver {
        let pk_bytes = unhex(&tc.pk);
        let message = unhex(&tc.message);
        let context = unhex(&tc.context);
        let sig_bytes = unhex(&tc.signature);

        let enc_pk = EncodedVerifyingKey::<MlDsa44>::try_from(pk_bytes.as_slice()).unwrap();
        let verifying_key = MlDsaVerifyingKey::<MlDsa44>::decode(&enc_pk);
        // A signature that fails to decode (e.g. out-of-bound z) counts as failed verification.
        let verified = EncodedSignature::<MlDsa44>::try_from(sig_bytes.as_slice())
            .ok()
            .and_then(|enc| MlDsaSignature::decode(&enc))
            .is_some_and(|sig| verifying_key.verify_with_context(&message, &context, &sig));
        assert_eq!(
            verified, tc.passed,
            "sigVer tcId {} ({}): expected passed={}",
            tc.tc_id, tc.reason, tc.passed
        );

        if context.is_empty() {
            let wrapper_verified = MlDsa44PublicKey::try_from(pk_bytes.as_slice())
                .is_ok_and(|public_key| {
                    MlDsa44Signature::try_from(sig_bytes.as_slice()).is_ok_and(|sig| {
                        sig.verify_arbitrary_msg(&message, &public_key).is_ok()
                    })
                });
            assert_eq!(
                wrapper_verified, tc.passed,
                "sigVer tcId {} ({}): wrapper disagreed",
                tc.tc_id, tc.reason
            );
        }
    }
}
