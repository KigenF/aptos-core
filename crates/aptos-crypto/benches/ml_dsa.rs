// Copyright © Aptos Foundation
// SPDX-License-Identifier: Apache-2.0

#[macro_use]
extern crate criterion;

use aptos_crypto::{
    ml_dsa::{MlDsa44PrivateKey, MlDsa44PublicKey, MlDsa44Signature},
    traits::{Signature, SigningKey, Uniform},
    PrivateKey,
};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use criterion::{measurement::Measurement, BenchmarkGroup, Criterion, Throughput};
use rand::{distributions, prelude::ThreadRng, thread_rng, Rng};
use serde::{Deserialize, Serialize};
use std::convert::TryFrom;

#[derive(Debug, CryptoHasher, BCSCryptoHash, Serialize, Deserialize)]
pub struct TestAptosCrypto(pub String);

fn random_message(rng: &mut ThreadRng) -> TestAptosCrypto {
    TestAptosCrypto(
        rng.sample_iter(&distributions::Alphanumeric)
            .take(256)
            .collect::<String>(),
    )
}

fn benchmark_groups(c: &mut Criterion) {
    let mut group = c.benchmark_group("ml_dsa_44");

    // 100 samples instead of ed25519's 1000: ML-DSA signing runs a variable-iteration rejection-sampling loop and every operation is far heavier than its ed25519 counterpart.
    group.sample_size(100);

    keygen(&mut group);
    sign_struct(&mut group);
    sig_verify_struct(&mut group);
    sig_verify_zero_bytes(&mut group);
    pk_deserialize(&mut group);
    sig_deserialize(&mut group);

    group.finish();
}

/// Benchmarks seed → expanded key generation (FIPS 204 `KeyGen_internal`). 
// This is also the cost a verifier-side cache miss pays when a private key is deserialized from its seed.
fn keygen<M: Measurement>(g: &mut BenchmarkGroup<M>) {
    let mut csprng: ThreadRng = thread_rng();

    g.throughput(Throughput::Elements(1));
    g.bench_function("keygen", move |b| {
        b.iter(|| MlDsa44PrivateKey::generate(&mut csprng))
    });
}

fn sign_struct<M: Measurement>(g: &mut BenchmarkGroup<M>) {
    let mut csprng: ThreadRng = thread_rng();

    let priv_key = MlDsa44PrivateKey::generate(&mut csprng);

    g.throughput(Throughput::Elements(1));
    g.bench_function("sign_struct", move |b| {
        b.iter_with_setup(
            || random_message(&mut csprng),
            |msg| priv_key.sign(&msg).unwrap(),
        )
    });
}

fn sig_verify_struct<M: Measurement>(g: &mut BenchmarkGroup<M>) {
    let mut csprng: ThreadRng = thread_rng();

    let priv_key = MlDsa44PrivateKey::generate(&mut csprng);
    let pub_key: MlDsa44PublicKey = (&priv_key).into();

    g.throughput(Throughput::Elements(1));
    g.bench_function("sig_verify_struct", move |b| {
        b.iter_with_setup(
            || {
                let msg = random_message(&mut csprng);
                let sig = priv_key.sign(&msg).unwrap();
                (sig, msg)
            },
            |(sig, msg)| sig.verify(&msg, &pub_key),
        )
    });
}

/// Benchmarks the time to verify a signature on an empty message. (Used for gas estimation.)
fn sig_verify_zero_bytes<M: Measurement>(g: &mut BenchmarkGroup<M>) {
    let mut csprng: ThreadRng = thread_rng();

    let priv_key = MlDsa44PrivateKey::generate(&mut csprng);
    let pub_key: MlDsa44PublicKey = (&priv_key).into();

    g.throughput(Throughput::Elements(1));
    g.bench_function("sig_verify_zero_bytes", move |b| {
        b.iter_with_setup(
            || {
                // Just want to ensure a different signature each time, so signing a random message each time
                let msg = random_message(&mut csprng);
                priv_key.sign(&msg).unwrap()
            },
            |sig| sig.verify_arbitrary_msg(b"", &pub_key),
        )
    });
}

/// Benchmarks the time to deserialize an ML-DSA-44 public key from a sequence of bytes.
/// Unlike ed25519 this includes re-expanding the public matrix A_hat (NTT domain), which the ml-dsa crate precomputes at decode time — the number that matters for per-transaction gas.
fn pk_deserialize<M: Measurement>(g: &mut BenchmarkGroup<M>) {
    let mut csprng = thread_rng();

    g.throughput(Throughput::Elements(1_u64));
    g.bench_function("pk_deserialize", move |b| {
        b.iter_with_setup(
            || {
                MlDsa44PrivateKey::generate(&mut csprng)
                    .public_key()
                    .to_bytes()
            },
            |pk_bytes| MlDsa44PublicKey::try_from(&pk_bytes[..]),
        )
    });
}

/// Benchmarks the time to deserialize an ML-DSA-44 signature from a sequence of bytes.
/// This includes the decode → re-encode canonicity check, i.e. the malleability defense is priced in.
fn sig_deserialize<M: Measurement>(g: &mut BenchmarkGroup<M>) {
    let mut csprng = thread_rng();

    g.throughput(Throughput::Elements(1_u64));
    g.bench_function("sig_deserialize", move |b| {
        b.iter_with_setup(
            || {
                MlDsa44PrivateKey::generate(&mut csprng)
                    .sign(&TestAptosCrypto("Hello Aptos!".to_string()))
                    .unwrap()
                    .to_bytes()
            },
            |sig_bytes| MlDsa44Signature::try_from(&sig_bytes[..]),
        )
    });
}

criterion_group!(ml_dsa_benches, benchmark_groups);
criterion_main!(ml_dsa_benches);
