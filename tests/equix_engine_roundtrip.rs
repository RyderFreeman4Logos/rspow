#![cfg(feature = "equix")]

use rspow::equix::{EquixEngineBuilder, ProofBundle, ProofBundleLimits};
use rspow::pow::{PowBundle, PowEngine};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

#[test]
fn engine_solve_serialize_deserialize_verify_roundtrip() {
    let progress = Arc::new(AtomicU64::new(0));
    let mut engine = EquixEngineBuilder::default()
        .bits(1_u32)
        .threads(1_usize)
        .required_proofs(2_usize)
        .progress(progress)
        .build_validated()
        .expect("valid config");

    let master_challenge = [0xABu8; 32];
    let bundle = engine
        .solve_bundle(master_challenge)
        .expect("solve should succeed");

    assert_eq!(bundle.proofs().len(), 2, "should have exactly 2 proofs");

    // Serialize with postcard.
    let bytes = postcard::to_allocvec(&bundle).expect("postcard serialize");
    // Stored by rspow a83039c with Equi-X 0.5.2 and the same single-worker input.
    let persisted = include_bytes!("fixtures/equix-0.5.2-two.postcard");
    assert_eq!(bytes.as_slice(), persisted);

    // Deserialize with bounded limits.
    let limits = ProofBundleLimits::default();
    let recovered =
        ProofBundle::deserialize_bounded(&persisted[..], &limits).expect("bounded deser");

    assert_eq!(
        bundle, recovered,
        "round-tripped bundle must equal original"
    );

    // Verify the recovered bundle passes strict verification.
    recovered
        .verify_strict(1, 2)
        .expect("recovered bundle should verify");

    engine.set_required_proofs(7).expect("valid target");
    let resumed = engine.resume(recovered).expect("resume persisted proofs");
    resumed.verify_strict(1, 7).expect("verify resumed bundle");
    assert!(resumed.proofs().starts_with(bundle.proofs()));
    assert_eq!(
        resumed,
        engine.solve_bundle(master_challenge).expect("fresh solve")
    );
}
