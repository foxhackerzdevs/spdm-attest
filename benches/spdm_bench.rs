use criterion::{black_box, criterion_group, criterion_main, Criterion};
use spdm_attest::mock::generate_mock_bundle;
use spdm_attest::protocol::{MeasurementsResponse, ASYM_ALG_ECDSA_P384};
use spdm_attest::{verify_attestation, AttestationOptions};

fn bench_spdm_wire_parse(c: &mut Criterion) {
    let bundle = generate_mock_bundle("NVIDIA-H100-SXM5").expect("mock bundle");

    c.bench_function("spdm_measurements_parse_4_blocks", |b| {
        b.iter(|| {
            let parsed =
                MeasurementsResponse::parse(black_box(&bundle.quote_bytes), ASYM_ALG_ECDSA_P384)
                    .expect("parse ok");
            black_box(parsed);
        })
    });
}

fn bench_full_attestation_p384(c: &mut Criterion) {
    let bundle = generate_mock_bundle("NVIDIA-H100-SXM5").expect("mock bundle");
    let options = AttestationOptions {
        expected_nonce: Some(bundle.nonce),
        golden_manifest: Some(bundle.golden_manifest),
    };

    c.bench_function("spdm_verify_attestation_p384_chain_and_golden", |b| {
        b.iter(|| {
            let report = verify_attestation(
                black_box(&bundle.quote_bytes),
                black_box(bundle.cert_chain_pem.as_bytes()),
                black_box(bundle.root_ca_pem.as_bytes()),
                black_box(&options),
            )
            .expect("verify ok");
            assert!(report.success);
            black_box(report);
        })
    });
}

criterion_group!(benches, bench_spdm_wire_parse, bench_full_attestation_p384);
criterion_main!(benches);
