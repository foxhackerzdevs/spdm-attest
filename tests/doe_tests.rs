use spdm_attest::doe::{
    build_get_measurements_doe_request, build_get_version_doe_request, DoeError, DoeFrame,
    DoeTransport, MockDoeTransport, DOE_DATA_OBJECT_TYPE_SECURED_SPDM, DOE_DATA_OBJECT_TYPE_SPDM,
    PCI_SIG_VENDOR_ID,
};
use spdm_attest::protocol::{SpdmHeader, CODE_VERSION};
use spdm_attest::{verify_attestation, AttestationOptions};

#[test]
fn test_doe_frame_encode_decode_roundtrip_with_padding() {
    let payload = vec![0x12, 0x60, 0x04, 0x01, 0xAA]; // 5 bytes -> padded to 8 bytes (2 DWs)
    let frame = DoeFrame::encode_spdm(&payload);

    assert_eq!(frame.len(), 8 + 8);
    assert_eq!(u16::from_le_bytes([frame[0], frame[1]]), PCI_SIG_VENDOR_ID);
    assert_eq!(frame[2], DOE_DATA_OBJECT_TYPE_SPDM);

    let decoded = DoeFrame::decode_spdm(&frame).expect("decode_spdm");
    assert_eq!(&decoded[..payload.len()], payload.as_slice());
}

#[test]
fn test_doe_invalid_vendor_and_type_rejected() {
    let mut frame = DoeFrame::encode_spdm(&[0x10, 0x84, 0x00, 0x00]);
    // Corrupt Vendor ID
    frame[0] = 0xFF;
    assert!(matches!(
        DoeFrame::decode_spdm(&frame),
        Err(DoeError::InvalidVendorId(_))
    ));

    // Restore Vendor ID, set Secured SPDM type and call decode_spdm (expects 0x01 only)
    frame = DoeFrame::encode(DOE_DATA_OBJECT_TYPE_SECURED_SPDM, &[0x10, 0x84, 0x00, 0x00]);
    assert!(matches!(
        DoeFrame::decode_spdm(&frame),
        Err(DoeError::UnsupportedDataObjectType(
            DOE_DATA_OBJECT_TYPE_SECURED_SPDM
        ))
    ));
}

#[test]
fn test_mock_doe_transport_end_to_end_attestation() {
    let mut transport = MockDoeTransport::new("NVIDIA-H100-SXM5-CC");

    // 1. GET_VERSION over DOE
    let ver_req = build_get_version_doe_request();
    let ver_resp_frame = transport.exchange(&ver_req).expect("GET_VERSION");
    let ver_spdm = DoeFrame::decode_spdm(&ver_resp_frame).expect("decode VERSION");
    let ver_hdr = SpdmHeader::parse(ver_spdm).expect("parse header");
    assert_eq!(ver_hdr.code, CODE_VERSION);

    // 2. GET_MEASUREMENTS with fresh nonce over DOE
    let nonce = [0x42u8; 32];
    let meas_req = build_get_measurements_doe_request(nonce);
    let meas_resp_frame = transport.exchange(&meas_req).expect("GET_MEASUREMENTS");
    let quote_bytes = DoeFrame::decode_spdm(&meas_resp_frame).expect("decode MEASUREMENTS");

    // 3. Verify the DOE-delivered quote against cert chain, root CA, nonce, and golden manifest
    let bundle = transport.last_bundle.as_ref().expect("bundle captured");
    let options = AttestationOptions {
        expected_nonce: Some(nonce),
        golden_manifest: Some(bundle.golden_manifest.clone()),
    };

    let report = verify_attestation(
        quote_bytes,
        bundle.cert_chain_pem.as_bytes(),
        bundle.root_ca_pem.as_bytes(),
        &options,
    )
    .expect("attestation must succeed");

    assert!(report.success);
    assert!(report.nonce_verified);
    assert!(report.signature_verified);
    assert!(report.cert_chain_verified);
}
