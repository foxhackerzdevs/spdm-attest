//! PCIe Data Object Exchange (DOE) transport & wire-framing for SPDM over PCIe.
//!
//! Implements PCI-SIG DOE ECN (8-byte DW0/DW1 header) framing for SPDM (Data Object Type 0x01)
//! and Linux `/dev/doe*` / sysfs mailbox transport, plus an in-memory mock DOE loopback responder.

use crate::mock::{generate_mock_bundle_with_nonce, MockAttestationBundle};
use crate::protocol::{
    SpdmHeader, CODE_GET_MEASUREMENTS, CODE_GET_VERSION, CODE_VERSION, SPDM_VERSION_1_2,
};
use std::path::PathBuf;
use thiserror::Error;

/// PCI-SIG Standard Vendor ID for DOE Data Objects.
pub const PCI_SIG_VENDOR_ID: u16 = 0x0001;

/// DOE Data Object Type: SPDM (DMTF DSP0274).
pub const DOE_DATA_OBJECT_TYPE_SPDM: u8 = 0x01;

/// DOE Data Object Type: Secured SPDM (DMTF DSP0277).
pub const DOE_DATA_OBJECT_TYPE_SECURED_SPDM: u8 = 0x02;

#[derive(Debug, Error)]
pub enum DoeError {
    #[error("DOE frame too short: expected at least {expected} bytes, got {actual}")]
    FrameTooShort { expected: usize, actual: usize },

    #[error("Invalid PCI-SIG DOE Vendor ID: expected 0x0001, got {0:#06x}")]
    InvalidVendorId(u16),

    #[error("Unsupported DOE Data Object Type: {0:#04x}")]
    UnsupportedDataObjectType(u8),

    #[error("DOE length mismatch: declared {declared} bytes, buffer has {actual} bytes")]
    LengthMismatch { declared: usize, actual: usize },

    #[error("PCIe DOE device I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("PCIe DOE device not found: {0}")]
    DeviceNotFound(String),

    #[error(
        "Direct PCIe DOE hardware I/O requires Linux (/dev/doe* or sysfs DOE); use --mock on {0}"
    )]
    UnsupportedPlatform(&'static str),

    #[error("SPDM responder error: {0}")]
    ResponderError(String),
}

/// PCIe DOE Data Object Frame encoder/decoder.
pub struct DoeFrame;

impl DoeFrame {
    pub const HEADER_SIZE: usize = 8;

    /// Encodes an SPDM message into a 4-byte aligned PCIe DOE Data Object frame.
    pub fn encode_spdm(spdm_payload: &[u8]) -> Vec<u8> {
        Self::encode(DOE_DATA_OBJECT_TYPE_SPDM, spdm_payload)
    }

    /// Encodes a payload with the given DOE Data Object Type into a DW-aligned DOE frame.
    pub fn encode(data_object_type: u8, payload: &[u8]) -> Vec<u8> {
        let padded_payload_len = (payload.len() + 3) & !3;
        let total_bytes = Self::HEADER_SIZE + padded_payload_len;
        let total_dws = (total_bytes / 4) as u32;

        let mut buf = Vec::with_capacity(total_bytes);
        // DW0: Vendor ID (16-bit LE) | Data Object Type (8-bit) | Reserved (8-bit)
        buf.extend_from_slice(&PCI_SIG_VENDOR_ID.to_le_bytes());
        buf.push(data_object_type);
        buf.push(0x00);
        // DW1: Length in DWs (lower 18 bits LE)
        buf.extend_from_slice(&(total_dws & 0x0003_FFFF).to_le_bytes());
        // Payload + zero padding to 4-byte DW boundary
        buf.extend_from_slice(payload);
        buf.resize(total_bytes, 0x00);
        buf
    }

    /// Decodes a PCIe DOE frame and returns `(data_object_type, payload_slice)`.
    pub fn decode(frame: &[u8]) -> Result<(u8, &[u8]), DoeError> {
        if frame.len() < Self::HEADER_SIZE {
            return Err(DoeError::FrameTooShort {
                expected: Self::HEADER_SIZE,
                actual: frame.len(),
            });
        }

        let vendor_id = u16::from_le_bytes([frame[0], frame[1]]);
        if vendor_id != PCI_SIG_VENDOR_ID {
            return Err(DoeError::InvalidVendorId(vendor_id));
        }

        let data_object_type = frame[2];
        if data_object_type != DOE_DATA_OBJECT_TYPE_SPDM
            && data_object_type != DOE_DATA_OBJECT_TYPE_SECURED_SPDM
        {
            return Err(DoeError::UnsupportedDataObjectType(data_object_type));
        }

        let dw1 = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]);
        let length_dws = (dw1 & 0x0003_FFFF) as usize;
        let declared_bytes = length_dws * 4;

        if declared_bytes < Self::HEADER_SIZE || frame.len() < declared_bytes {
            return Err(DoeError::LengthMismatch {
                declared: declared_bytes,
                actual: frame.len(),
            });
        }

        Ok((data_object_type, &frame[Self::HEADER_SIZE..declared_bytes]))
    }

    /// Decodes an SPDM DOE frame, rejecting non-SPDM data object types.
    pub fn decode_spdm(frame: &[u8]) -> Result<&[u8], DoeError> {
        let (obj_type, payload) = Self::decode(frame)?;
        if obj_type != DOE_DATA_OBJECT_TYPE_SPDM {
            return Err(DoeError::UnsupportedDataObjectType(obj_type));
        }
        Ok(payload)
    }
}

/// Transport abstraction for exchanging DOE-framed SPDM messages with a PCIe endpoint.
pub trait DoeTransport {
    /// Sends a DOE-framed SPDM request and returns the DOE-framed SPDM response.
    fn exchange(&mut self, request_frame: &[u8]) -> Result<Vec<u8>, DoeError>;
}

/// Linux PCIe DOE transport communicating via `/dev/doe*` character device or sysfs DOE mailbox.
pub struct LinuxDoeTransport {
    pub device_path: PathBuf,
}

impl LinuxDoeTransport {
    /// Resolves either a `/dev/doe*` path or a PCI BDF (e.g., `0000:01:00.0`) to a DOE device path.
    pub fn open(device_or_bdf: &str) -> Result<Self, DoeError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = device_or_bdf;
            Err(DoeError::UnsupportedPlatform(std::env::consts::OS))
        }

        #[cfg(target_os = "linux")]
        {
            let direct = PathBuf::from(device_or_bdf);
            if direct.exists() {
                return Ok(Self {
                    device_path: direct,
                });
            }

            // Check standard Linux PCI sysfs DOE mailbox path
            let sysfs_doe = PathBuf::from(format!("/sys/bus/pci/devices/{}/doe0", device_or_bdf));
            if sysfs_doe.exists() {
                return Ok(Self {
                    device_path: sysfs_doe,
                });
            }

            Err(DoeError::DeviceNotFound(device_or_bdf.to_string()))
        }
    }
}

impl DoeTransport for LinuxDoeTransport {
    fn exchange(&mut self, request_frame: &[u8]) -> Result<Vec<u8>, DoeError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = request_frame;
            Err(DoeError::UnsupportedPlatform(std::env::consts::OS))
        }

        #[cfg(target_os = "linux")]
        {
            use std::fs::OpenOptions;
            use std::io::{Read, Write};

            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.device_path)?;

            file.write_all(request_frame)?;
            file.flush()?;

            let mut resp = vec![0u8; 64 * 1024];
            let n = file.read(&mut resp)?;
            resp.truncate(n);
            Ok(resp)
        }
    }
}

/// In-memory PCIe DOE loopback responder simulating a Confidential GPU SPDM endpoint.
pub struct MockDoeTransport {
    pub platform: String,
    pub last_bundle: Option<MockAttestationBundle>,
}

impl MockDoeTransport {
    pub fn new(platform: impl Into<String>) -> Self {
        Self {
            platform: platform.into(),
            last_bundle: None,
        }
    }
}

impl DoeTransport for MockDoeTransport {
    fn exchange(&mut self, request_frame: &[u8]) -> Result<Vec<u8>, DoeError> {
        let spdm_req = DoeFrame::decode_spdm(request_frame)?;
        let header =
            SpdmHeader::parse(spdm_req).map_err(|e| DoeError::ResponderError(e.to_string()))?;

        match header.code {
            CODE_GET_VERSION => {
                // SPDM VERSION response: header(4) + reserved(1) + count(1) + version_entry(2: 0x1200)
                let mut resp = Vec::new();
                SpdmHeader::new(0x10, CODE_VERSION, 0x00, 0x00).write_to(&mut resp);
                resp.push(0x00); // reserved
                resp.push(0x01); // 1 version entry
                resp.extend_from_slice(&[0x00, 0x12]); // SPDM 1.2
                Ok(DoeFrame::encode_spdm(&resp))
            }
            CODE_GET_MEASUREMENTS => {
                // Extract 32-byte nonce if signature requested (param1 & 0x01 != 0)
                let mut nonce = [0u8; 32];
                if (header.param1 & 0x01) != 0 && spdm_req.len() >= 36 {
                    nonce.copy_from_slice(&spdm_req[4..36]);
                }
                let bundle = generate_mock_bundle_with_nonce(&self.platform, nonce)
                    .map_err(|e| DoeError::ResponderError(e.to_string()))?;
                let quote = bundle.quote_bytes.clone();
                self.last_bundle = Some(bundle);
                Ok(DoeFrame::encode_spdm(&quote))
            }
            other => Err(DoeError::ResponderError(format!(
                "Unsupported SPDM request code: {:#04x}",
                other
            ))),
        }
    }
}

/// Builds an SPDM `GET_VERSION` request wrapped in a PCIe DOE frame.
pub fn build_get_version_doe_request() -> Vec<u8> {
    let mut spdm = Vec::with_capacity(4);
    SpdmHeader::new(0x10, CODE_GET_VERSION, 0x00, 0x00).write_to(&mut spdm);
    DoeFrame::encode_spdm(&spdm)
}

/// Builds an SPDM `GET_MEASUREMENTS` request (all blocks, signature + nonce) wrapped in a DOE frame.
pub fn build_get_measurements_doe_request(nonce: [u8; 32]) -> Vec<u8> {
    let mut spdm = Vec::with_capacity(36);
    // param1 = 0x01 (request signature), param2 = 0xFF (all measurements)
    SpdmHeader::new(SPDM_VERSION_1_2, CODE_GET_MEASUREMENTS, 0x01, 0xFF).write_to(&mut spdm);
    spdm.extend_from_slice(&nonce);
    DoeFrame::encode_spdm(&spdm)
}
