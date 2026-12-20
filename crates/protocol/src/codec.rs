use std::cell::RefCell;
use std::error::Error;
use std::fmt;
use std::io::{self, Cursor, Read};

use prost::Message;

use crate::v1::{FlowDelta, FlowSampleBatch, TelemetryBatch};

const ZSTD_LEVEL: i32 = 3;
const MAX_DECODED_BATCH_BYTES: u64 = 16 * 1024 * 1024;

thread_local! {
    static ZSTD_COMPRESSOR: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ContentEncoding {
    #[default]
    Identity,
    Zstd,
}

impl ContentEncoding {
    #[must_use]
    pub const fn http_value(self) -> Option<&'static str> {
        match self {
            Self::Identity => None,
            Self::Zstd => Some("zstd"),
        }
    }

    /// Parses an HTTP `Content-Encoding` value used by telemetry ingestion.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::UnsupportedEncoding`] for encodings other than
    /// `identity` and `zstd`.
    pub fn from_http_value(value: Option<&str>) -> Result<Self, DecodeError> {
        match value.map(str::trim).filter(|value| !value.is_empty()) {
            None | Some("identity") => Ok(Self::Identity),
            Some("zstd") => Ok(Self::Zstd),
            Some(value) => Err(DecodeError::UnsupportedEncoding(value.to_owned())),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedTelemetryBatch {
    pub body: Vec<u8>,
    pub encoding: ContentEncoding,
}

/// Flow fields encoded incrementally, without retaining all per-flow heap
/// allocations while waiting for a report interval or a transport retry.
#[derive(Default)]
pub struct TelemetryFlows {
    fields: Vec<u8>,
    scratch: Vec<FlowDelta>,
    count: u64,
    bytes: u64,
    packets: u64,
}

impl TelemetryFlows {
    pub fn push(&mut self, flow: FlowDelta) {
        self.count += 1;
        self.bytes = self
            .bytes
            .saturating_add(flow.upload_bytes)
            .saturating_add(flow.download_bytes);
        self.packets = self.packets.saturating_add(flow.packets);
        // Only repeated flow fields are present. Protobuf concatenation
        // preserves their order, and the generated codec owns the field tags.
        let mut frame = TelemetryBatch {
            flows: std::mem::take(&mut self.scratch),
            ..Default::default()
        };
        frame.flows.push(flow);
        frame.encode_raw(&mut self.fields);
        frame.flows.clear();
        self.scratch = frame.flows;
    }

    #[must_use]
    pub fn count(&self) -> u64 {
        self.count
    }

    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    #[must_use]
    pub fn packets(&self) -> u64 {
        self.packets
    }

    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.fields.len()
    }

    /// Append the accumulated flows to the current sender envelope. Credentials,
    /// sequence numbers and probe results remain under sender ownership.
    ///
    /// # Errors
    /// Returns an error if compression fails.
    pub fn encode(
        &self,
        envelope: &TelemetryBatch,
        threshold: usize,
    ) -> Result<EncodedTelemetryBatch, EncodeError> {
        let mut protobuf = Vec::with_capacity(envelope.encoded_len() + self.fields.len());
        envelope.encode_raw(&mut protobuf);
        protobuf.extend_from_slice(&self.fields);
        encode_payload(protobuf, threshold)
    }
}

/// Encodes a protobuf batch and applies zstd at or above the supplied threshold.
///
/// # Errors
///
/// Returns [`EncodeError::Compression`] when zstd cannot encode the payload.
pub fn encode_telemetry_batch(
    batch: &TelemetryBatch,
    compression_threshold_bytes: usize,
) -> Result<EncodedTelemetryBatch, EncodeError> {
    encode_message(batch, compression_threshold_bytes)
}

/// Encodes an independent sample batch using the telemetry compression format.
///
/// # Errors
/// Returns an error when compression fails.
pub fn encode_flow_sample_batch(
    batch: &FlowSampleBatch,
    compression_threshold_bytes: usize,
) -> Result<EncodedTelemetryBatch, EncodeError> {
    encode_message(batch, compression_threshold_bytes)
}

pub(crate) fn encode_message(
    batch: &impl Message,
    compression_threshold_bytes: usize,
) -> Result<EncodedTelemetryBatch, EncodeError> {
    encode_payload(batch.encode_to_vec(), compression_threshold_bytes)
}

fn encode_payload(
    protobuf: Vec<u8>,
    compression_threshold_bytes: usize,
) -> Result<EncodedTelemetryBatch, EncodeError> {
    if protobuf.len() < compression_threshold_bytes {
        return Ok(EncodedTelemetryBatch {
            body: protobuf,
            encoding: ContentEncoding::Identity,
        });
    }

    let body = ZSTD_COMPRESSOR
        .with(|cell| -> io::Result<Vec<u8>> {
            let mut slot = cell.borrow_mut();
            let compressor = match slot.as_mut() {
                Some(c) => c,
                None => slot.insert(zstd::bulk::Compressor::new(ZSTD_LEVEL)?),
            };
            compressor.compress(&protobuf)
        })
        .map_err(EncodeError::Compression)?;
    Ok(EncodedTelemetryBatch {
        body,
        encoding: ContentEncoding::Zstd,
    })
}

/// Decodes an identity or zstd-compressed protobuf telemetry batch.
///
/// # Errors
///
/// Returns an error for malformed protobuf or zstd data, or when the decoded
/// payload exceeds the 16 MiB protocol limit.
pub fn decode_telemetry_batch(
    payload: &[u8],
    encoding: ContentEncoding,
) -> Result<TelemetryBatch, DecodeError> {
    decode_message(payload, encoding)
}

/// Decodes a sample envelope; call `validate_flow_sample_batch` before use.
///
/// # Errors
/// Rejects malformed data and decompressed bodies exceeding 16 MiB.
pub fn decode_flow_sample_batch(
    payload: &[u8],
    encoding: ContentEncoding,
) -> Result<FlowSampleBatch, DecodeError> {
    decode_message(payload, encoding)
}

fn decode_message<M: Message + Default>(
    payload: &[u8],
    encoding: ContentEncoding,
) -> Result<M, DecodeError> {
    decode_limited(payload, encoding, MAX_DECODED_BATCH_BYTES)
}

pub(crate) fn decode_limited<M: Message + Default>(
    payload: &[u8],
    encoding: ContentEncoding,
    limit: u64,
) -> Result<M, DecodeError> {
    let protobuf = match encoding {
        ContentEncoding::Identity => {
            if payload.len() as u64 > limit {
                return Err(DecodeError::TooLarge);
            }
            payload.to_vec()
        }
        ContentEncoding::Zstd => {
            let decoder = zstd::stream::Decoder::new(Cursor::new(payload))
                .map_err(DecodeError::Decompression)?;
            let mut protobuf = Vec::new();
            decoder
                .take(limit + 1)
                .read_to_end(&mut protobuf)
                .map_err(DecodeError::Decompression)?;
            if protobuf.len() as u64 > limit {
                return Err(DecodeError::TooLarge);
            }
            protobuf
        }
    };
    M::decode(protobuf.as_slice()).map_err(DecodeError::Protobuf)
}

#[derive(Debug)]
pub enum EncodeError {
    Compression(std::io::Error),
}

impl fmt::Display for EncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Compression(error) => write!(formatter, "zstd compression failed: {error}"),
        }
    }
}

impl Error for EncodeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Compression(error) => Some(error),
        }
    }
}

#[derive(Debug)]
pub enum DecodeError {
    UnsupportedEncoding(String),
    Decompression(std::io::Error),
    TooLarge,
    Protobuf(prost::DecodeError),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedEncoding(value) => {
                write!(formatter, "unsupported content encoding: {value}")
            }
            Self::Decompression(error) => write!(formatter, "zstd decompression failed: {error}"),
            Self::TooLarge => write!(formatter, "decoded telemetry batch exceeds 16 MiB"),
            Self::Protobuf(error) => write!(formatter, "protobuf decoding failed: {error}"),
        }
    }
}

impl Error for DecodeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Decompression(error) => Some(error),
            Self::Protobuf(error) => Some(error),
            Self::UnsupportedEncoding(_) | Self::TooLarge => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zstd_payload_expanding_beyond_decoded_limit() {
        let limit = usize::try_from(MAX_DECODED_BATCH_BYTES).unwrap();
        let oversized = vec![0; limit + 1];
        let compressed = zstd::stream::encode_all(Cursor::new(oversized), ZSTD_LEVEL).unwrap();

        assert!(matches!(
            decode_telemetry_batch(&compressed, ContentEncoding::Zstd),
            Err(DecodeError::TooLarge)
        ));
    }
}
