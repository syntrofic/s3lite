//! Request body intake: plain, hashed and `aws-chunked` payloads.

use crate::{
    checksum,
    sigv4::{self, ChunkSigner},
};
use axum::body::Body;
use futures_util::TryStreamExt;
use md5::{Digest, Md5};
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufWriter};
use tokio_util::io::StreamReader;

#[derive(Debug, PartialEq, Eq)]
pub enum BodyError {
    TooLarge,
    Sha256Mismatch,
    BadDigest,
    InvalidChunk,
    ChunkSignature,
    IncompleteBody,
    Io,
    ChecksumMismatch,
}

#[derive(Debug)]
pub struct Received {
    pub size: u64,
    pub md5: [u8; 16],
    pub sha256: [u8; 32],
    pub checksums: BTreeMap<String, String>,
}

enum Mode {
    Plain { sha256: Option<String> },
    Chunked { signer: Option<ChunkSigner> },
}

pub struct Intake {
    mode: Mode,
    decoded_length: Option<u64>,
    content_md5: Option<String>,
    expected_checksums: BTreeMap<String, String>,
    limit: u64,
}

impl Intake {
    pub fn new(
        payload: &str,
        signer: &ChunkSigner,
        header: impl Fn(&str) -> Option<String>,
        limit: u64,
    ) -> Result<Self, BodyError> {
        let mode = match payload {
            sigv4::STREAMING_SIGNED | sigv4::STREAMING_SIGNED_TRAILER => Mode::Chunked {
                signer: Some(signer.clone()),
            },
            sigv4::STREAMING_UNSIGNED_TRAILER => Mode::Chunked { signer: None },
            sigv4::UNSIGNED => Mode::Plain { sha256: None },
            value if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) => {
                Mode::Plain {
                    sha256: Some(value.to_ascii_lowercase()),
                }
            }
            _ => return Err(BodyError::InvalidChunk),
        };
        let decoded_length = match &mode {
            Mode::Chunked { .. } => Some(
                header("x-amz-decoded-content-length")
                    .and_then(|value| value.parse().ok())
                    .ok_or(BodyError::IncompleteBody)?,
            ),
            Mode::Plain { .. } => None,
        };
        if decoded_length.is_some_and(|length| length > limit) {
            return Err(BodyError::TooLarge);
        }
        if matches!(mode, Mode::Plain { .. })
            && header("content-length")
                .and_then(|value| value.parse::<u64>().ok())
                .is_some_and(|length| length > limit)
        {
            return Err(BodyError::TooLarge);
        }
        let expected_checksums = checksum::HEADERS
            .iter()
            .filter_map(|(name, _)| header(name).map(|value| ((*name).to_owned(), value)))
            .collect();
        Ok(Self {
            mode,
            decoded_length,
            content_md5: header("content-md5"),
            expected_checksums,
            limit,
        })
    }

    /// Unauthenticated requests (public reads) never carry a body we store.
    pub fn anonymous(limit: u64) -> Self {
        Self {
            mode: Mode::Plain { sha256: None },
            decoded_length: None,
            content_md5: None,
            expected_checksums: BTreeMap::new(),
            limit,
        }
    }

    pub async fn into_file(self, body: Body, path: &Path) -> Result<Received, BodyError> {
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .await
            .map_err(|_| BodyError::Io)?;
        let mut sink = Sink::File(BufWriter::with_capacity(256 * 1024, file));
        let result = self.run(body, &mut sink).await;
        let result = match (result, sink) {
            (Ok(received), Sink::File(mut writer)) => match async {
                writer.flush().await?;
                writer.get_mut().sync_all().await
            }
            .await
            {
                Ok(()) => Ok(received),
                Err(_) => Err(BodyError::Io),
            },
            (Err(error), _) => Err(error),
            _ => unreachable!(),
        };
        if result.is_err() {
            let _ = tokio::fs::remove_file(path).await;
        }
        result
    }

    pub async fn into_memory(self, body: Body) -> Result<(Vec<u8>, Received), BodyError> {
        let mut sink = Sink::Memory(Vec::new());
        let received = self.run(body, &mut sink).await?;
        match sink {
            Sink::Memory(data) => Ok((data, received)),
            Sink::File(_) => unreachable!(),
        }
    }

    async fn run(self, body: Body, sink: &mut Sink) -> Result<Received, BodyError> {
        let stream = body.into_data_stream().map_err(std::io::Error::other);
        let mut reader = tokio::io::BufReader::with_capacity(64 * 1024, StreamReader::new(stream));
        let mut md5 = Md5::new();
        let mut checksums = checksum::Checksums::default();
        let mut expected_checksums = self.expected_checksums;
        let mut size = 0u64;
        match &self.mode {
            Mode::Plain { sha256 } => {
                let mut hasher = sha256.as_ref().map(|_| Sha256::new());
                let mut buffer = vec![0u8; 64 * 1024];
                loop {
                    let read = reader
                        .read(&mut buffer)
                        .await
                        .map_err(|_| BodyError::IncompleteBody)?;
                    if read == 0 {
                        break;
                    }
                    size += read as u64;
                    if size > self.limit {
                        return Err(BodyError::TooLarge);
                    }
                    let data = &buffer[..read];
                    md5.update(data);
                    checksums.update(data);
                    if let Some(hasher) = &mut hasher {
                        hasher.update(data);
                    }
                    sink.write(data).await?;
                }
                if let (Some(expected), Some(hasher)) = (sha256, hasher)
                    && hex::encode(hasher.finalize()) != *expected
                {
                    return Err(BodyError::Sha256Mismatch);
                }
            }
            Mode::Chunked { signer } => {
                let mut previous = signer.as_ref().map(|signer| signer.seed.clone());
                let mut buffer = vec![0u8; 64 * 1024];
                loop {
                    let line = read_line(&mut reader).await?;
                    let (length, signature) = match line.split_once(';') {
                        Some((length, extension)) => {
                            (length, extension.strip_prefix("chunk-signature="))
                        }
                        None => (line.as_str(), None),
                    };
                    let length = u64::from_str_radix(length.trim(), 16)
                        .map_err(|_| BodyError::InvalidChunk)?;
                    if signer.is_some() && signature.is_none() {
                        return Err(BodyError::ChunkSignature);
                    }
                    let mut hasher = Sha256::new();
                    let mut remaining = length;
                    while remaining > 0 {
                        let want = remaining.min(buffer.len() as u64) as usize;
                        let read = reader
                            .read(&mut buffer[..want])
                            .await
                            .map_err(|_| BodyError::IncompleteBody)?;
                        if read == 0 {
                            return Err(BodyError::IncompleteBody);
                        }
                        remaining -= read as u64;
                        size += read as u64;
                        if size > self.limit {
                            return Err(BodyError::TooLarge);
                        }
                        let data = &buffer[..read];
                        md5.update(data);
                        checksums.update(data);
                        if signer.is_some() {
                            hasher.update(data);
                        }
                        sink.write(data).await?;
                    }
                    if let (Some(signer), Some(signature), Some(prior)) =
                        (signer, signature, &previous)
                    {
                        let expected =
                            signer.chunk_signature(prior, &hex::encode(hasher.finalize()));
                        if !sigv4::equal(&expected, signature) {
                            return Err(BodyError::ChunkSignature);
                        }
                        previous = Some(expected);
                    }
                    if length == 0 {
                        // Optional trailing headers (checksums) end with an empty line or EOF.
                        loop {
                            match read_line_or_eof(&mut reader).await? {
                                Some(line) if !line.is_empty() => {
                                    if let Some((name, value)) = line.split_once(':') {
                                        let name = name.trim().to_ascii_lowercase();
                                        if checksum::HEADERS
                                            .iter()
                                            .any(|(header, _)| *header == name)
                                        {
                                            expected_checksums
                                                .insert(name, value.trim().to_owned());
                                        }
                                    }
                                    continue;
                                }
                                _ => break,
                            }
                        }
                        break;
                    }
                    let end = read_line(&mut reader).await?;
                    if !end.is_empty() {
                        return Err(BodyError::InvalidChunk);
                    }
                }
                if self.decoded_length != Some(size) {
                    return Err(BodyError::IncompleteBody);
                }
            }
        }
        let md5: [u8; 16] = md5.finalize().into();
        if let Some(expected) = &self.content_md5 {
            use base64::Engine;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(expected.trim())
                .map_err(|_| BodyError::BadDigest)?;
            if decoded != md5 {
                return Err(BodyError::BadDigest);
            }
        }
        let checksum_values = checksums.finish();
        if !checksum::matches(&expected_checksums, &checksum_values) {
            return Err(BodyError::ChecksumMismatch);
        }
        let sha256 = checksum::decode(&checksum_values["SHA256"])
            .expect("SHA-256 checksum is present")
            .try_into()
            .expect("SHA-256 checksum is 32 bytes");
        Ok(Received {
            size,
            md5,
            sha256,
            checksums: checksum_values,
        })
    }
}

enum Sink {
    File(BufWriter<tokio::fs::File>),
    Memory(Vec<u8>),
}

impl Sink {
    async fn write(&mut self, data: &[u8]) -> Result<(), BodyError> {
        match self {
            Sink::File(writer) => writer.write_all(data).await.map_err(|_| BodyError::Io),
            Sink::Memory(buffer) => {
                buffer.extend_from_slice(data);
                Ok(())
            }
        }
    }
}

async fn read_line_or_eof<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<String>, BodyError> {
    let mut line = Vec::new();
    let read = (&mut *reader)
        .take(8 * 1024)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|_| BodyError::IncompleteBody)?;
    if read == 0 {
        return Ok(None);
    }
    if !line.ends_with(b"\n") {
        return Err(BodyError::InvalidChunk);
    }
    line.pop();
    if line.ends_with(b"\r") {
        line.pop();
    }
    String::from_utf8(line)
        .map(Some)
        .map_err(|_| BodyError::InvalidChunk)
}

async fn read_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<String, BodyError> {
    read_line_or_eof(reader)
        .await?
        .ok_or(BodyError::IncompleteBody)
}

pub fn temp_guard(path: PathBuf) -> TempGuard {
    TempGuard(Some(path))
}

/// Removes a temporary file unless it was handed over to the store.
pub struct TempGuard(Option<PathBuf>);

impl TempGuard {
    pub fn path(&self) -> &Path {
        self.0.as_deref().expect("Temporary path present")
    }
    pub fn release(mut self) -> PathBuf {
        self.0.take().expect("Temporary path present")
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> ChunkSigner {
        // "Transferring Payload in Multiple Chunks" example from the AWS SigV4 documentation.
        ChunkSigner {
            key: sigv4::signing_key(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "20130524",
                "us-east-1",
                "s3",
            ),
            amz_date: "20130524T000000Z".into(),
            scope: "20130524/us-east-1/s3/aws4_request".into(),
            seed: "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9".into(),
        }
    }

    fn documented_body(last_signature: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(b"10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n");
        body.extend(std::iter::repeat_n(b'a', 65536));
        body.extend_from_slice(b"\r\n400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n");
        body.extend(std::iter::repeat_n(b'a', 1024));
        body.extend_from_slice(
            format!("\r\n0;chunk-signature={last_signature}\r\n\r\n").as_bytes(),
        );
        body
    }

    fn intake(payload: &str, decoded: u64) -> Intake {
        Intake::new(
            payload,
            &signer(),
            |name| (name == "x-amz-decoded-content-length").then(|| decoded.to_string()),
            u64::MAX,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn decodes_and_verifies_signed_chunks() {
        let body =
            documented_body("b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9");
        let (data, received) = intake(sigv4::STREAMING_SIGNED, 66560)
            .into_memory(Body::from(body))
            .await
            .unwrap();
        assert_eq!(received.size, 66560);
        assert!(data.iter().all(|byte| *byte == b'a'));
        let forged =
            documented_body("0000000000000000000000000000000000000000000000000000000000000000");
        assert_eq!(
            intake(sigv4::STREAMING_SIGNED, 66560)
                .into_memory(Body::from(forged))
                .await
                .unwrap_err(),
            BodyError::ChunkSignature
        );
    }

    #[tokio::test]
    async fn decodes_unsigned_chunks_with_trailers() {
        let body =
            b"5\r\nhello\r\n6\r\n world\r\n0\r\nx-amz-checksum-crc32:DUoRhQ==\r\n\r\n".to_vec();
        let (data, _) = intake(sigv4::STREAMING_UNSIGNED_TRAILER, 11)
            .into_memory(Body::from(body.clone()))
            .await
            .unwrap();
        assert_eq!(data, b"hello world");
        assert_eq!(
            intake(sigv4::STREAMING_UNSIGNED_TRAILER, 12)
                .into_memory(Body::from(body))
                .await
                .unwrap_err(),
            BodyError::IncompleteBody
        );
    }

    #[tokio::test]
    async fn rejects_checksum_mismatch() {
        let intake = Intake::new(
            sigv4::UNSIGNED,
            &signer(),
            |name| (name == "x-amz-checksum-crc32").then(|| "AAAAAA==".to_owned()),
            u64::MAX,
        )
        .unwrap();
        assert_eq!(
            intake
                .into_memory(Body::from("hello world"))
                .await
                .unwrap_err(),
            BodyError::ChecksumMismatch
        );
    }

    #[tokio::test]
    async fn rejects_payload_hash_mismatch() {
        let declared = sigv4::sha256_hex(b"expected");
        let result = intake(&declared, 0)
            .into_memory(Body::from("different"))
            .await;
        assert_eq!(result.unwrap_err(), BodyError::Sha256Mismatch);
        assert!(
            intake(&declared, 0)
                .into_memory(Body::from("expected"))
                .await
                .is_ok()
        );
    }
}
