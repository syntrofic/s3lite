//! S3 checksum headers (SHA-256, CRC32, CRC32C and CRC64/NVME).

use base64::Engine;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, hash::Hasher};

pub const HEADERS: [(&str, &str); 4] = [
    ("x-amz-checksum-sha256", "SHA256"),
    ("x-amz-checksum-crc32", "CRC32"),
    ("x-amz-checksum-crc32c", "CRC32C"),
    ("x-amz-checksum-crc64nvme", "CRC64NVME"),
];

#[derive(Default)]
pub struct Checksums {
    sha256: Sha256,
    crc32: crc32fast::Hasher,
    crc32c: crc32c::Crc32cHasher,
    crc64: crc64fast_nvme::Digest,
}

impl Checksums {
    pub fn update(&mut self, data: &[u8]) {
        self.sha256.update(data);
        self.crc32.update(data);
        self.crc32c.write(data);
        self.crc64.write(data);
    }

    pub fn finish(self) -> BTreeMap<String, String> {
        let crc32 = self.crc32.finalize().to_be_bytes();
        let crc32c = (self.crc32c.finish() as u32).to_be_bytes();
        let crc64 = self.crc64.sum64().to_be_bytes();
        BTreeMap::from([
            ("SHA256".to_owned(), encode(&self.sha256.finalize())),
            ("CRC32".to_owned(), encode(&crc32)),
            ("CRC32C".to_owned(), encode(&crc32c)),
            ("CRC64NVME".to_owned(), encode(&crc64)),
        ])
    }
}

pub fn encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn decode(value: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .ok()
}

pub fn matches(expected: &BTreeMap<String, String>, actual: &BTreeMap<String, String>) -> bool {
    HEADERS.iter().all(|(header, algorithm)| {
        expected.get(*header).is_none_or(|value| {
            actual
                .get(*algorithm)
                .is_some_and(|actual| decode(value) == decode(actual))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_and_validates_all_checksums() {
        let mut checksums = Checksums::default();
        checksums.update(b"hello ");
        checksums.update(b"world");
        let actual = checksums.finish();
        assert_eq!(actual["CRC32"], "DUoRhQ==");
        assert_eq!(
            actual["SHA256"],
            "uU0nuZNNPgilLlLX2n2r+sSE7+N6U4DukIj3rOLvzek="
        );
        let expected = BTreeMap::from([
            ("x-amz-checksum-crc32".to_owned(), actual["CRC32"].clone()),
            ("x-amz-checksum-crc32c".to_owned(), actual["CRC32C"].clone()),
            (
                "x-amz-checksum-crc64nvme".to_owned(),
                actual["CRC64NVME"].clone(),
            ),
            ("x-amz-checksum-sha256".to_owned(), actual["SHA256"].clone()),
        ]);
        assert!(matches(&expected, &actual));
        let mut wrong = expected.clone();
        wrong.insert("x-amz-checksum-crc32".to_owned(), "AAAAAA==".to_owned());
        assert!(!matches(&wrong, &actual));
    }
}
