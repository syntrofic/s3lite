//! AWS Signature Version 4 verification for header and query (presigned) authentication.

use chrono::{DateTime, NaiveDateTime, Utc};
use hmac::{Hmac, Mac};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";
pub const UNSIGNED: &str = "UNSIGNED-PAYLOAD";
pub const STREAMING_SIGNED: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
pub const STREAMING_SIGNED_TRAILER: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER";
pub const STREAMING_UNSIGNED_TRAILER: &str = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MAX_SKEW_SECONDS: i64 = 15 * 60;
const MAX_PRESIGN_SECONDS: i64 = 7 * 24 * 60 * 60;

/// RFC 3986 unreserved characters stay literal; everything else is encoded.
const STRICT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
const PATH: &AsciiSet = &STRICT.remove(b'/');

pub fn sha256_hex(data: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(data))
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac(&k_date, region.as_bytes());
    let k_service = hmac(&k_region, service.as_bytes());
    hmac(&k_service, b"aws4_request")
}

pub fn sign(key: &[u8], string_to_sign: &str) -> String {
    hex::encode(hmac(key, string_to_sign.as_bytes()))
}

pub fn equal(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn encode_strict(value: &str) -> String {
    utf8_percent_encode(value, STRICT).to_string()
}

/// S3 signs the path once-encoded: decode what the client sent and re-encode it.
pub fn canonical_path(raw_path: &str) -> String {
    let decoded = percent_decode_str(raw_path).collect::<Vec<u8>>();
    percent_encoding::percent_encode(&decoded, PATH).to_string()
}

pub fn decode(value: &str) -> String {
    percent_decode_str(value).decode_utf8_lossy().into_owned()
}

/// Decoded query pairs in request order. Keys without `=` have empty values.
pub fn query_pairs(raw: &str) -> Vec<(String, String)> {
    raw.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((key, value)) => (decode(key), decode(value)),
            None => (decode(part), String::new()),
        })
        .collect()
}

pub fn canonical_query(pairs: &[(String, String)], skip_signature: bool) -> String {
    let mut encoded: Vec<(String, String)> = pairs
        .iter()
        .filter(|(key, _)| !(skip_signature && key == "X-Amz-Signature"))
        .map(|(key, value)| (encode_strict(key), encode_strict(value)))
        .collect();
    encoded.sort();
    encoded
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn canonical_header_value(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Request parts needed to rebuild the canonical request.
pub struct Parts<'a> {
    pub method: &'a str,
    pub raw_path: &'a str,
    pub query: &'a [(String, String)],
    pub header: &'a dyn Fn(&str) -> Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    /// The request has no recognisable SigV4 credentials.
    Missing,
    Malformed,
    UnknownAccessKey,
    Expired,
    Skewed,
    SignatureMismatch,
}

#[derive(Clone, Debug)]
pub struct Verified {
    /// The access key that signed the request.
    pub access_key: String,
    /// Payload hash declared by the client (`x-amz-content-sha256`).
    pub payload: String,
    /// State needed to verify `aws-chunked` signatures.
    pub chunk: ChunkSigner,
}

#[derive(Clone, Debug)]
pub struct ChunkSigner {
    pub key: Vec<u8>,
    pub amz_date: String,
    pub scope: String,
    pub seed: String,
}

impl ChunkSigner {
    pub fn chunk_signature(&self, previous: &str, data_hash: &str) -> String {
        let text = format!(
            "AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{previous}\n{EMPTY_SHA256}\n{data_hash}",
            self.amz_date, self.scope
        );
        sign(&self.key, &text)
    }
}

struct Credential<'a> {
    access_key: &'a str,
    date: &'a str,
    region: &'a str,
    service: &'a str,
}

fn parse_credential(value: &str) -> Result<Credential<'_>, AuthError> {
    let mut parts = value.split('/');
    let credential = Credential {
        access_key: parts.next().ok_or(AuthError::Malformed)?,
        date: parts.next().ok_or(AuthError::Malformed)?,
        region: parts.next().ok_or(AuthError::Malformed)?,
        service: parts.next().ok_or(AuthError::Malformed)?,
    };
    if parts.next() != Some("aws4_request") || parts.next().is_some() {
        return Err(AuthError::Malformed);
    }
    if credential.service != "s3" || credential.date.len() != 8 {
        return Err(AuthError::Malformed);
    }
    Ok(credential)
}

pub fn parse_amz_date(value: &str) -> Option<DateTime<Utc>> {
    NaiveDateTime::parse_from_str(value, "%Y%m%dT%H%M%SZ")
        .ok()
        .map(|value| value.and_utc())
}

fn canonical_request(
    parts: &Parts<'_>,
    signed_headers: &str,
    payload: &str,
    presigned: bool,
) -> Result<String, AuthError> {
    let mut lines = String::new();
    for name in signed_headers.split(';') {
        if name.is_empty() || name != name.to_ascii_lowercase() {
            return Err(AuthError::Malformed);
        }
        let values = (parts.header)(name);
        if values.is_empty() {
            return Err(AuthError::Malformed);
        }
        let joined = values
            .iter()
            .map(|value| canonical_header_value(value))
            .collect::<Vec<_>>()
            .join(",");
        lines.push_str(name);
        lines.push(':');
        lines.push_str(&joined);
        lines.push('\n');
    }
    if !signed_headers.split(';').any(|name| name == "host") {
        return Err(AuthError::Malformed);
    }
    Ok(format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        parts.method,
        canonical_path(parts.raw_path),
        canonical_query(parts.query, presigned),
        lines,
        signed_headers,
        payload
    ))
}

/// Verify a request signed with either an `Authorization` header or presigned query parameters.
pub fn verify(
    parts: &Parts<'_>,
    lookup: impl Fn(&str) -> Option<String>,
    now: DateTime<Utc>,
) -> Result<Verified, AuthError> {
    let query = |name: &str| {
        parts
            .query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let first_header = |name: &str| (parts.header)(name).into_iter().next();
    if let Some(algorithm) = query("X-Amz-Algorithm") {
        if algorithm != ALGORITHM {
            return Err(AuthError::Malformed);
        }
        let credential = parse_credential(query("X-Amz-Credential").ok_or(AuthError::Malformed)?)?;
        let amz_date = query("X-Amz-Date").ok_or(AuthError::Malformed)?;
        let signed_headers = query("X-Amz-SignedHeaders").ok_or(AuthError::Malformed)?;
        let signature = query("X-Amz-Signature").ok_or(AuthError::Malformed)?;
        let expires: i64 = query("X-Amz-Expires")
            .and_then(|value| value.parse().ok())
            .ok_or(AuthError::Malformed)?;
        if !(1..=MAX_PRESIGN_SECONDS).contains(&expires) {
            return Err(AuthError::Malformed);
        }
        let signed_at = parse_amz_date(amz_date).ok_or(AuthError::Malformed)?;
        if !amz_date.starts_with(credential.date) {
            return Err(AuthError::Malformed);
        }
        if (signed_at - now).num_seconds() > MAX_SKEW_SECONDS {
            return Err(AuthError::Skewed);
        }
        if (now - signed_at).num_seconds() > expires {
            return Err(AuthError::Expired);
        }
        let secret = lookup(credential.access_key).ok_or(AuthError::UnknownAccessKey)?;
        let payload = query("X-Amz-Content-Sha256").unwrap_or(UNSIGNED).to_owned();
        let canonical = canonical_request(parts, signed_headers, &payload, true)?;
        let scope = format!(
            "{}/{}/{}/aws4_request",
            credential.date, credential.region, credential.service
        );
        let text = format!(
            "{ALGORITHM}\n{amz_date}\n{scope}\n{}",
            sha256_hex(&canonical)
        );
        let key = signing_key(
            &secret,
            credential.date,
            credential.region,
            credential.service,
        );
        let expected = sign(&key, &text);
        if !equal(&expected, signature) {
            return Err(AuthError::SignatureMismatch);
        }
        return Ok(Verified {
            access_key: credential.access_key.to_owned(),
            payload,
            chunk: ChunkSigner {
                key,
                amz_date: amz_date.to_owned(),
                scope,
                seed: expected,
            },
        });
    }

    let authorization = first_header("authorization").ok_or(AuthError::Missing)?;
    let rest = authorization
        .strip_prefix(ALGORITHM)
        .ok_or(AuthError::Malformed)?
        .trim_start();
    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;
    for item in rest.split(',') {
        let (name, value) = item.trim().split_once('=').ok_or(AuthError::Malformed)?;
        match name {
            "Credential" => credential = Some(value),
            "SignedHeaders" => signed_headers = Some(value),
            "Signature" => signature = Some(value),
            _ => return Err(AuthError::Malformed),
        }
    }
    let credential = parse_credential(credential.ok_or(AuthError::Malformed)?)?;
    let signed_headers = signed_headers.ok_or(AuthError::Malformed)?;
    let signature = signature.ok_or(AuthError::Malformed)?;
    let amz_date = first_header("x-amz-date").ok_or(AuthError::Malformed)?;
    let signed_at = parse_amz_date(&amz_date).ok_or(AuthError::Malformed)?;
    if !amz_date.starts_with(credential.date) {
        return Err(AuthError::Malformed);
    }
    if (signed_at - now).num_seconds().abs() > MAX_SKEW_SECONDS {
        return Err(AuthError::Skewed);
    }
    let payload = first_header("x-amz-content-sha256").unwrap_or_else(|| EMPTY_SHA256.to_owned());
    let secret = lookup(credential.access_key).ok_or(AuthError::UnknownAccessKey)?;
    let canonical = canonical_request(parts, signed_headers, &payload, false)?;
    let scope = format!(
        "{}/{}/{}/aws4_request",
        credential.date, credential.region, credential.service
    );
    let text = format!(
        "{ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(&canonical)
    );
    let key = signing_key(
        &secret,
        credential.date,
        credential.region,
        credential.service,
    );
    let expected = sign(&key, &text);
    if !equal(&expected, signature) {
        return Err(AuthError::SignatureMismatch);
    }
    Ok(Verified {
        access_key: credential.access_key.to_owned(),
        payload,
        chunk: ChunkSigner {
            key,
            amz_date,
            scope,
            seed: expected,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Example from the AWS "Signature Calculations for the Authorization Header" guide (GET Object).
    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    fn headers(list: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Vec<String> {
        move |name| {
            list.iter()
                .filter(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
                .collect()
        }
    }

    fn at(value: &str) -> DateTime<Utc> {
        parse_amz_date(value).unwrap()
    }

    #[test]
    fn verifies_the_documented_header_example() {
        let list: &'static [(&str, &str)] = &[
            ("host", "examplebucket.s3.amazonaws.com"),
            ("range", "bytes=0-9"),
            ("x-amz-content-sha256", EMPTY_SHA256),
            ("x-amz-date", "20130524T000000Z"),
            (
                "authorization",
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
            ),
        ];
        let header = headers(list);
        let parts = Parts {
            method: "GET",
            raw_path: "/test.txt",
            query: &[],
            header: &header,
        };
        let lookup = |key: &str| (key == "AKIAIOSFODNN7EXAMPLE").then(|| SECRET.to_owned());
        let verified = verify(&parts, lookup, at("20130524T000100Z")).unwrap();
        assert_eq!(verified.payload, EMPTY_SHA256);
        assert_eq!(
            verify(&parts, |_| Some("wrong".into()), at("20130524T000100Z")).unwrap_err(),
            AuthError::SignatureMismatch
        );
        assert_eq!(
            verify(&parts, lookup, at("20130524T010000Z")).unwrap_err(),
            AuthError::Skewed
        );
    }

    #[test]
    fn verifies_the_documented_presigned_example() {
        let list: &'static [(&str, &str)] = &[("host", "examplebucket.s3.amazonaws.com")];
        let header = headers(list);
        let query = query_pairs(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404",
        );
        let parts = Parts {
            method: "GET",
            raw_path: "/test.txt",
            query: &query,
            header: &header,
        };
        let lookup = |key: &str| (key == "AKIAIOSFODNN7EXAMPLE").then(|| SECRET.to_owned());
        assert!(verify(&parts, lookup, at("20130524T120000Z")).is_ok());
        assert_eq!(
            verify(&parts, lookup, at("20130526T000000Z")).unwrap_err(),
            AuthError::Expired
        );
    }

    #[test]
    fn computes_the_documented_chunk_seed_and_first_chunk_signature() {
        // From the AWS "Signature Calculations for the Authorization Header: Transferring Payload in Multiple Chunks" guide.
        let key = signing_key(SECRET, "20130524", "us-east-1", "s3");
        let signer = ChunkSigner {
            key,
            amz_date: "20130524T000000Z".into(),
            scope: "20130524/us-east-1/s3/aws4_request".into(),
            seed: "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9".into(),
        };
        let chunk = vec![b'a'; 65536];
        assert_eq!(
            signer.chunk_signature(&signer.seed, &sha256_hex(&chunk)),
            "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648"
        );
    }

    #[test]
    fn canonicalises_paths_and_queries_like_s3() {
        assert_eq!(canonical_path("/bucket/a%20b/c+d"), "/bucket/a%20b/c%2Bd");
        assert_eq!(
            canonical_path("/bucket/%E7%85%A7%E7%89%87.jpg"),
            "/bucket/%E7%85%A7%E7%89%87.jpg"
        );
        let pairs = query_pairs("prefix=a%2Fb&list-type=2&delimiter=%2F&uploads");
        assert_eq!(
            canonical_query(&pairs, false),
            "delimiter=%2F&list-type=2&prefix=a%2Fb&uploads="
        );
    }
}
