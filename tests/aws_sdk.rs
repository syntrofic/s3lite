//! End-to-end compatibility tests: the official AWS SDK for Rust against a real s3lite process.

use aws_sdk_s3::{
    Client,
    config::{BehaviorVersion, Credentials, Region},
    presigning::PresigningConfig,
    primitives::ByteStream,
    types::{ChecksumMode, CompletedMultipartUpload, CompletedPart, Delete, ObjectIdentifier},
};
use std::{
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

const ACCESS: &str = "s3lite-test";
const SECRET: &str = "test-secret-key-0123456789";
const READER: &str = "s3lite-reader";
const READER_SECRET: &str = "reader-secret-key-0123456789";
const SCOPED_APP: &str = "s3lite-app";
const SCOPED_APP_SECRET: &str = "app-secret-key-0123456789";
const SCOPED_OTHER: &str = "s3lite-other";
const SCOPED_OTHER_SECRET: &str = "other-secret-key-0123456789";

struct Server {
    child: Child,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(data: &Path, port: u16) -> Server {
    start_with_scopes(data, port, None)
}

fn start_with_scopes(data: &Path, port: u16, scoped_keys: Option<&Path>) -> Server {
    start_with_options(data, port, scoped_keys, 0)
}

fn start_with_trash(data: &Path, port: u16, trash_days: u64) -> Server {
    start_with_options(data, port, None, trash_days)
}

fn start_with_options(
    data: &Path,
    port: u16,
    scoped_keys: Option<&Path>,
    trash_days: u64,
) -> Server {
    let mut command = Command::new(env!("CARGO_BIN_EXE_s3lite"));
    if let Some(path) = scoped_keys {
        command.env("S3LITE_SCOPED_KEYS_FILE", path);
    }
    let child = command
        .env("S3LITE_DATA", data)
        .env("S3LITE_LISTEN", format!("127.0.0.1:{port}"))
        .env("S3LITE_ACCESS_KEY_ID", ACCESS)
        .env("S3LITE_SECRET_ACCESS_KEY", SECRET)
        .env("S3LITE_READ_ONLY_ACCESS_KEY_ID", READER)
        .env("S3LITE_READ_ONLY_SECRET_ACCESS_KEY", READER_SECRET)
        .env("S3LITE_BUCKETS", "photos")
        .env("S3LITE_PUBLIC_BUCKETS", "public-assets")
        .env("S3LITE_MIN_PART_BYTES", (5 * 1024 * 1024).to_string())
        .env("S3LITE_TRASH_DAYS", trash_days.to_string())
        .env("S3LITE_LOG", "warn")
        .stdout(Stdio::null())
        .spawn()
        .expect("Start s3lite");
    let server = Server { child, port };
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return server;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("s3lite did not start");
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn client(port: u16, secret: &str) -> Client {
    client_as(port, ACCESS, secret)
}

fn client_as(port: u16, access: &str, secret: &str) -> Client {
    let config = aws_sdk_s3::Config::builder()
        .behavior_version(BehaviorVersion::latest())
        .endpoint_url(format!("http://127.0.0.1:{port}"))
        .region(Region::new("us-east-1"))
        .force_path_style(true)
        .credentials_provider(Credentials::new(access, secret, None, None, "test"))
        .build();
    Client::from_conf(config)
}

fn temp_dir() -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("s3lite-it-{}-{}", std::process::id(), free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn body(output: aws_sdk_s3::operation::get_object::GetObjectOutput) -> Vec<u8> {
    output.body.collect().await.unwrap().into_bytes().to_vec()
}

#[tokio::test(flavor = "multi_thread")]
async fn aws_sdk_round_trip() {
    let data = temp_dir();
    let port = free_port();
    let server = start(&data, port);
    let s3 = client(server.port, SECRET);

    // Buckets.
    s3.create_bucket().bucket("thumbs").send().await.unwrap();
    let buckets: Vec<_> = s3
        .list_buckets()
        .send()
        .await
        .unwrap()
        .buckets()
        .iter()
        .filter_map(|b| b.name().map(str::to_owned))
        .collect();
    assert_eq!(buckets, ["photos", "public-assets", "thumbs"]);
    s3.head_bucket().bucket("photos").send().await.unwrap();
    assert!(
        s3.head_bucket()
            .bucket("missing-bucket")
            .send()
            .await
            .is_err()
    );

    // Put, head, get, range, conditional.
    let key = "albums/2026 春/照片 #1+2.jpg";
    let put = s3
        .put_object()
        .bucket("photos")
        .key(key)
        .content_type("image/jpeg")
        .cache_control("max-age=60")
        .metadata("origin", "camera")
        .body(ByteStream::from_static(b"0123456789abcdef"))
        .send()
        .await
        .unwrap();
    let etag = put.e_tag().unwrap().to_owned();
    assert_eq!(etag, "\"4032af8d61035123906e58e067140cc5\"");
    let head = s3
        .head_object()
        .bucket("photos")
        .key(key)
        .send()
        .await
        .unwrap();
    assert_eq!(head.content_length(), Some(16));
    assert_eq!(head.content_type(), Some("image/jpeg"));
    assert_eq!(head.cache_control(), Some("max-age=60"));
    assert_eq!(
        head.metadata().unwrap().get("origin").map(String::as_str),
        Some("camera")
    );
    let got = s3
        .get_object()
        .bucket("photos")
        .key(key)
        .send()
        .await
        .unwrap();
    assert_eq!(body(got).await, b"0123456789abcdef");
    let ranged = s3
        .get_object()
        .bucket("photos")
        .key(key)
        .range("bytes=4-7")
        .send()
        .await
        .unwrap();
    assert_eq!(ranged.content_range(), Some("bytes 4-7/16"));
    assert_eq!(body(ranged).await, b"4567");
    assert!(
        s3.get_object()
            .bucket("photos")
            .key(key)
            .if_none_match(&etag)
            .send()
            .await
            .is_err()
    );
    assert!(
        s3.get_object()
            .bucket("photos")
            .key(key)
            .if_match("\"nope\"")
            .send()
            .await
            .is_err()
    );
    s3.get_object()
        .bucket("photos")
        .key(key)
        .if_match(&etag)
        .send()
        .await
        .unwrap();
    let missing = s3
        .get_object()
        .bucket("photos")
        .key("missing")
        .send()
        .await
        .unwrap_err();
    assert!(missing.into_service_error().is_no_such_key());

    // ListObjectsV2 with delimiter and pagination.
    for name in [
        "albums/a.jpg",
        "albums/b.jpg",
        "albums/sub/c.jpg",
        "top.jpg",
    ] {
        s3.put_object()
            .bucket("photos")
            .key(name)
            .body(ByteStream::from_static(b"x"))
            .send()
            .await
            .unwrap();
    }
    let level = s3
        .list_objects_v2()
        .bucket("photos")
        .prefix("albums/")
        .delimiter("/")
        .send()
        .await
        .unwrap();
    let keys: Vec<_> = level.contents().iter().filter_map(|o| o.key()).collect();
    let prefixes: Vec<_> = level
        .common_prefixes()
        .iter()
        .filter_map(|p| p.prefix())
        .collect();
    assert_eq!(keys, ["albums/a.jpg", "albums/b.jpg"]);
    assert_eq!(prefixes, ["albums/2026 春/", "albums/sub/"]);
    let mut all = Vec::new();
    let mut pages = s3
        .list_objects_v2()
        .bucket("photos")
        .max_keys(2)
        .into_paginator()
        .send();
    let mut page_count = 0;
    while let Some(page) = pages.next().await {
        page_count += 1;
        all.extend(
            page.unwrap()
                .contents()
                .iter()
                .filter_map(|o| o.key().map(str::to_owned)),
        );
    }
    assert_eq!(page_count, 3);
    assert_eq!(
        all,
        [
            "albums/2026 春/照片 #1+2.jpg",
            "albums/a.jpg",
            "albums/b.jpg",
            "albums/sub/c.jpg",
            "top.jpg"
        ]
    );
    let v1 = s3
        .list_objects()
        .bucket("photos")
        .prefix("albums/")
        .max_keys(1)
        .send()
        .await
        .unwrap();
    assert_eq!(v1.is_truncated(), Some(true));
    assert_eq!(v1.contents().len(), 1);

    // Multipart upload with ListParts verification.
    let big = "uploads/big.bin";
    let first = vec![7u8; 5 * 1024 * 1024];
    let second = vec![9u8; 1234];
    let upload = s3
        .create_multipart_upload()
        .bucket("photos")
        .key(big)
        .content_type("application/octet-stream")
        .send()
        .await
        .unwrap();
    let id = upload.upload_id().unwrap().to_owned();
    let mut completed = Vec::new();
    for (number, part) in [(1, first.clone()), (2, second.clone())] {
        let out = s3
            .upload_part()
            .bucket("photos")
            .key(big)
            .upload_id(&id)
            .part_number(number)
            .body(ByteStream::from(part))
            .send()
            .await
            .unwrap();
        completed.push(
            CompletedPart::builder()
                .part_number(number)
                .e_tag(out.e_tag().unwrap())
                .build(),
        );
    }
    let listed = s3
        .list_parts()
        .bucket("photos")
        .key(big)
        .upload_id(&id)
        .send()
        .await
        .unwrap();
    let sizes: Vec<_> = listed.parts().iter().map(|p| p.size().unwrap()).collect();
    assert_eq!(sizes, [5 * 1024 * 1024, 1234]);
    let done = s3
        .complete_multipart_upload()
        .bucket("photos")
        .key(big)
        .upload_id(&id)
        .multipart_upload(
            CompletedMultipartUpload::builder()
                .set_parts(Some(completed))
                .build(),
        )
        .send()
        .await
        .unwrap();
    assert!(done.e_tag().unwrap().ends_with("-2\""));
    let joined = body(
        s3.get_object()
            .bucket("photos")
            .key(big)
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(joined.len(), first.len() + second.len());
    assert!(joined[..first.len()] == first[..] && joined[first.len()..] == second[..]);
    let aborted = s3
        .create_multipart_upload()
        .bucket("photos")
        .key("uploads/aborted.bin")
        .send()
        .await
        .unwrap();
    let aborted_id = aborted.upload_id().unwrap();
    s3.abort_multipart_upload()
        .bucket("photos")
        .key("uploads/aborted.bin")
        .upload_id(aborted_id)
        .send()
        .await
        .unwrap();
    assert!(
        s3.list_parts()
            .bucket("photos")
            .key("uploads/aborted.bin")
            .upload_id(aborted_id)
            .send()
            .await
            .is_err()
    );
    let small_parts = s3
        .create_multipart_upload()
        .bucket("photos")
        .key("uploads/small.bin")
        .send()
        .await
        .unwrap();
    let small_id = small_parts.upload_id().unwrap();
    let mut small = Vec::new();
    for number in 1..=2 {
        let out = s3
            .upload_part()
            .bucket("photos")
            .key("uploads/small.bin")
            .upload_id(small_id)
            .part_number(number)
            .body(ByteStream::from_static(b"tiny"))
            .send()
            .await
            .unwrap();
        small.push(
            CompletedPart::builder()
                .part_number(number)
                .e_tag(out.e_tag().unwrap())
                .build(),
        );
    }
    let too_small = s3
        .complete_multipart_upload()
        .bucket("photos")
        .key("uploads/small.bin")
        .upload_id(small_id)
        .multipart_upload(
            CompletedMultipartUpload::builder()
                .set_parts(Some(small))
                .build(),
        )
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        too_small.into_service_error().meta().code(),
        Some("EntityTooSmall")
    );

    // Presigned PUT and GET through a plain HTTP client.
    let http = reqwest::Client::new();
    let presign = PresigningConfig::expires_in(Duration::from_secs(300)).unwrap();
    let put_url = s3
        .put_object()
        .bucket("photos")
        .key("direct/upload.webp")
        .content_type("image/webp")
        .presigned(presign.clone())
        .await
        .unwrap();
    let mut request = http.put(put_url.uri()).body("RIFF....WEBP");
    for (name, value) in put_url.headers() {
        request = request.header(name, value);
    }
    let response = request.send().await.unwrap();
    assert_eq!(response.status(), 200);
    let get_url = s3
        .get_object()
        .bucket("photos")
        .key("direct/upload.webp")
        .presigned(presign)
        .await
        .unwrap();
    let fetched = http.get(get_url.uri()).send().await.unwrap();
    assert_eq!(fetched.status(), 200);
    assert_eq!(fetched.headers()["content-type"], "image/webp");
    assert_eq!(fetched.bytes().await.unwrap().as_ref(), b"RIFF....WEBP");
    let tampered = get_url
        .uri()
        .replace("direct/upload.webp", "direct/other.webp");
    assert_eq!(http.get(tampered).send().await.unwrap().status(), 403);
    let unsigned = format!("http://127.0.0.1:{port}/photos/direct/upload.webp");
    assert_eq!(http.get(&unsigned).send().await.unwrap().status(), 403);

    // Anonymous reads only for configured public buckets.
    s3.put_object()
        .bucket("public-assets")
        .key("logo.png")
        .body(ByteStream::from_static(b"png"))
        .send()
        .await
        .unwrap();
    let public = http
        .get(format!("http://127.0.0.1:{port}/public-assets/logo.png"))
        .send()
        .await
        .unwrap();
    assert_eq!(public.status(), 200);
    assert_eq!(
        http.put(format!("http://127.0.0.1:{port}/public-assets/logo.png"))
            .body("x")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // Wrong secret is rejected.
    let intruder = client(port, "wrong-secret-value");
    let denied = intruder.list_buckets().send().await.unwrap_err();
    assert_eq!(
        denied.into_service_error().meta().code(),
        Some("SignatureDoesNotMatch")
    );

    // Deletes.
    s3.delete_object()
        .bucket("photos")
        .key("top.jpg")
        .send()
        .await
        .unwrap();
    s3.delete_object()
        .bucket("photos")
        .key("never-existed")
        .send()
        .await
        .unwrap();
    let batch = Delete::builder()
        .objects(
            ObjectIdentifier::builder()
                .key("albums/a.jpg")
                .build()
                .unwrap(),
        )
        .objects(
            ObjectIdentifier::builder()
                .key("albums/b.jpg")
                .build()
                .unwrap(),
        )
        .build()
        .unwrap();
    let deleted = s3
        .delete_objects()
        .bucket("photos")
        .delete(batch)
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.deleted().len(), 2);
    assert!(s3.delete_bucket().bucket("photos").send().await.is_err());
    s3.delete_bucket().bucket("thumbs").send().await.unwrap();

    // Data survives a restart.
    drop(server);
    let server = start(&data, port);
    let s3 = client(server.port, SECRET);
    let remaining: Vec<_> = s3
        .list_objects_v2()
        .bucket("photos")
        .send()
        .await
        .unwrap()
        .contents()
        .iter()
        .filter_map(|o| o.key().map(str::to_owned))
        .collect();
    assert_eq!(
        remaining,
        [
            "albums/2026 春/照片 #1+2.jpg",
            "albums/sub/c.jpg",
            "direct/upload.webp",
            "uploads/big.bin"
        ]
    );
    let again = s3
        .get_object()
        .bucket("photos")
        .key(key)
        .send()
        .await
        .unwrap();
    assert_eq!(again.e_tag(), Some(etag.as_str()));
    drop(server);
    std::fs::remove_dir_all(data).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn fsck_detects_same_size_content_corruption() {
    let data = temp_dir();
    let port = free_port();
    let server = start(&data, port);
    let s3 = client(server.port, SECRET);
    s3.put_object()
        .bucket("photos")
        .key("corrupt-me.jpg")
        .body(ByteStream::from_static(b"original-content"))
        .send()
        .await
        .unwrap();
    drop(server);

    let mut corrupted = None;
    for shard in std::fs::read_dir(data.join("photos")).unwrap() {
        let shard = shard.unwrap();
        if !shard.path().is_dir() {
            continue;
        }
        for file in std::fs::read_dir(shard.path()).unwrap() {
            let path = file.unwrap().path();
            if path.extension().and_then(|value| value.to_str()) == Some("data") {
                std::fs::write(&path, b"modified-content").unwrap();
                corrupted = Some(path);
            }
        }
    }
    assert!(corrupted.is_some());
    let output = Command::new(env!("CARGO_BIN_EXE_s3lite"))
        .arg("fsck")
        .arg("--data")
        .arg(&data)
        .arg("--deep")
        .arg("--json")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["checksum_mismatch"].as_array().unwrap().len(), 1);
    std::fs::remove_dir_all(data).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn copy_object_and_upload_part_copy_work() {
    let data = temp_dir();
    let port = free_port();
    let server = start(&data, port);
    let s3 = client(server.port, SECRET);
    s3.put_object()
        .bucket("photos")
        .key("source.txt")
        .content_type("text/plain")
        .metadata("origin", "copy-test")
        .body(ByteStream::from_static(b"copy-me"))
        .send()
        .await
        .unwrap();
    let copied = s3
        .copy_object()
        .bucket("photos")
        .key("copied.txt")
        .copy_source("photos/source.txt")
        .send()
        .await
        .unwrap();
    assert!(copied.copy_object_result().unwrap().e_tag().is_some());
    let copied = s3
        .get_object()
        .bucket("photos")
        .key("copied.txt")
        .send()
        .await
        .unwrap();
    assert_eq!(body(copied).await, b"copy-me");
    let head = s3
        .head_object()
        .bucket("photos")
        .key("copied.txt")
        .send()
        .await
        .unwrap();
    assert_eq!(head.content_type(), Some("text/plain"));
    assert_eq!(
        head.metadata().unwrap().get("origin").map(String::as_str),
        Some("copy-test")
    );

    let source = vec![42u8; 6 * 1024 * 1024];
    s3.put_object()
        .bucket("photos")
        .key("large-source.bin")
        .body(ByteStream::from(source.clone()))
        .send()
        .await
        .unwrap();
    let upload = s3
        .create_multipart_upload()
        .bucket("photos")
        .key("copied-part.bin")
        .send()
        .await
        .unwrap();
    let id = upload.upload_id().unwrap();
    let part = s3
        .upload_part_copy()
        .bucket("photos")
        .key("copied-part.bin")
        .upload_id(id)
        .part_number(1)
        .copy_source("photos/large-source.bin")
        .copy_source_range("bytes=0-5242879")
        .send()
        .await
        .unwrap();
    let completed = s3
        .complete_multipart_upload()
        .bucket("photos")
        .key("copied-part.bin")
        .upload_id(id)
        .multipart_upload(
            CompletedMultipartUpload::builder()
                .parts(
                    CompletedPart::builder()
                        .part_number(1)
                        .e_tag(part.copy_part_result().unwrap().e_tag().unwrap())
                        .build(),
                )
                .build(),
        )
        .send()
        .await
        .unwrap();
    assert!(completed.e_tag().is_some());
    let fetched = s3
        .get_object()
        .bucket("photos")
        .key("copied-part.bin")
        .send()
        .await
        .unwrap();
    assert_eq!(body(fetched).await, source[..5 * 1024 * 1024]);
    drop(server);
    std::fs::remove_dir_all(data).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn lists_multipart_uploads() {
    let data = temp_dir();
    let port = free_port();
    let server = start(&data, port);
    let s3 = client(server.port, SECRET);
    let first = s3
        .create_multipart_upload()
        .bucket("photos")
        .key("uploads/a.bin")
        .send()
        .await
        .unwrap();
    let second = s3
        .create_multipart_upload()
        .bucket("photos")
        .key("uploads/b.bin")
        .send()
        .await
        .unwrap();
    let listed = s3
        .list_multipart_uploads()
        .bucket("photos")
        .prefix("uploads/")
        .send()
        .await
        .unwrap();
    let keys: Vec<_> = listed
        .uploads()
        .iter()
        .filter_map(|upload| upload.key())
        .collect();
    assert_eq!(keys, ["uploads/a.bin", "uploads/b.bin"]);
    let ids: Vec<_> = listed
        .uploads()
        .iter()
        .filter_map(|upload| upload.upload_id())
        .collect();
    assert_eq!(
        ids,
        [first.upload_id().unwrap(), second.upload_id().unwrap()]
    );
    drop(server);
    std::fs::remove_dir_all(data).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn trash_can_be_listed_restored_and_purged() {
    let data = temp_dir();
    let port = free_port();
    let server = start_with_trash(&data, port, 1);
    let s3 = client(server.port, SECRET);
    s3.put_object()
        .bucket("photos")
        .key("trash/me.txt")
        .body(ByteStream::from_static(b"recover-me"))
        .send()
        .await
        .unwrap();
    s3.delete_object()
        .bucket("photos")
        .key("trash/me.txt")
        .send()
        .await
        .unwrap();
    assert!(
        s3.head_object()
            .bucket("photos")
            .key("trash/me.txt")
            .send()
            .await
            .is_err()
    );
    assert!(s3.delete_bucket().bucket("photos").send().await.is_err());
    drop(server);

    let listed = Command::new(env!("CARGO_BIN_EXE_s3lite"))
        .arg("trash")
        .arg("list")
        .arg("--data")
        .arg(&data)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let records: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(records.as_array().unwrap().len(), 1);
    assert_eq!(records[0]["key"], "trash/me.txt");
    let checked = Command::new(env!("CARGO_BIN_EXE_s3lite"))
        .arg("fsck")
        .arg("--data")
        .arg(&data)
        .arg("--deep")
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(report["deleted_objects"], 1);

    let restored = Command::new(env!("CARGO_BIN_EXE_s3lite"))
        .arg("trash")
        .arg("restore")
        .arg("--data")
        .arg(&data)
        .arg("--bucket")
        .arg("photos")
        .arg("--key")
        .arg("trash/me.txt")
        .output()
        .unwrap();
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    let server = start_with_trash(&data, port, 1);
    let s3 = client(server.port, SECRET);
    assert_eq!(
        body(
            s3.get_object()
                .bucket("photos")
                .key("trash/me.txt")
                .send()
                .await
                .unwrap()
        )
        .await,
        b"recover-me"
    );
    s3.delete_object()
        .bucket("photos")
        .key("trash/me.txt")
        .send()
        .await
        .unwrap();
    drop(server);

    let purged = Command::new(env!("CARGO_BIN_EXE_s3lite"))
        .arg("trash")
        .arg("purge")
        .arg("--data")
        .arg(&data)
        .arg("--bucket")
        .arg("photos")
        .arg("--key")
        .arg("trash/me.txt")
        .arg("--yes")
        .output()
        .unwrap();
    assert!(
        purged.status.success(),
        "{}",
        String::from_utf8_lossy(&purged.stderr)
    );
    let server = start_with_trash(&data, port, 1);
    let s3 = client(server.port, SECRET);
    assert!(
        s3.head_object()
            .bucket("photos")
            .key("trash/me.txt")
            .send()
            .await
            .is_err()
    );
    drop(server);
    std::fs::remove_dir_all(data).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn checksum_headers_are_validated_and_returned() {
    let data = temp_dir();
    let port = free_port();
    let server = start(&data, port);
    let s3 = client(server.port, SECRET);
    let put = s3
        .put_object()
        .bucket("photos")
        .key("checksum.txt")
        .checksum_crc32("DUoRhQ==")
        .body(ByteStream::from_static(b"hello world"))
        .send()
        .await
        .unwrap();
    assert_eq!(put.checksum_crc32(), Some("DUoRhQ=="));
    let head = s3
        .head_object()
        .bucket("photos")
        .key("checksum.txt")
        .checksum_mode(ChecksumMode::Enabled)
        .send()
        .await
        .unwrap();
    assert_eq!(head.checksum_crc32(), Some("DUoRhQ=="));
    assert!(head.checksum_sha256().is_some());
    let error = s3
        .put_object()
        .bucket("photos")
        .key("bad-checksum.txt")
        .checksum_crc32("AAAAAA==")
        .body(ByteStream::from_static(b"hello world"))
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.into_service_error().meta().code(), Some("BadDigest"));
    drop(server);
    std::fs::remove_dir_all(data).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn read_only_key_cannot_write() {
    let data = temp_dir();
    let server = start(&data, free_port());
    let admin = client(server.port, SECRET);
    let reader = client_as(server.port, READER, READER_SECRET);
    admin
        .put_object()
        .bucket("photos")
        .key("a.txt")
        .body(ByteStream::from_static(b"hello"))
        .send()
        .await
        .unwrap();
    let got = reader
        .get_object()
        .bucket("photos")
        .key("a.txt")
        .send()
        .await
        .unwrap();
    assert_eq!(body(got).await, b"hello");
    reader
        .head_object()
        .bucket("photos")
        .key("a.txt")
        .send()
        .await
        .unwrap();
    let listed = reader
        .list_objects_v2()
        .bucket("photos")
        .send()
        .await
        .unwrap();
    assert_eq!(listed.key_count(), Some(1));
    let denied = |error: String| assert!(error.contains("AccessDenied"), "{error}");
    let put = reader
        .put_object()
        .bucket("photos")
        .key("b.txt")
        .body(ByteStream::from_static(b"nope"))
        .send()
        .await
        .unwrap_err();
    denied(format!("{:?}", put.into_service_error()));
    let delete = reader
        .delete_object()
        .bucket("photos")
        .key("a.txt")
        .send()
        .await
        .unwrap_err();
    denied(format!("{:?}", delete.into_service_error()));
    let multipart = reader
        .create_multipart_upload()
        .bucket("photos")
        .key("c.bin")
        .send()
        .await
        .unwrap_err();
    denied(format!("{:?}", multipart.into_service_error()));
    assert!(
        admin
            .head_object()
            .bucket("photos")
            .key("a.txt")
            .send()
            .await
            .is_ok()
    );
    assert!(
        admin
            .head_object()
            .bucket("photos")
            .key("b.txt")
            .send()
            .await
            .is_err()
    );
    drop(server);
    let _ = std::fs::remove_dir_all(data);
}

#[tokio::test(flavor = "multi_thread")]
async fn scoped_key_is_confined_to_its_prefix() {
    let data = temp_dir();
    let keys = data.join("scoped-keys.json");
    std::fs::write(
        &keys,
        format!(
            r#"[
              {{"access_key_id":"{SCOPED_APP}","secret_access_key":"{SCOPED_APP_SECRET}","scopes":["photos/app/"]}},
              {{"access_key_id":"{SCOPED_OTHER}","secret_access_key":"{SCOPED_OTHER_SECRET}","scopes":["photos/other/"]}}
            ]"#
        ),
    )
    .unwrap();
    let server = start_with_scopes(&data, free_port(), Some(&keys));
    let admin = client(server.port, SECRET);
    let app = client_as(server.port, SCOPED_APP, SCOPED_APP_SECRET);
    let other = client_as(server.port, SCOPED_OTHER, SCOPED_OTHER_SECRET);
    let denied = |error: String| assert!(error.contains("AccessDenied"), "{error}");
    let put = |client: &Client, key: &'static str, bytes: &'static [u8]| {
        client
            .put_object()
            .bucket("photos")
            .key(key)
            .body(ByteStream::from_static(bytes))
            .send()
    };

    // Read, write and delete work inside the scope and nowhere else.
    put(&app, "app/one.txt", b"one").await.unwrap();
    put(&app, "app/nested/two.txt", b"two").await.unwrap();
    put(&other, "other/three.txt", b"three").await.unwrap();
    denied(format!(
        "{:?}",
        put(&app, "other/x.txt", b"x")
            .await
            .unwrap_err()
            .into_service_error()
    ));
    denied(format!(
        "{:?}",
        put(&app, "app", b"x")
            .await
            .unwrap_err()
            .into_service_error()
    ));
    let got = app
        .get_object()
        .bucket("photos")
        .key("app/one.txt")
        .send()
        .await
        .unwrap();
    assert_eq!(body(got).await, b"one");
    let outside = app
        .get_object()
        .bucket("photos")
        .key("other/three.txt")
        .send()
        .await
        .unwrap_err();
    denied(format!("{:?}", outside.into_service_error()));
    denied(format!(
        "{:?}",
        app.copy_object()
            .bucket("photos")
            .key("app/stolen.txt")
            .copy_source("photos/other/three.txt")
            .send()
            .await
            .unwrap_err()
            .into_service_error()
    ));
    app.copy_object()
        .bucket("photos")
        .key("app/copied.txt")
        .copy_source("photos/app/one.txt")
        .send()
        .await
        .unwrap();

    // ListObjects must carry a prefix inside the scope. The SDK percent-encodes `/` in the
    // query string, which is the canonical SigV4 form the server expects.
    let listed = app
        .list_objects_v2()
        .bucket("photos")
        .prefix("app/")
        .send()
        .await
        .unwrap();
    let keys: Vec<_> = listed.contents().iter().filter_map(|o| o.key()).collect();
    assert_eq!(
        keys,
        ["app/copied.txt", "app/nested/two.txt", "app/one.txt"]
    );
    let narrower = app
        .list_objects_v2()
        .bucket("photos")
        .prefix("app/nested/")
        .delimiter("/")
        .send()
        .await
        .unwrap();
    assert_eq!(narrower.key_count(), Some(1));
    for prefix in [None, Some(""), Some("other/"), Some("ap"), Some("app")] {
        let mut request = app.list_objects_v2().bucket("photos");
        if let Some(prefix) = prefix {
            request = request.prefix(prefix);
        }
        let error = request.send().await.unwrap_err();
        denied(format!("{prefix:?}: {:?}", error.into_service_error()));
    }

    // Bucket-level operations stay closed.
    denied(format!(
        "{:?}",
        app.list_buckets()
            .send()
            .await
            .unwrap_err()
            .into_service_error()
    ));
    // Multipart uploads are object operations: allowed in scope, denied outside it.
    let upload = app
        .create_multipart_upload()
        .bucket("photos")
        .key("app/big.bin")
        .send()
        .await
        .unwrap();
    app.abort_multipart_upload()
        .bucket("photos")
        .key("app/big.bin")
        .upload_id(upload.upload_id().unwrap())
        .send()
        .await
        .unwrap();
    denied(format!(
        "{:?}",
        app.create_multipart_upload()
            .bucket("photos")
            .key("other/big.bin")
            .send()
            .await
            .unwrap_err()
            .into_service_error()
    ));
    denied(format!(
        "{:?}",
        app.delete_bucket()
            .bucket("photos")
            .send()
            .await
            .unwrap_err()
            .into_service_error()
    ));

    // Deletes are confined too, and the other app's object survived everything above.
    let cross = app
        .delete_object()
        .bucket("photos")
        .key("other/three.txt")
        .send()
        .await
        .unwrap_err();
    denied(format!("{:?}", cross.into_service_error()));
    app.delete_object()
        .bucket("photos")
        .key("app/one.txt")
        .send()
        .await
        .unwrap();
    assert!(
        admin
            .head_object()
            .bucket("photos")
            .key("other/three.txt")
            .send()
            .await
            .is_ok()
    );
    assert!(
        admin
            .head_object()
            .bucket("photos")
            .key("app/one.txt")
            .send()
            .await
            .is_err()
    );
    drop(server);
    std::fs::remove_dir_all(data).unwrap();
}
