use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_s3lite"))
        .current_dir(root)
        .args(args)
        .output()
        .unwrap()
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn init_and_key_lifecycle_never_list_secrets() {
    let root = tempfile::tempdir().unwrap();
    let init = success(run(
        root.path(),
        &[
            "init",
            "--data",
            "data",
            "--env-file",
            "s3lite.env",
            "--keys-file",
            "keys.json",
            "--name",
            "admin",
        ],
    ));
    let admin: Value = serde_json::from_str(&init).unwrap();
    let admin_secret = admin["secret_access_key"].as_str().unwrap();
    assert!(!admin_secret.is_empty());
    assert!(root.path().join("data").is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(root.path().join("s3lite.env"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(root.path().join("keys.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let added = success(run(
        root.path(),
        &[
            "key",
            "add",
            "--file",
            "keys.json",
            "--name",
            "photo-app",
            "--scope",
            "media/photo-app/",
            "--read-only",
            "--json",
        ],
    ));
    let added: Value = serde_json::from_str(&added).unwrap();
    let access = added["access_key_id"].as_str().unwrap();
    let first_secret = added["secret_access_key"].as_str().unwrap();
    let listed = success(run(
        root.path(),
        &["key", "list", "--file", "keys.json", "--json"],
    ));
    assert!(!listed.contains(first_secret));
    assert!(!listed.contains("secret_access_key"));
    let listed: Value = serde_json::from_str(&listed).unwrap();
    assert_eq!(listed[0]["read_only"], true);
    assert_eq!(listed[0]["scopes"][0], "media/photo-app/");

    let rotated = success(run(
        root.path(),
        &[
            "key",
            "rotate",
            "--file",
            "keys.json",
            "--access-key-id",
            access,
            "--json",
        ],
    ));
    let rotated: Value = serde_json::from_str(&rotated).unwrap();
    let second_secret = rotated["secret_access_key"].as_str().unwrap();
    assert_ne!(first_secret, second_secret);
    assert!(
        !success(run(root.path(), &["key", "list", "--file", "keys.json"])).contains(second_secret)
    );

    success(run(
        root.path(),
        &[
            "key",
            "remove",
            "--file",
            "keys.json",
            "--access-key-id",
            access,
        ],
    ));
    let listed = success(run(
        root.path(),
        &["key", "list", "--file", "keys.json", "--json"],
    ));
    assert_eq!(
        serde_json::from_str::<Value>(&listed).unwrap(),
        serde_json::json!([])
    );
    let upload_id = "123e4567-e89b-42d3-a456-426614174000";
    let upload_dir = root.path().join("data/.uploads").join(upload_id);
    fs::create_dir_all(&upload_dir).unwrap();
    fs::write(
        upload_dir.join("upload.json"),
        r#"{"bucket":"media","key":"app/big.bin","initiated_ms":1,"attributes":{}}"#,
    )
    .unwrap();
    let uploads = success(run(
        root.path(),
        &["uploads", "list", "--data", "data", "--json"],
    ));
    assert!(uploads.contains(upload_id));
    let denied = run(
        root.path(),
        &[
            "uploads",
            "abort",
            "--data",
            "data",
            "--upload-id",
            upload_id,
        ],
    );
    assert!(!denied.status.success());
    success(run(
        root.path(),
        &[
            "uploads",
            "abort",
            "--data",
            "data",
            "--upload-id",
            upload_id,
            "--yes",
        ],
    ));
    assert!(!upload_dir.exists());
    assert!(
        success(run(root.path(), &["fsck", "--data", "data", "--json"]))
            .contains("\"missing_data\": []")
    );
    assert!(
        success(run(root.path(), &["stats", "--data", "data", "--json"]))
            .contains("\"objects\": 0")
    );
}
