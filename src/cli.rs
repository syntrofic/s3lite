//! Command-line setup, key management, integrity checks and statistics.

use crate::{
    config::{ScopedKey, check_key, load_scoped_keys, parse_scoped_keys, write_scoped_keys},
    fsck,
    store::Store,
};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use clap::{Args, Parser, Subcommand};
use rand::RngCore;
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Parser, Debug)]
#[command(
    name = "s3lite",
    version,
    about = "A small S3-compatible object store backed by a local directory"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Initialize a data directory, environment file and scoped-key file.
    Init(InitArgs),
    /// Manage scoped access keys without exposing secrets in listings.
    #[command(subcommand)]
    Key(KeyCommand),
    /// Check metadata and data integrity offline.
    Fsck(FsckArgs),
    /// Show object counts and storage usage offline.
    Stats(StatsArgs),
    /// Inspect or abort multipart uploads offline.
    #[command(subcommand)]
    Uploads(UploadsCommand),
    /// Inspect, restore or purge soft-deleted objects offline.
    #[command(subcommand)]
    Trash(TrashCommand),
}

#[derive(Args, Debug)]
pub struct InitArgs {
    /// Data directory.
    #[arg(long, default_value = "s3lite-data")]
    pub data: PathBuf,
    /// Environment file to create. Keep this file private.
    #[arg(long, default_value = "s3lite.env")]
    pub env_file: PathBuf,
    /// Scoped-key JSON file to create.
    #[arg(long, default_value = "s3lite-keys.json")]
    pub keys_file: PathBuf,
    /// Optional human-readable name for the administrator key.
    #[arg(long, default_value = "admin")]
    pub name: String,
}

#[derive(Subcommand, Debug)]
pub enum KeyCommand {
    /// Add a scoped key.
    Add(KeyAddArgs),
    /// List keys without secrets.
    List(KeyFileArgs),
    /// Remove a key by access key ID.
    Remove(KeyRemoveArgs),
    /// Rotate a key's secret while keeping its access key ID and scopes.
    Rotate(KeyRemoveArgs),
}

#[derive(Args, Debug)]
pub struct KeyFileArgs {
    /// Scoped-key JSON file.
    #[arg(long, default_value = "s3lite-keys.json")]
    pub file: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct KeyAddArgs {
    /// Scoped-key JSON file.
    #[arg(long, default_value = "s3lite-keys.json")]
    pub file: PathBuf,
    /// Human-readable key name.
    #[arg(long)]
    pub name: String,
    /// Scope in bucket/prefix form. Repeat for multiple scopes.
    #[arg(long = "scope", required = true)]
    pub scopes: Vec<String>,
    /// Restrict the key to GET and HEAD.
    #[arg(long)]
    pub read_only: bool,
    /// Use this access key ID instead of generating one.
    #[arg(long)]
    pub access_key_id: Option<String>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct KeyRemoveArgs {
    /// Scoped-key JSON file.
    #[arg(long, default_value = "s3lite-keys.json")]
    pub file: PathBuf,
    /// Access key ID to remove or rotate.
    #[arg(long)]
    pub access_key_id: String,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug)]
pub enum UploadsCommand {
    /// List multipart uploads without starting the server.
    List(UploadsListArgs),
    /// Abort one multipart upload. Stop s3lite before using this command.
    Abort(UploadAbortArgs),
}

#[derive(Args, Debug)]
pub struct UploadsListArgs {
    #[arg(long, default_value = "s3lite-data")]
    pub data: PathBuf,
    #[arg(long)]
    pub bucket: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct UploadAbortArgs {
    #[arg(long, default_value = "s3lite-data")]
    pub data: PathBuf,
    #[arg(long)]
    pub upload_id: String,
    #[arg(long)]
    pub yes: bool,
}

#[derive(Subcommand, Debug)]
pub enum TrashCommand {
    /// List soft-deleted objects.
    List(TrashListArgs),
    /// Restore one soft-deleted object.
    Restore(TrashRestoreArgs),
    /// Permanently purge one soft-deleted object.
    Purge(TrashPurgeArgs),
}

#[derive(Args, Debug)]
pub struct TrashListArgs {
    #[arg(long, default_value = "s3lite-data")]
    pub data: PathBuf,
    #[arg(long)]
    pub bucket: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct TrashRestoreArgs {
    #[arg(long, default_value = "s3lite-data")]
    pub data: PathBuf,
    #[arg(long)]
    pub bucket: String,
    #[arg(long)]
    pub key: String,
}

#[derive(Args, Debug)]
pub struct TrashPurgeArgs {
    #[arg(long, default_value = "s3lite-data")]
    pub data: PathBuf,
    #[arg(long)]
    pub bucket: String,
    #[arg(long)]
    pub key: String,
    #[arg(long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct FsckArgs {
    /// Data directory.
    #[arg(long, default_value = "s3lite-data")]
    pub data: PathBuf,
    /// Re-hash object contents and compare stored SHA-256 values.
    #[arg(long)]
    pub deep: bool,
    /// Remove orphan data, temporary files and expired multipart uploads.
    #[arg(long)]
    pub fix: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct StatsArgs {
    /// Data directory.
    #[arg(long, default_value = "s3lite-data")]
    pub data: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

fn secret() -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

fn generated_access(name: &str) -> String {
    let prefix: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .take(24)
        .collect();
    format!("{prefix}_{}", hex::encode(&random_bytes::<4>()[..2]))
}

fn validate_keys(keys: &[ScopedKey]) -> Result<()> {
    let mut credentials = HashMap::new();
    let mut read_only = std::collections::HashSet::new();
    let text = serde_json::to_string(keys)?;
    parse_scoped_keys(&text, &mut credentials, &mut read_only)?;
    Ok(())
}

fn load_or_empty(path: &Path) -> Result<Vec<ScopedKey>> {
    if path.exists() {
        load_scoped_keys(path)
    } else {
        Ok(Vec::new())
    }
}

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn write_private(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("Create {}", path.display()))?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn init(args: InitArgs) -> Result<()> {
    ensure!(
        !args.env_file.exists(),
        "{} already exists",
        args.env_file.display()
    );
    ensure!(
        !args.keys_file.exists(),
        "{} already exists",
        args.keys_file.display()
    );
    fs::create_dir_all(&args.data).with_context(|| format!("Create {}", args.data.display()))?;
    let data = args.data.canonicalize()?;
    let env_file = args.env_file.clone();
    let keys_file = args.keys_file.clone();
    let access = generated_access(&args.name);
    let secret_key = secret();
    check_key(&access, &secret_key)?;
    write_scoped_keys(&keys_file, &[])?;
    let keys_file = keys_file.canonicalize()?;
    let env = format!(
        "# Generated by s3lite init. Source this file before starting the server.\n\
         S3LITE_DATA={}\n\
         S3LITE_LISTEN='127.0.0.1:9000'\n\
         S3LITE_ACCESS_KEY_ID={}\n\
         S3LITE_SECRET_ACCESS_KEY={}\n\
         S3LITE_SCOPED_KEYS_FILE={}\n",
        shell_quote(&data.display().to_string()),
        shell_quote(&access),
        shell_quote(&secret_key),
        shell_quote(&keys_file.display().to_string())
    );
    write_private(&env_file, &env)?;
    print_json(&serde_json::json!({
        "access_key_id": access,
        "secret_access_key": secret_key,
        "data": data,
        "env_file": env_file,
        "keys_file": keys_file,
        "note": "The administrator secret is printed once. Store it securely."
    }))
}

fn key_add(args: KeyAddArgs) -> Result<()> {
    ensure!(!args.name.trim().is_empty(), "Key name cannot be empty");
    let mut keys = load_or_empty(&args.file)?;
    let access = args
        .access_key_id
        .unwrap_or_else(|| generated_access(&args.name));
    let secret_key = secret();
    check_key(&access, &secret_key)?;
    ensure!(
        keys.iter().all(|key| key.access_key_id != access),
        "Access key ID already exists: {access}"
    );
    keys.push(ScopedKey {
        access_key_id: access.clone(),
        secret_access_key: secret_key.clone(),
        name: Some(args.name.clone()),
        read_only: args.read_only,
        scopes: args.scopes,
    });
    validate_keys(&keys)?;
    write_scoped_keys(&args.file, &keys)?;
    if args.json {
        print_json(&serde_json::json!({
            "access_key_id": access,
            "secret_access_key": secret_key,
            "name": args.name,
            "read_only": args.read_only,
            "note": "Secret printed once. Restart s3lite to load the new key."
        }))
    } else {
        println!("Access key ID: {access}");
        println!("Secret access key: {secret_key}");
        println!("Restart s3lite to load the new key.");
        Ok(())
    }
}

fn key_list(args: KeyFileArgs) -> Result<()> {
    let keys = load_or_empty(&args.file)?;
    validate_keys(&keys)?;
    if args.json {
        let redacted: Vec<_> = keys
            .iter()
            .map(|key| {
                serde_json::json!({
                    "access_key_id": key.access_key_id,
                    "name": key.name,
                    "read_only": key.read_only,
                    "scopes": key.scopes,
                })
            })
            .collect();
        print_json(&redacted)
    } else {
        println!(
            "{:<32} {:<20} {:<8} SCOPES",
            "ACCESS KEY ID", "NAME", "READONLY"
        );
        for key in keys {
            println!(
                "{:<32} {:<20} {:<8} {}",
                key.access_key_id,
                key.name.as_deref().unwrap_or("-"),
                if key.read_only { "yes" } else { "no" },
                key.scopes.join(",")
            );
        }
        Ok(())
    }
}

fn key_remove(args: KeyRemoveArgs) -> Result<()> {
    let mut keys = load_or_empty(&args.file)?;
    let before = keys.len();
    keys.retain(|key| key.access_key_id != args.access_key_id);
    ensure!(
        keys.len() != before,
        "Access key ID not found: {}",
        args.access_key_id
    );
    validate_keys(&keys)?;
    write_scoped_keys(&args.file, &keys)?;
    if args.json {
        print_json(&serde_json::json!({"removed": args.access_key_id}))
    } else {
        println!(
            "Removed {}. Restart s3lite to apply the change.",
            args.access_key_id
        );
        Ok(())
    }
}

fn key_rotate(args: KeyRemoveArgs) -> Result<()> {
    let mut keys = load_or_empty(&args.file)?;
    let key = keys
        .iter_mut()
        .find(|key| key.access_key_id == args.access_key_id)
        .with_context(|| format!("Access key ID not found: {}", args.access_key_id))?;
    let secret_key = secret();
    check_key(&key.access_key_id, &secret_key)?;
    key.secret_access_key = secret_key.clone();
    validate_keys(&keys)?;
    write_scoped_keys(&args.file, &keys)?;
    if args.json {
        print_json(&serde_json::json!({
            "access_key_id": args.access_key_id,
            "secret_access_key": secret_key,
            "note": "Secret printed once. Restart s3lite to load the rotated key."
        }))
    } else {
        println!("Access key ID: {}", args.access_key_id);
        println!("Secret access key: {secret_key}");
        println!("Restart s3lite to load the rotated key.");
        Ok(())
    }
}

fn upload_records(data: &Path, bucket: Option<&str>) -> Result<Vec<serde_json::Value>> {
    let mut records = Vec::new();
    let root = data.join(".uploads");
    if !root.is_dir() {
        return Ok(records);
    }
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let raw = match fs::read(entry.path().join("upload.json")) {
            Ok(raw) => raw,
            Err(_) => continue,
        };
        let upload: serde_json::Value = serde_json::from_slice(&raw)?;
        if bucket.is_some_and(|bucket| upload["bucket"].as_str() != Some(bucket)) {
            continue;
        }
        let mut record = upload;
        record["upload_id"] =
            serde_json::Value::String(entry.file_name().to_string_lossy().into_owned());
        records.push(record);
    }
    records.sort_by(|left, right| {
        left["bucket"]
            .as_str()
            .cmp(&right["bucket"].as_str())
            .then(left["key"].as_str().cmp(&right["key"].as_str()))
            .then(left["upload_id"].as_str().cmp(&right["upload_id"].as_str()))
    });
    Ok(records)
}

fn uploads_list(args: UploadsListArgs) -> Result<()> {
    let records = upload_records(&args.data, args.bucket.as_deref())?;
    if args.json {
        print_json(&records)
    } else {
        println!(
            "{:<36} {:<24} {:<40} UPLOAD ID",
            "BUCKET", "KEY", "INITIATED"
        );
        for record in records {
            println!(
                "{:<36} {:<24} {:<40} {}",
                record["bucket"].as_str().unwrap_or("?"),
                record["key"].as_str().unwrap_or("?"),
                record["initiated_ms"].as_i64().unwrap_or_default(),
                record["upload_id"].as_str().unwrap_or("?")
            );
        }
        Ok(())
    }
}

fn uploads_abort(args: UploadAbortArgs) -> Result<()> {
    ensure!(args.yes, "Pass --yes to confirm aborting the upload");
    ensure!(
        uuid::Uuid::parse_str(&args.upload_id).is_ok(),
        "Invalid upload ID"
    );
    let path = args.data.join(".uploads").join(&args.upload_id);
    ensure!(path.is_dir(), "Upload not found: {}", args.upload_id);
    fs::remove_dir_all(path)?;
    println!("Aborted {}", args.upload_id);
    Ok(())
}

fn trash_list(args: TrashListArgs) -> Result<()> {
    let store = Store::open_with_trash(&args.data, 1)?;
    let buckets: Vec<String> = match &args.bucket {
        Some(bucket) => vec![bucket.clone()],
        None => store.buckets().into_iter().map(|(name, _)| name).collect(),
    };
    let mut records = Vec::new();
    for bucket in buckets {
        for (key, meta) in store.list_deleted(&bucket) {
            records.push(serde_json::json!({
                "bucket": bucket,
                "key": key,
                "size": meta.size,
                "deleted_ms": meta.deleted_ms,
                "modified_ms": meta.modified_ms,
            }));
        }
    }
    if args.json {
        print_json(&records)
    } else {
        println!("{:<32} {:<48} {:>12} DELETED MS", "BUCKET", "KEY", "BYTES");
        for record in records {
            println!(
                "{:<32} {:<48} {:>12} {}",
                record["bucket"].as_str().unwrap_or("?"),
                record["key"].as_str().unwrap_or("?"),
                record["size"].as_u64().unwrap_or_default(),
                record["deleted_ms"].as_i64().unwrap_or_default()
            );
        }
        Ok(())
    }
}

fn trash_restore(args: TrashRestoreArgs) -> Result<()> {
    let store = Store::open_with_trash(&args.data, 1)?;
    store.restore(&args.bucket, &args.key)?;
    println!("Restored {}/{}", args.bucket, args.key);
    Ok(())
}

fn trash_purge(args: TrashPurgeArgs) -> Result<()> {
    ensure!(
        args.yes,
        "Pass --yes to confirm permanently purging the object"
    );
    let store = Store::open_with_trash(&args.data, 1)?;
    store.purge_deleted(&args.bucket, &args.key)?;
    println!("Purged {}/{}", args.bucket, args.key);
    Ok(())
}

pub async fn run(command: Option<Command>) -> Result<()> {
    match command {
        None => crate::run_server().await,
        Some(Command::Init(args)) => init(args),
        Some(Command::Key(KeyCommand::Add(args))) => key_add(args),
        Some(Command::Key(KeyCommand::List(args))) => key_list(args),
        Some(Command::Key(KeyCommand::Remove(args))) => key_remove(args),
        Some(Command::Key(KeyCommand::Rotate(args))) => key_rotate(args),
        Some(Command::Fsck(args)) => {
            let report = fsck::check(&args.data, args.deep, args.fix)?;
            if args.json {
                print_json(&report)?;
            } else {
                println!(
                    "Objects: {}  Trash: {}  Buckets: {}  Logical bytes: {}  Trash bytes: {}",
                    report.objects,
                    report.deleted_objects,
                    report.buckets,
                    report.bytes,
                    report.deleted_bytes
                );
                println!(
                    "Orphan data: {}  Temp files: {}  Stale uploads: {}",
                    report.orphan_data, report.temp_files, report.stale_uploads
                );
                for kind in [
                    ("missing data", &report.missing_data),
                    ("size mismatch", &report.size_mismatch),
                    ("checksum mismatch", &report.checksum_mismatch),
                    ("invalid metadata", &report.invalid_metadata),
                    ("invalid path", &report.invalid_paths),
                ] {
                    for item in kind.1 {
                        println!("{}: {item}", kind.0);
                    }
                }
                for item in &report.fixed {
                    println!("fixed: {item}");
                }
            }
            if report.ok() {
                Ok(())
            } else {
                bail!("Integrity check failed")
            }
        }
        Some(Command::Stats(args)) => {
            let stats = fsck::stats(&args.data)?;
            if args.json {
                print_json(&stats)
            } else {
                println!(
                    "{:<32} {:>10} {:>16} {:>16} {:>10} {:>16}",
                    "BUCKET", "OBJECTS", "LOGICAL BYTES", "DISK BYTES", "TRASH", "TRASH BYTES"
                );
                for (bucket, stats) in stats.buckets {
                    println!(
                        "{:<32} {:>10} {:>16} {:>16} {:>10} {:>16}",
                        bucket,
                        stats.objects,
                        stats.bytes,
                        stats.disk_bytes,
                        stats.deleted_objects,
                        stats.deleted_bytes
                    );
                }
                println!(
                    "Total: {} objects, {} trash objects, {} logical bytes, {} disk bytes, {} trash bytes",
                    stats.objects,
                    stats.deleted_objects,
                    stats.bytes,
                    stats.disk_bytes,
                    stats.deleted_bytes
                );
                Ok(())
            }
        }
        Some(Command::Uploads(UploadsCommand::List(args))) => uploads_list(args),
        Some(Command::Uploads(UploadsCommand::Abort(args))) => uploads_abort(args),
        Some(Command::Trash(TrashCommand::List(args))) => trash_list(args),
        Some(Command::Trash(TrashCommand::Restore(args))) => trash_restore(args),
        Some(Command::Trash(TrashCommand::Purge(args))) => trash_purge(args),
    }
}
