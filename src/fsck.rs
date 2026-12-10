//! Offline integrity checks and read-only statistics.

use crate::{config::valid_bucket, sigv4::sha256_hex, store::Meta};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime},
};

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub root: String,
    pub buckets: usize,
    pub objects: usize,
    pub bytes: u64,
    pub deleted_objects: usize,
    pub deleted_bytes: u64,
    pub orphan_data: usize,
    pub temp_files: usize,
    pub stale_uploads: usize,
    pub missing_data: Vec<String>,
    pub size_mismatch: Vec<String>,
    pub checksum_mismatch: Vec<String>,
    pub invalid_metadata: Vec<String>,
    pub invalid_paths: Vec<String>,
    pub fixed: Vec<String>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.missing_data.is_empty()
            && self.size_mismatch.is_empty()
            && self.checksum_mismatch.is_empty()
            && self.invalid_metadata.is_empty()
            && self.invalid_paths.is_empty()
    }
}

#[derive(Debug, Default, Serialize)]
pub struct BucketStats {
    pub objects: usize,
    pub bytes: u64,
    pub disk_bytes: u64,
    pub deleted_objects: usize,
    pub deleted_bytes: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct Stats {
    pub buckets: BTreeMap<String, BucketStats>,
    pub objects: usize,
    pub bytes: u64,
    pub disk_bytes: u64,
    pub deleted_objects: usize,
    pub deleted_bytes: u64,
}

fn bucket_dirs(root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut buckets = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() || !valid_bucket(&entry.file_name().to_string_lossy()) {
            continue;
        }
        let dir = entry.path();
        if dir.join(".bucket").is_file() {
            buckets.push((entry.file_name().to_string_lossy().into_owned(), dir));
        }
    }
    buckets.sort();
    Ok(buckets)
}

fn metadata_files(root: &Path) -> Result<Vec<(String, PathBuf, bool)>> {
    let mut files = Vec::new();
    for (bucket, dir) in bucket_dirs(root)? {
        for shard in fs::read_dir(&dir)? {
            let shard = shard?;
            if !shard.file_type()?.is_dir() {
                continue;
            }
            for file in fs::read_dir(shard.path())? {
                let file = file?;
                if matches!(
                    file.path().extension().and_then(|value| value.to_str()),
                    Some("json") | Some("trash")
                ) {
                    let deleted =
                        file.path().extension().and_then(|value| value.to_str()) == Some("trash");
                    files.push((bucket.clone(), file.path(), deleted));
                }
            }
        }
    }
    files.sort();
    Ok(files)
}

fn safe_data_path(root: &Path, bucket: &str, meta: &Meta) -> Option<PathBuf> {
    let relative = Path::new(&meta.data);
    if relative.is_absolute()
        || relative
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return None;
    }
    Some(root.join(bucket).join(relative))
}

fn file_sha256(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 256 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    Ok(hex::encode(hash.finalize()))
}

pub fn check(root: &Path, deep: bool, fix: bool) -> Result<Report> {
    if !root.is_dir() {
        bail!("Data directory does not exist: {}", root.display());
    }
    let mut report = Report {
        root: root.display().to_string(),
        ..Default::default()
    };
    let mut referenced = BTreeSet::new();
    let mut data_files = Vec::new();
    let mut keys = BTreeSet::new();
    let files = metadata_files(root)?;
    report.buckets = files
        .iter()
        .map(|(bucket, _, _)| bucket.clone())
        .collect::<BTreeSet<_>>()
        .len();

    for (bucket, path, deleted) in files {
        let raw = match fs::read(&path) {
            Ok(raw) => raw,
            Err(error) => {
                report
                    .invalid_metadata
                    .push(format!("{}: {error}", path.display()));
                continue;
            }
        };
        let meta: Meta = match serde_json::from_slice(&raw) {
            Ok(meta) => meta,
            Err(error) => {
                report
                    .invalid_metadata
                    .push(format!("{}: {error}", path.display()));
                continue;
            }
        };
        if deleted {
            report.deleted_objects += 1;
            report.deleted_bytes += meta.size;
        } else {
            report.objects += 1;
            report.bytes += meta.size;
        }
        let expected_shard = &sha256_hex(&meta.key)[..2];
        let expected_name = format!(
            "{}.{}",
            sha256_hex(&meta.key),
            if deleted { "trash" } else { "json" }
        );
        if path.file_name().and_then(|value| value.to_str()) != Some(expected_name.as_str())
            || path.parent().and_then(|value| value.file_name())
                != Path::new(expected_shard).file_name()
        {
            report.invalid_paths.push(format!(
                "{}: metadata path does not match key",
                path.display()
            ));
        }
        if !keys.insert((bucket.clone(), meta.key.clone(), deleted)) {
            report
                .invalid_metadata
                .push(format!("{}: duplicate key {}", path.display(), meta.key));
        }
        let Some(data_path) = safe_data_path(root, &bucket, &meta) else {
            report
                .invalid_paths
                .push(format!("{}: unsafe data path", path.display()));
            continue;
        };
        referenced.insert(data_path.clone());
        match fs::metadata(&data_path) {
            Ok(metadata) if metadata.len() == meta.size => {}
            Ok(metadata) => report.size_mismatch.push(format!(
                "{}: metadata={} actual={}",
                data_path.display(),
                meta.size,
                metadata.len()
            )),
            Err(error) => report
                .missing_data
                .push(format!("{}: {error}", data_path.display())),
        }
        if deep && let Some(expected) = &meta.sha256 {
            match file_sha256(&data_path) {
                Ok(actual) if actual == *expected => {}
                Ok(actual) => report.checksum_mismatch.push(format!(
                    "{}: expected={expected} actual={actual}",
                    data_path.display()
                )),
                Err(error) => report
                    .checksum_mismatch
                    .push(format!("{}: {error}", data_path.display())),
            }
        }
    }

    for (bucket, _dir) in bucket_dirs(root)? {
        let dir = root.join(&bucket);
        for shard in fs::read_dir(&dir)? {
            let shard = shard?;
            if !shard.file_type()?.is_dir() {
                continue;
            }
            for file in fs::read_dir(shard.path())? {
                let path = file?.path();
                if path.extension().and_then(|value| value.to_str()) == Some("data") {
                    data_files.push(path);
                }
            }
        }
    }
    for path in data_files {
        if referenced.contains(&path) {
            continue;
        }
        report.orphan_data += 1;
        if fix {
            fs::remove_file(&path)
                .with_context(|| format!("Remove orphan data {}", path.display()))?;
            report.fixed.push(path.display().to_string());
        }
    }

    let tmp = root.join(".tmp");
    if tmp.is_dir() {
        for entry in fs::read_dir(&tmp)? {
            let path = entry?.path();
            report.temp_files += 1;
            if fix {
                if path.is_dir() {
                    fs::remove_dir_all(&path)?;
                } else {
                    fs::remove_file(&path)?;
                }
                report.fixed.push(path.display().to_string());
            }
        }
    }

    let uploads = root.join(".uploads");
    if uploads.is_dir() {
        let cutoff_ms = crate::store::now_ms() - 7 * 24 * 3600 * 1000;
        for entry in fs::read_dir(&uploads)? {
            let path = entry?.path();
            let initiated_ms = fs::read_to_string(path.join("upload.json"))
                .ok()
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                .and_then(|value| value["initiated_ms"].as_i64());
            let stale = initiated_ms.is_some_and(|ms| ms < cutoff_ms)
                || initiated_ms.is_none()
                    && fs::metadata(&path)
                        .and_then(|metadata| metadata.modified())
                        .is_ok_and(|modified| {
                            modified < SystemTime::now() - Duration::from_secs(7 * 24 * 3600)
                        });
            if stale {
                report.stale_uploads += 1;
                if fix {
                    fs::remove_dir_all(&path)?;
                    report.fixed.push(path.display().to_string());
                }
            }
        }
    }

    Ok(report)
}

pub fn stats(root: &Path) -> Result<Stats> {
    if !root.is_dir() {
        bail!("Data directory does not exist: {}", root.display());
    }
    let mut stats = Stats::default();
    for (bucket, path, deleted) in metadata_files(root)? {
        let raw = fs::read(&path).with_context(|| format!("Read metadata {}", path.display()))?;
        let meta: Meta = serde_json::from_slice(&raw)
            .with_context(|| format!("Parse metadata {}", path.display()))?;
        let disk_bytes = safe_data_path(root, &bucket, &meta)
            .and_then(|path| fs::metadata(path).ok())
            .map_or(0, |metadata| metadata.len());
        let entry = stats.buckets.entry(bucket).or_default();
        if deleted {
            entry.deleted_objects += 1;
            entry.deleted_bytes += meta.size;
            stats.deleted_objects += 1;
            stats.deleted_bytes += meta.size;
        } else {
            entry.objects += 1;
            entry.bytes += meta.size;
            stats.objects += 1;
            stats.bytes += meta.size;
        }
        entry.disk_bytes += disk_bytes;
        stats.disk_bytes += disk_bytes;
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsck_reports_and_fixes_orphan_data() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("photos/aa")).unwrap();
        std::fs::write(root.path().join("photos/.bucket"), b"{}").unwrap();
        std::fs::write(root.path().join("photos/aa/orphan.data"), b"orphan").unwrap();
        std::fs::create_dir_all(root.path().join(".tmp")).unwrap();
        std::fs::write(root.path().join(".tmp/interrupted"), b"partial").unwrap();
        let report = check(root.path(), false, false).unwrap();
        assert_eq!(report.orphan_data, 1);
        assert_eq!(report.temp_files, 1);
        assert!(report.ok());
        let report = check(root.path(), false, true).unwrap();
        assert_eq!(report.fixed.len(), 2);
        assert!(!root.path().join("photos/aa/orphan.data").exists());
        assert!(!root.path().join(".tmp/interrupted").exists());
    }
}
