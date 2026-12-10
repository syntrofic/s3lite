//! Local-directory object storage with an in-memory key index.
//!
//! Layout under the data directory:
//! - `<bucket>/.bucket` marks a bucket and records its creation time.
//! - `<bucket>/<aa>/<sha256(key)>.json` holds object metadata; `aa` is the hash prefix.
//! - `<bucket>/<aa>/<sha256(key)>-<uuid>.data` holds the bytes of one object version.
//! - `.tmp/` holds files being written; `.uploads/<id>/` holds multipart uploads.
//!
//! Every version is written to a fresh data file and published by atomically
//! renaming its metadata, so readers never observe a partially written object.

use crate::{checksum, sigv4::sha256_hex};
use anyhow::{Context, Result};
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::{Read, Seek, SeekFrom, Write},
    ops::Bound,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, SystemTime},
};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Attributes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Standard response headers S3 stores with an object, e.g. `cache-control`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// User metadata without the `x-amz-meta-` prefix.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub user: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Meta {
    pub key: String,
    pub size: u64,
    /// Hex ETag without quotes; multipart objects carry a `-N` suffix.
    pub etag: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub checksums: BTreeMap<String, String>,
    pub modified_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_ms: Option<i64>,
    #[serde(flatten)]
    pub attributes: Attributes,
    pub(crate) data: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StoreError {
    NoSuchBucket,
    BucketNotEmpty,
    NoSuchUpload,
    NoSuchKey,
    InvalidRange,
    InvalidPart,
    InvalidPartOrder,
    EntityTooSmall,
    EntityTooLarge,
    KeyExists,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for StoreError {}

struct Bucket {
    created_ms: i64,
    objects: BTreeMap<String, Arc<Meta>>,
}

type BucketObjects = BTreeMap<String, Arc<Meta>>;

pub enum Entry {
    Object(Arc<Meta>),
    Prefix(String),
}

pub struct Listing {
    pub entries: Vec<Entry>,
    pub truncated: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Upload {
    pub bucket: String,
    pub key: String,
    pub initiated_ms: i64,
    pub attributes: Attributes,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Part {
    pub number: u32,
    pub etag: String,
    pub size: u64,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub checksums: BTreeMap<String, String>,
    pub modified_ms: i64,
    file: String,
}

/// A fully written and synced temporary file.
pub struct Written {
    pub path: PathBuf,
    pub size: u64,
    /// Hex MD5 of the content.
    pub etag: String,
    pub sha256: String,
    pub checksums: BTreeMap<String, String>,
}

pub struct Store {
    root: PathBuf,
    index: RwLock<BTreeMap<String, Bucket>>,
    /// Soft-deleted objects, grouped by bucket then key.
    deleted: RwLock<BTreeMap<String, BTreeMap<String, Arc<Meta>>>>,
    /// Serialises metadata publication so the disk and the index agree on the latest version.
    writes: Mutex<()>,
    trash_days: u64,
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn sync_dir(path: &Path) -> std::io::Result<()> {
    fs::File::open(path)?.sync_all()
}

fn write_json_atomic(tmp_dir: &Path, target: &Path, value: &impl Serialize) -> Result<()> {
    let tmp = tmp_dir.join(format!("{}.json", uuid::Uuid::new_v4()));
    let mut file = fs::File::create(&tmp)?;
    file.write_all(&serde_json::to_vec(value)?)?;
    file.sync_all()?;
    drop(file);
    if let Err(error) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(error.into());
    }
    if let Some(parent) = target.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

fn key_paths(key: &str) -> (String, String) {
    let hash = sha256_hex(key);
    (hash[..2].to_owned(), hash)
}

fn is_missing(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
}

impl Store {
    #[cfg(test)]
    pub fn open(root: &Path) -> Result<Self> {
        Self::open_with_trash(root, 0)
    }

    pub fn open_with_trash(root: &Path, trash_days: u64) -> Result<Self> {
        fs::create_dir_all(root).context("Create data directory")?;
        let root = root.canonicalize()?;
        let tmp = root.join(".tmp");
        if tmp.exists() {
            fs::remove_dir_all(&tmp).context("Clear temporary files")?;
        }
        fs::create_dir_all(&tmp)?;
        fs::create_dir_all(root.join(".uploads"))?;
        let mut buckets = BTreeMap::new();
        let mut deleted = BTreeMap::new();
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.')
                || !entry.file_type()?.is_dir()
                || !crate::config::valid_bucket(&name)
            {
                continue;
            }
            let marker = entry.path().join(".bucket");
            let Ok(raw) = fs::read(&marker) else { continue };
            let created_ms = serde_json::from_slice::<serde_json::Value>(&raw)
                .ok()
                .and_then(|value| value["created_ms"].as_i64())
                .unwrap_or_else(now_ms);
            let (objects, removed) = load_bucket(&entry.path())?;
            for (key, meta) in &removed {
                deleted
                    .entry(name.clone())
                    .or_insert_with(BTreeMap::new)
                    .insert(key.clone(), Arc::clone(meta));
            }
            buckets.insert(
                name,
                Bucket {
                    created_ms,
                    objects,
                },
            );
        }
        Ok(Self {
            root,
            index: RwLock::new(buckets),
            deleted: RwLock::new(deleted),
            writes: Mutex::new(()),
            trash_days,
        })
    }

    pub fn temp_path(&self) -> PathBuf {
        self.root
            .join(".tmp")
            .join(uuid::Uuid::new_v4().to_string())
    }

    pub fn object_counts(&self) -> (usize, u64, usize, u64) {
        let index = self.index.read().expect("Index lock");
        let mut objects = 0;
        let mut bytes = 0;
        for bucket in index.values() {
            objects += bucket.objects.len();
            bytes += bucket.objects.values().map(|meta| meta.size).sum::<u64>();
        }
        let deleted = self.deleted.read().expect("Deleted lock");
        let mut deleted_objects = 0;
        let mut deleted_bytes = 0;
        for bucket in deleted.values() {
            deleted_objects += bucket.len();
            deleted_bytes += bucket.values().map(|meta| meta.size).sum::<u64>();
        }
        (objects, bytes, deleted_objects, deleted_bytes)
    }

    pub fn upload_count(&self) -> usize {
        fs::read_dir(self.root.join(".uploads"))
            .map(|entries| entries.filter_map(Result::ok).count())
            .unwrap_or(0)
    }

    pub fn buckets(&self) -> Vec<(String, i64)> {
        let index = self.index.read().expect("Index lock");
        index
            .iter()
            .map(|(name, bucket)| (name.clone(), bucket.created_ms))
            .collect()
    }

    pub fn has_bucket(&self, bucket: &str) -> bool {
        self.index.read().expect("Index lock").contains_key(bucket)
    }

    /// Returns `false` when the bucket already existed.
    pub fn create_bucket(&self, bucket: &str) -> Result<bool> {
        let _writes = self.writes.lock().expect("Write lock");
        if self.has_bucket(bucket) {
            return Ok(false);
        }
        let dir = self.root.join(bucket);
        fs::create_dir_all(&dir)?;
        let created_ms = now_ms();
        write_json_atomic(
            &self.root.join(".tmp"),
            &dir.join(".bucket"),
            &serde_json::json!({ "created_ms": created_ms }),
        )?;
        sync_dir(&self.root)?;
        self.index.write().expect("Index lock").insert(
            bucket.to_owned(),
            Bucket {
                created_ms,
                objects: BTreeMap::new(),
            },
        );
        Ok(true)
    }

    pub fn delete_bucket(&self, bucket: &str) -> Result<()> {
        let _writes = self.writes.lock().expect("Write lock");
        {
            let index = self.index.read().expect("Index lock");
            let found = index.get(bucket).ok_or(StoreError::NoSuchBucket)?;
            if !found.objects.is_empty() {
                return Err(StoreError::BucketNotEmpty.into());
            }
        }
        if self
            .deleted
            .read()
            .expect("Deleted lock")
            .get(bucket)
            .is_some_and(|objects| !objects.is_empty())
        {
            return Err(StoreError::BucketNotEmpty.into());
        }
        if self.uploads_for(bucket)? {
            return Err(StoreError::BucketNotEmpty.into());
        }
        self.index.write().expect("Index lock").remove(bucket);
        self.deleted.write().expect("Deleted lock").remove(bucket);
        fs::remove_dir_all(self.root.join(bucket))?;
        Ok(())
    }

    fn uploads_for(&self, bucket: &str) -> Result<bool> {
        for entry in fs::read_dir(self.root.join(".uploads"))? {
            let path = entry?.path().join("upload.json");
            if let Ok(raw) = fs::read(&path)
                && serde_json::from_slice::<Upload>(&raw)
                    .is_ok_and(|upload| upload.bucket == bucket)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn list_uploads(
        &self,
        bucket: &str,
        prefix: &str,
        after_key: Option<&str>,
        after_id: Option<&str>,
        max: usize,
    ) -> Result<Vec<(String, Upload)>> {
        let mut uploads = Vec::new();
        for entry in fs::read_dir(self.root.join(".uploads"))? {
            let entry = entry?;
            let id = entry.file_name().to_string_lossy().into_owned();
            let raw = match fs::read(entry.path().join("upload.json")) {
                Ok(raw) => raw,
                Err(_) => continue,
            };
            let upload: Upload = match serde_json::from_slice(&raw) {
                Ok(upload) => upload,
                Err(_) => continue,
            };
            if upload.bucket != bucket || !upload.key.starts_with(prefix) {
                continue;
            }
            if let Some(after_key) = after_key
                && (upload.key.as_str() < after_key
                    || (upload.key.as_str() == after_key
                        && after_id.is_some_and(|after_id| id.as_str() <= after_id)))
            {
                continue;
            }
            uploads.push((id, upload));
        }
        uploads.sort_by(|(left_id, left), (right_id, right)| {
            left.key.cmp(&right.key).then(left_id.cmp(right_id))
        });
        uploads.truncate(max);
        Ok(uploads)
    }

    pub fn head(&self, bucket: &str, key: &str) -> Result<Option<Arc<Meta>>> {
        let index = self.index.read().expect("Index lock");
        let found = index.get(bucket).ok_or(StoreError::NoSuchBucket)?;
        Ok(found.objects.get(key).cloned())
    }

    pub fn data_path(&self, bucket: &str, meta: &Meta) -> PathBuf {
        self.root.join(bucket).join(&meta.data)
    }

    /// Copy an object or byte range into a fully written temporary file.
    pub fn copy_to_temp(
        &self,
        source_bucket: &str,
        source_key: &str,
        temp: &Path,
        range: Option<(u64, u64)>,
    ) -> Result<Written> {
        let meta = self
            .head(source_bucket, source_key)?
            .ok_or(StoreError::NoSuchKey)?;
        let mut input = fs::File::open(self.data_path(source_bucket, &meta))?;
        let (_, length) = match range {
            Some((start, end)) => {
                if start > end || end >= meta.size {
                    return Err(StoreError::InvalidRange.into());
                }
                input.seek(SeekFrom::Start(start))?;
                (start, end - start + 1)
            }
            None => (0, meta.size),
        };
        let mut output = fs::File::create(temp)?;
        let mut md5 = Md5::new();
        let mut sha256 = Sha256::new();
        let mut checksum_values = checksum::Checksums::default();
        let mut remaining = length;
        let mut buffer = vec![0; 256 * 1024];
        while remaining > 0 {
            let want = remaining.min(buffer.len() as u64) as usize;
            let read = input.read(&mut buffer[..want])?;
            if read == 0 {
                anyhow::bail!("Source object ended before the requested range was copied");
            }
            output.write_all(&buffer[..read])?;
            md5.update(&buffer[..read]);
            sha256.update(&buffer[..read]);
            checksum_values.update(&buffer[..read]);
            remaining -= read as u64;
        }
        output.sync_all()?;
        Ok(Written {
            path: temp.to_owned(),
            size: length,
            etag: hex::encode(md5.finalize()),
            sha256: hex::encode(sha256.finalize()),
            checksums: checksum_values.finish(),
        })
    }

    pub fn copy_object(
        &self,
        source_bucket: &str,
        source_key: &str,
        destination_bucket: &str,
        destination_key: &str,
        attributes: Attributes,
    ) -> Result<Arc<Meta>> {
        let temp = self.temp_path();
        let written = match self.copy_to_temp(source_bucket, source_key, &temp, None) {
            Ok(written) => written,
            Err(error) => {
                let _ = fs::remove_file(temp);
                return Err(error);
            }
        };
        self.publish(destination_bucket, destination_key, written, attributes)
    }

    /// Publish a fully written and synced temporary file as the latest version of `key`.
    pub fn publish(
        &self,
        bucket: &str,
        key: &str,
        written: Written,
        attributes: Attributes,
    ) -> Result<Arc<Meta>> {
        let Written {
            path: temp,
            size,
            etag,
            sha256,
            checksums,
        } = written;
        let (shard, hash) = key_paths(key);
        let bucket_dir = self.root.join(bucket);
        let data = format!("{shard}/{hash}-{}.data", uuid::Uuid::new_v4());
        let meta = Arc::new(Meta {
            key: key.to_owned(),
            size,
            etag,
            sha256: Some(sha256),
            checksums,
            modified_ms: now_ms(),
            deleted_ms: None,
            attributes,
            data,
        });
        let _writes = self.writes.lock().expect("Write lock");
        if !self.has_bucket(bucket) {
            let _ = fs::remove_file(temp);
            return Err(StoreError::NoSuchBucket.into());
        }
        fs::create_dir_all(bucket_dir.join(&shard))?;
        let data_path = bucket_dir.join(&meta.data);
        if let Err(error) = fs::rename(&temp, &data_path) {
            let _ = fs::remove_file(temp);
            return Err(error.into());
        }
        if let Err(error) = write_json_atomic(
            &self.root.join(".tmp"),
            &bucket_dir.join(format!("{shard}/{hash}.json")),
            meta.as_ref(),
        ) {
            let _ = fs::remove_file(&data_path);
            return Err(error);
        }
        let previous = self
            .index
            .write()
            .expect("Index lock")
            .get_mut(bucket)
            .and_then(|found| found.objects.insert(key.to_owned(), Arc::clone(&meta)));
        if let Some(previous) = previous {
            let _ = fs::remove_file(bucket_dir.join(&previous.data));
        }
        Ok(meta)
    }

    fn metadata_path(&self, bucket: &str, key: &str, extension: &str) -> PathBuf {
        let (shard, hash) = key_paths(key);
        self.root
            .join(bucket)
            .join(shard)
            .join(format!("{hash}.{extension}"))
    }

    /// Delete an object. Missing objects are not an error, as in S3.
    /// When trash is enabled, the object is hidden from S3 and retained for offline restore.
    pub fn delete(&self, bucket: &str, key: &str) -> Result<()> {
        let _writes = self.writes.lock().expect("Write lock");
        let meta = self
            .index
            .read()
            .expect("Index lock")
            .get(bucket)
            .ok_or(StoreError::NoSuchBucket)?
            .objects
            .get(key)
            .cloned();
        let Some(mut meta) = meta else {
            return Ok(());
        };
        let active_path = self.metadata_path(bucket, key, "json");
        if self.trash_days > 0 {
            let deleted_ms = now_ms();
            Arc::make_mut(&mut meta).deleted_ms = Some(deleted_ms);
            let trash_path = self.metadata_path(bucket, key, "trash");
            write_json_atomic(&self.root.join(".tmp"), &trash_path, meta.as_ref())?;
            if let Err(error) = fs::remove_file(&active_path) {
                let _ = fs::remove_file(&trash_path);
                return Err(error.into());
            }
            self.index
                .write()
                .expect("Index lock")
                .get_mut(bucket)
                .expect("Bucket exists")
                .objects
                .remove(key);
            self.deleted
                .write()
                .expect("Deleted lock")
                .entry(bucket.to_owned())
                .or_default()
                .insert(key.to_owned(), meta);
        } else {
            self.delete_permanent_locked(bucket, key, meta)?;
        }
        Ok(())
    }

    fn delete_permanent_locked(&self, bucket: &str, key: &str, meta: Arc<Meta>) -> Result<()> {
        let active_path = self.metadata_path(bucket, key, "json");
        match fs::remove_file(&active_path) {
            Err(error) if !is_missing(&error) => return Err(error.into()),
            _ => {}
        }
        let _ = fs::remove_file(self.data_path(bucket, &meta));
        self.index
            .write()
            .expect("Index lock")
            .get_mut(bucket)
            .expect("Bucket exists")
            .objects
            .remove(key);
        Ok(())
    }

    /// Permanently delete an active object, bypassing the trash.
    pub fn delete_permanent(&self, bucket: &str, key: &str) -> Result<()> {
        let _writes = self.writes.lock().expect("Write lock");
        let meta = self
            .index
            .read()
            .expect("Index lock")
            .get(bucket)
            .ok_or(StoreError::NoSuchBucket)?
            .objects
            .get(key)
            .cloned();
        if let Some(meta) = meta {
            self.delete_permanent_locked(bucket, key, meta)?;
        }
        Ok(())
    }

    /// Restore a soft-deleted object. Refuses to overwrite an active object.
    pub fn restore(&self, bucket: &str, key: &str) -> Result<()> {
        let _writes = self.writes.lock().expect("Write lock");
        if self
            .index
            .read()
            .expect("Index lock")
            .get(bucket)
            .is_some_and(|entry| entry.objects.contains_key(key))
        {
            return Err(StoreError::KeyExists.into());
        }
        let mut meta = self
            .deleted
            .read()
            .expect("Deleted lock")
            .get(bucket)
            .and_then(|objects| objects.get(key))
            .cloned()
            .ok_or(StoreError::NoSuchKey)?;
        Arc::make_mut(&mut meta).deleted_ms = None;
        let active_path = self.metadata_path(bucket, key, "json");
        let trash_path = self.metadata_path(bucket, key, "trash");
        write_json_atomic(&self.root.join(".tmp"), &active_path, meta.as_ref())?;
        if let Err(error) = fs::remove_file(&trash_path) {
            let _ = fs::remove_file(&active_path);
            return Err(error.into());
        }
        self.deleted
            .write()
            .expect("Deleted lock")
            .get_mut(bucket)
            .expect("Deleted bucket exists")
            .remove(key);
        self.index
            .write()
            .expect("Index lock")
            .get_mut(bucket)
            .expect("Bucket exists")
            .objects
            .insert(key.to_owned(), meta);
        Ok(())
    }

    /// Permanently remove a soft-deleted object.
    pub fn purge_deleted(&self, bucket: &str, key: &str) -> Result<()> {
        let _writes = self.writes.lock().expect("Write lock");
        let meta = self
            .deleted
            .read()
            .expect("Deleted lock")
            .get(bucket)
            .and_then(|objects| objects.get(key))
            .cloned()
            .ok_or(StoreError::NoSuchKey)?;
        let trash_path = self.metadata_path(bucket, key, "trash");
        match fs::remove_file(&trash_path) {
            Err(error) if !is_missing(&error) => return Err(error.into()),
            _ => {}
        }
        let _ = fs::remove_file(self.data_path(bucket, &meta));
        self.deleted
            .write()
            .expect("Deleted lock")
            .get_mut(bucket)
            .expect("Deleted bucket exists")
            .remove(key);
        Ok(())
    }

    pub fn list_deleted(&self, bucket: &str) -> Vec<(String, Arc<Meta>)> {
        self.deleted
            .read()
            .expect("Deleted lock")
            .get(bucket)
            .map(|objects| {
                objects
                    .iter()
                    .map(|(key, meta)| (key.clone(), Arc::clone(meta)))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn expire_trash(&self, days: u64) -> Result<usize> {
        if days == 0 {
            return Ok(0);
        }
        let cutoff = now_ms() - (days as i128 * 24 * 3600 * 1000).min(i64::MAX as i128) as i64;
        let expired: Vec<(String, String)> = self
            .deleted
            .read()
            .expect("Deleted lock")
            .iter()
            .flat_map(|(bucket, objects)| {
                objects
                    .iter()
                    .filter(|(_, meta)| meta.deleted_ms.is_some_and(|deleted| deleted < cutoff))
                    .map(move |(key, _)| (bucket.clone(), key.clone()))
            })
            .collect();
        let mut removed = 0;
        for (bucket, key) in expired {
            self.purge_deleted(&bucket, &key)?;
            removed += 1;
        }
        Ok(removed)
    }

    pub fn expire_objects(&self, rules: &[crate::config::LifecycleRule]) -> Result<usize> {
        let now = now_ms();
        let mut expired = Vec::new();
        for rule in rules {
            let cutoff =
                now - (rule.expire_days as i128 * 24 * 3600 * 1000).min(i64::MAX as i128) as i64;
            if let Some(bucket) = self.index.read().expect("Index lock").get(&rule.bucket) {
                for (key, meta) in &bucket.objects {
                    if key.starts_with(&rule.prefix) && meta.modified_ms < cutoff {
                        expired.push((rule.bucket.clone(), key.clone()));
                    }
                }
            }
        }
        let mut removed = 0;
        for (bucket, key) in expired {
            self.delete_permanent(&bucket, &key)?;
            removed += 1;
        }
        Ok(removed)
    }

    /// List keys after `after` (exclusive) with `prefix`, rolling keys up to common prefixes on `delimiter`.
    /// `after_prefix` marks `after` as a common prefix returned earlier, so all keys below it are skipped.
    pub fn list(
        &self,
        bucket: &str,
        prefix: &str,
        after: Option<&str>,
        after_prefix: bool,
        delimiter: Option<&str>,
        max: usize,
    ) -> Result<Listing> {
        let index = self.index.read().expect("Index lock");
        let found = index.get(bucket).ok_or(StoreError::NoSuchBucket)?;
        let mut entries = Vec::new();
        let start = match after {
            Some(after) if after >= prefix => Bound::Excluded(after.to_owned()),
            _ => Bound::Included(prefix.to_owned()),
        };
        let mut last_prefix: Option<String> = after.filter(|_| after_prefix).map(str::to_owned);
        let mut truncated = false;
        for (key, meta) in found.objects.range((start, Bound::Unbounded)) {
            if !key.starts_with(prefix) {
                break;
            }
            if let Some(common) = &last_prefix
                && key.starts_with(common.as_str())
            {
                continue;
            }
            let rolled = delimiter.filter(|d| !d.is_empty()).and_then(|d| {
                key[prefix.len()..]
                    .find(d)
                    .map(|at| key[..prefix.len() + at + d.len()].to_owned())
            });
            if entries.len() >= max {
                truncated = true;
                break;
            }
            match rolled {
                Some(common) => {
                    last_prefix = Some(common.clone());
                    entries.push(Entry::Prefix(common));
                }
                None => entries.push(Entry::Object(Arc::clone(meta))),
            }
        }
        Ok(Listing { entries, truncated })
    }

    fn upload_dir(&self, id: &str) -> Result<PathBuf> {
        if uuid::Uuid::parse_str(id).map(|value| value.to_string()) != Ok(id.to_owned()) {
            return Err(StoreError::NoSuchUpload.into());
        }
        Ok(self.root.join(".uploads").join(id))
    }

    pub fn create_upload(&self, bucket: &str, key: &str, attributes: Attributes) -> Result<String> {
        if !self.has_bucket(bucket) {
            return Err(StoreError::NoSuchBucket.into());
        }
        let id = uuid::Uuid::new_v4().to_string();
        let dir = self.upload_dir(&id)?;
        fs::create_dir(&dir)?;
        let upload = Upload {
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            initiated_ms: now_ms(),
            attributes,
        };
        write_json_atomic(&self.root.join(".tmp"), &dir.join("upload.json"), &upload)?;
        Ok(id)
    }

    pub fn upload(&self, bucket: &str, key: &str, id: &str) -> Result<Upload> {
        let raw = fs::read(self.upload_dir(id)?.join("upload.json")).map_err(|error| {
            if is_missing(&error) {
                anyhow::Error::from(StoreError::NoSuchUpload)
            } else {
                error.into()
            }
        })?;
        let upload: Upload = serde_json::from_slice(&raw)?;
        if upload.bucket != bucket || upload.key != key {
            return Err(StoreError::NoSuchUpload.into());
        }
        Ok(upload)
    }

    pub fn put_part(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        number: u32,
        written: Written,
    ) -> Result<Part> {
        let Written {
            path: temp,
            size,
            etag,
            sha256,
            checksums,
        } = written;
        let temp = temp.as_path();
        let result = (|| {
            self.upload(bucket, key, id)?;
            let dir = self.upload_dir(id)?;
            let file = format!("{number}-{}.part", uuid::Uuid::new_v4());
            fs::rename(temp, dir.join(&file))?;
            let part = Part {
                number,
                etag,
                size,
                sha256: Some(sha256),
                checksums,
                modified_ms: now_ms(),
                file,
            };
            let _writes = self.writes.lock().expect("Write lock");
            let previous = read_part(&dir, number);
            write_json_atomic(
                &self.root.join(".tmp"),
                &dir.join(format!("{number}.json")),
                &part,
            )?;
            if let Some(previous) = previous {
                let _ = fs::remove_file(dir.join(previous.file));
            }
            Ok(part)
        })();
        let _ = fs::remove_file(temp);
        result
    }

    pub fn parts(&self, bucket: &str, key: &str, id: &str) -> Result<Vec<Part>> {
        self.upload(bucket, key, id)?;
        let dir = self.upload_dir(id)?;
        let mut parts = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if let Some(number) = name
                .strip_suffix(".json")
                .and_then(|value| value.parse::<u32>().ok())
                && let Some(part) = read_part(&dir, number)
            {
                parts.push(part);
            }
        }
        parts.sort_by_key(|part| part.number);
        Ok(parts)
    }

    pub fn abort_upload(&self, bucket: &str, key: &str, id: &str) -> Result<()> {
        self.upload(bucket, key, id)?;
        fs::remove_dir_all(self.upload_dir(id)?)?;
        Ok(())
    }

    /// Assemble the listed parts into one object. `requested` holds part numbers and ETags without quotes.
    pub fn complete_upload(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        requested: &[(u32, String)],
        min_part: u64,
        max_object: u64,
    ) -> Result<Arc<Meta>> {
        let upload = self.upload(bucket, key, id)?;
        if requested.is_empty() {
            return Err(StoreError::InvalidPart.into());
        }
        let available: BTreeMap<u32, Part> = self
            .parts(bucket, key, id)?
            .into_iter()
            .map(|part| (part.number, part))
            .collect();
        let dir = self.upload_dir(id)?;
        let mut chosen = Vec::with_capacity(requested.len());
        let mut previous = 0;
        for (number, etag) in requested {
            if *number <= previous {
                return Err(StoreError::InvalidPartOrder.into());
            }
            previous = *number;
            let part = available
                .get(number)
                .filter(|part| part.etag == *etag)
                .ok_or(StoreError::InvalidPart)?;
            chosen.push(part.clone());
        }
        if chosen[..chosen.len() - 1]
            .iter()
            .any(|part| part.size < min_part)
        {
            return Err(StoreError::EntityTooSmall.into());
        }
        let total: u64 = chosen.iter().map(|part| part.size).sum();
        if total > max_object {
            return Err(StoreError::EntityTooLarge.into());
        }
        let temp = self.temp_path();
        let mut combined = Md5::new();
        let mut content_sha256 = Sha256::new();
        let mut checksum_values = checksum::Checksums::default();
        let mut assemble = || -> Result<()> {
            let mut output = fs::File::create(&temp)?;
            let mut buffer = vec![0; 256 * 1024];
            for part in &chosen {
                let mut input = fs::File::open(dir.join(&part.file))?;
                loop {
                    let read = input.read(&mut buffer)?;
                    if read == 0 {
                        break;
                    }
                    output.write_all(&buffer[..read])?;
                    content_sha256.update(&buffer[..read]);
                    checksum_values.update(&buffer[..read]);
                }
                combined.update(hex::decode(&part.etag)?);
            }
            output.sync_all()?;
            Ok(())
        };
        if let Err(error) = assemble() {
            let _ = fs::remove_file(&temp);
            return Err(error);
        }
        let etag = format!("{}-{}", hex::encode(combined.finalize()), chosen.len());
        let meta = self.publish(
            bucket,
            key,
            Written {
                path: temp,
                size: total,
                etag,
                sha256: hex::encode(content_sha256.finalize()),
                checksums: checksum_values.finish(),
            },
            upload.attributes,
        )?;
        let _ = fs::remove_dir_all(&dir);
        Ok(meta)
    }

    /// Remove multipart uploads that were started before `max_age` ago.
    pub fn expire_uploads(&self, max_age: Duration) -> Result<usize> {
        let cutoff = now_ms() - max_age.as_millis() as i64;
        let mut removed = 0;
        for entry in fs::read_dir(self.root.join(".uploads"))? {
            let path = entry?.path();
            let stale = match fs::read(path.join("upload.json")) {
                Ok(raw) => serde_json::from_slice::<Upload>(&raw)
                    .map_or(true, |upload| upload.initiated_ms < cutoff),
                Err(_) => fs::metadata(&path)
                    .and_then(|meta| meta.modified())
                    .is_ok_and(|modified| modified < SystemTime::now() - max_age),
            };
            if stale && fs::remove_dir_all(&path).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

fn read_part(dir: &Path, number: u32) -> Option<Part> {
    fs::read(dir.join(format!("{number}.json")))
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
}

fn load_bucket(dir: &Path) -> Result<(BucketObjects, BucketObjects)> {
    let mut objects = BTreeMap::new();
    let mut deleted = BTreeMap::new();
    let mut referenced = HashSet::new();
    let mut data_files = Vec::new();
    for shard in fs::read_dir(dir)? {
        let shard = shard?;
        if !shard.file_type()?.is_dir() {
            continue;
        }
        for file in fs::read_dir(shard.path())? {
            let path = file?.path();
            let extension = path.extension().and_then(|value| value.to_str());
            if !matches!(extension, Some("json") | Some("trash")) {
                if extension == Some("data") {
                    data_files.push(path);
                }
                continue;
            }
            let meta: Meta = serde_json::from_slice(&fs::read(&path)?)
                .with_context(|| format!("Read object metadata {}", path.display()))?;
            let data_path = dir.join(&meta.data);
            if !data_path.is_file() {
                anyhow::bail!(
                    "Object metadata {} points to missing data {}; run s3lite fsck and restore from backup",
                    path.display(),
                    data_path.display()
                );
            }
            referenced.insert(data_path);
            if extension == Some("json") {
                if deleted.remove(&meta.key).is_some() {
                    let _ = fs::remove_file(path.with_extension("trash"));
                }
                objects.insert(meta.key.clone(), Arc::new(meta));
            } else {
                if objects.contains_key(&meta.key) {
                    let _ = fs::remove_file(&path);
                } else {
                    deleted.insert(meta.key.clone(), Arc::new(meta));
                }
            }
        }
    }
    for path in data_files {
        if !referenced.contains(&path) {
            // Left behind by a crash between data and metadata publication.
            let _ = fs::remove_file(path);
        }
    }
    Ok((objects, deleted))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(store: &Store, key: &str, body: &[u8]) -> Arc<Meta> {
        let temp = store.temp_path();
        fs::write(&temp, body).unwrap();
        let etag = hex::encode(Md5::digest(body));
        let sha256 = hex::encode(Sha256::digest(body));
        let mut checksum_values = checksum::Checksums::default();
        checksum_values.update(body);
        store
            .publish(
                "photos",
                key,
                Written {
                    path: temp,
                    size: body.len() as u64,
                    etag,
                    sha256,
                    checksums: checksum_values.finish(),
                },
                Attributes::default(),
            )
            .unwrap()
    }

    fn names(listing: &Listing) -> Vec<String> {
        listing
            .entries
            .iter()
            .map(|entry| match entry {
                Entry::Object(meta) => meta.key.clone(),
                Entry::Prefix(prefix) => format!("{prefix}*"),
            })
            .collect()
    }

    #[test]
    fn publishes_overwrites_lists_and_reloads() {
        let root = std::env::temp_dir().join(format!("s3lite-store-{}", uuid::Uuid::new_v4()));
        let store = Store::open(&root).unwrap();
        assert!(store.create_bucket("photos").unwrap());
        assert!(!store.create_bucket("photos").unwrap());
        for key in ["a/1.jpg", "a/2.jpg", "b/1.jpg", "c.jpg"] {
            put(&store, key, key.as_bytes());
        }
        let first = put(&store, "c.jpg", b"first");
        let second = put(&store, "c.jpg", b"second");
        assert!(!store.data_path("photos", &first).exists());
        assert_eq!(
            fs::read(store.data_path("photos", &second)).unwrap(),
            b"second"
        );

        let all = store
            .list("photos", "", None, false, Some("/"), 10)
            .unwrap();
        assert_eq!(names(&all), ["a/*", "b/*", "c.jpg"]);
        let page = store.list("photos", "", None, false, Some("/"), 1).unwrap();
        assert!(page.truncated);
        let next = store
            .list("photos", "", Some("a/"), true, Some("/"), 1)
            .unwrap();
        assert_eq!(names(&next), ["b/*"]);
        let nested = store
            .list("photos", "a/", Some("a/1.jpg"), false, None, 10)
            .unwrap();
        assert_eq!(names(&nested), ["a/2.jpg"]);

        store.delete("photos", "a/1.jpg").unwrap();
        store.delete("photos", "missing").unwrap();
        assert_eq!(
            store
                .delete_bucket("photos")
                .unwrap_err()
                .downcast::<StoreError>()
                .unwrap(),
            StoreError::BucketNotEmpty
        );
        drop(store);

        let reopened = Store::open(&root).unwrap();
        let keys = names(&reopened.list("photos", "", None, false, None, 10).unwrap());
        assert_eq!(keys, ["a/2.jpg", "b/1.jpg", "c.jpg"]);
        assert_eq!(reopened.head("photos", "c.jpg").unwrap().unwrap().size, 6);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn startup_cleans_orphans_but_refuses_missing_object_data() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(root.path()).unwrap();
        store.create_bucket("photos").unwrap();
        fs::create_dir_all(root.path().join("photos/aa")).unwrap();
        fs::write(root.path().join("photos/aa/orphan.data"), b"partial").unwrap();
        fs::write(store.temp_path(), b"interrupted").unwrap();
        drop(store);
        let store = Store::open(root.path()).unwrap();
        assert!(!root.path().join("photos/aa/orphan.data").exists());
        let meta = put(&store, "important.jpg", b"important");
        let data = store.data_path("photos", &meta);
        drop(store);
        fs::remove_file(data).unwrap();
        let error = Store::open(root.path()).err().unwrap();
        assert!(error.to_string().contains("missing data"));
    }

    #[test]
    fn trash_restore_and_expiry_work() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open_with_trash(root.path(), 1).unwrap();
        store.create_bucket("photos").unwrap();
        let meta = put(&store, "trash.jpg", b"recover");
        store.delete("photos", "trash.jpg").unwrap();
        assert!(store.head("photos", "trash.jpg").unwrap().is_none());
        assert_eq!(store.list_deleted("photos").len(), 1);
        store.restore("photos", "trash.jpg").unwrap();
        assert_eq!(
            store.head("photos", "trash.jpg").unwrap().unwrap().size,
            meta.size
        );
        store.delete("photos", "trash.jpg").unwrap();
        let trash_path = store.metadata_path("photos", "trash.jpg", "trash");
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&trash_path).unwrap()).unwrap();
        value["deleted_ms"] = serde_json::json!(0);
        fs::write(&trash_path, serde_json::to_vec(&value).unwrap()).unwrap();
        drop(store);
        let store = Store::open_with_trash(root.path(), 1).unwrap();
        assert_eq!(store.expire_trash(1).unwrap(), 1);
        assert!(store.list_deleted("photos").is_empty());
        assert!(!root.path().join("photos").join(&meta.data).exists());
    }

    #[test]
    fn lifecycle_permanently_expires_matching_objects() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(root.path()).unwrap();
        store.create_bucket("photos").unwrap();
        put(&store, "tmp/old.jpg", b"old");
        put(&store, "keep.jpg", b"keep");
        let path = store.metadata_path("photos", "tmp/old.jpg", "json");
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        value["modified_ms"] = serde_json::json!(0);
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        drop(store);
        let store = Store::open(root.path()).unwrap();
        let removed = store
            .expire_objects(&[crate::config::LifecycleRule {
                bucket: "photos".to_owned(),
                prefix: "tmp/".to_owned(),
                expire_days: 1,
            }])
            .unwrap();
        assert_eq!(removed, 1);
        assert!(store.head("photos", "tmp/old.jpg").unwrap().is_none());
        assert!(store.head("photos", "keep.jpg").unwrap().is_some());
    }

    #[test]
    fn assembles_multipart_uploads_with_s3_etags() {
        let root = std::env::temp_dir().join(format!("s3lite-store-{}", uuid::Uuid::new_v4()));
        let store = Store::open(&root).unwrap();
        store.create_bucket("photos").unwrap();
        let id = store
            .create_upload("photos", "big.bin", Attributes::default())
            .unwrap();
        let mut etags = Vec::new();
        for (number, body) in [(1, vec![1u8; 8]), (2, vec![2u8; 3])] {
            let temp = store.temp_path();
            fs::write(&temp, &body).unwrap();
            let etag = hex::encode(Md5::digest(&body));
            let sha256 = hex::encode(Sha256::digest(&body));
            let mut checksum_values = checksum::Checksums::default();
            checksum_values.update(&body);
            store
                .put_part(
                    "photos",
                    "big.bin",
                    &id,
                    number,
                    Written {
                        path: temp,
                        size: body.len() as u64,
                        etag: etag.clone(),
                        sha256,
                        checksums: checksum_values.finish(),
                    },
                )
                .unwrap();
            etags.push((number, etag));
        }
        assert_eq!(
            store
                .complete_upload("photos", "big.bin", &id, &etags, 16, u64::MAX)
                .unwrap_err()
                .downcast::<StoreError>()
                .unwrap(),
            StoreError::EntityTooSmall
        );
        let meta = store
            .complete_upload("photos", "big.bin", &id, &etags, 8, u64::MAX)
            .unwrap();
        assert_eq!(meta.size, 11);
        assert!(meta.etag.ends_with("-2"));
        let mut expected = Md5::new();
        for (_, etag) in &etags {
            expected.update(hex::decode(etag).unwrap());
        }
        assert_eq!(meta.etag, format!("{}-2", hex::encode(expected.finalize())));
        assert!(store.upload("photos", "big.bin", &id).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
