use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{HashMap, HashSet},
    env,
    net::SocketAddr,
    path::PathBuf,
    str::FromStr,
};

#[derive(Clone, Debug, serde::Deserialize)]
pub struct LifecycleRule {
    pub bucket: String,
    pub prefix: String,
    pub expire_days: u64,
}

#[derive(Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub data: PathBuf,
    pub region: String,
    /// Access key ID to secret access key.
    pub credentials: HashMap<String, String>,
    /// Access keys limited to GET and HEAD requests.
    pub read_only: HashSet<String>,
    /// Access keys limited to objects under `bucket/prefix` scopes (from S3LITE_SCOPED_KEYS_FILE).
    pub scopes: HashMap<String, Vec<Scope>>,
    pub buckets: Vec<String>,
    pub public_buckets: Vec<String>,
    pub cors_origins: Vec<String>,
    pub max_object_bytes: u64,
    pub min_part_bytes: u64,
    /// Soft-delete retention in days. Zero disables the trash.
    pub trash_days: u64,
    pub lifecycle: Vec<LifecycleRule>,
    pub maintenance_interval_secs: u64,
    pub metrics_enabled: bool,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("data", &self.data)
            .field("region", &self.region)
            .field("access_keys", &self.credentials.len())
            .field("read_only_keys", &self.read_only.len())
            .field("scoped_keys", &self.scopes.len())
            .field("buckets", &self.buckets)
            .field("public_buckets", &self.public_buckets)
            .field("trash_days", &self.trash_days)
            .field("lifecycle_rules", &self.lifecycle.len())
            .finish_non_exhaustive()
    }
}

fn var<T: FromStr>(key: &str, default: T) -> Result<T>
where
    T::Err: std::error::Error + Send + Sync + 'static,
{
    match env::var(key) {
        Ok(value) if !value.is_empty() => value.parse().with_context(|| format!("Invalid {key}")),
        Ok(_) | Err(env::VarError::NotPresent) => Ok(default),
        Err(error) => Err(error.into()),
    }
}

fn list(key: &str) -> Vec<String> {
    env::var(key)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

fn secret(key: &str) -> Result<Option<String>> {
    if let Some(path) = env::var_os(format!("{key}_FILE")) {
        let value = std::fs::read_to_string(&path).with_context(|| format!("Read {key}_FILE"))?;
        return Ok(Some(value.trim_end_matches(['\r', '\n']).to_owned()));
    }
    Ok(env::var(key).ok().filter(|value| !value.is_empty()))
}

/// One `bucket/prefix` grant of a scoped key. An empty prefix grants the whole bucket.
#[derive(Clone, Debug, PartialEq)]
pub struct Scope {
    pub bucket: String,
    pub prefix: String,
}

impl Scope {
    pub fn covers(&self, bucket: &str, key: &str) -> bool {
        self.bucket == bucket && key.starts_with(&self.prefix)
    }
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScopedKey {
    pub(crate) access_key_id: String,
    pub(crate) secret_access_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) read_only: bool,
    pub(crate) scopes: Vec<String>,
}

pub(crate) fn check_key(access: &str, secret: &str) -> Result<()> {
    ensure!(
        (3..=128).contains(&access.len())
            && access.bytes().all(|b| b.is_ascii_graphic() && b != b'/'),
        "Access key IDs must be 3-128 printable characters without '/'"
    );
    ensure!(
        secret.len() >= 8,
        "Secret access keys must have at least 8 characters"
    );
    Ok(())
}

pub(crate) fn load_scoped_keys(path: &std::path::Path) -> Result<Vec<ScopedKey>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("Read {}", path.display()))?;
    serde_json::from_str(&text).context("Parse scoped keys file")
}

pub(crate) fn write_scoped_keys(path: &std::path::Path, keys: &[ScopedKey]) -> Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;
    let temp = parent.join(format!(".{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        serde_json::to_writer_pretty(&mut file, keys)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temp);
    }
    result
}

/// Parse the JSON array of scoped keys. Scopes look like `bucket/` or `bucket/some/prefix/`.
pub fn parse_scoped_keys(
    text: &str,
    credentials: &mut HashMap<String, String>,
    read_only: &mut HashSet<String>,
) -> Result<HashMap<String, Vec<Scope>>> {
    let keys: Vec<ScopedKey> =
        serde_json::from_str(text).context("Invalid S3LITE_SCOPED_KEYS_FILE")?;
    let mut scopes = HashMap::new();
    for key in keys {
        check_key(&key.access_key_id, &key.secret_access_key)?;
        ensure!(
            !credentials.contains_key(&key.access_key_id),
            "Access key IDs must be unique"
        );
        ensure!(
            !key.scopes.is_empty(),
            "A scoped key needs at least one scope"
        );
        let mut parsed = Vec::new();
        for scope in &key.scopes {
            let (bucket, prefix) = scope
                .split_once('/')
                .context("Scopes look like bucket/prefix")?;
            ensure!(valid_bucket(bucket), "Invalid bucket name in a scope");
            parsed.push(Scope {
                bucket: bucket.to_owned(),
                prefix: prefix.to_owned(),
            });
        }
        if key.read_only {
            read_only.insert(key.access_key_id.clone());
        }
        credentials.insert(key.access_key_id.clone(), key.secret_access_key);
        scopes.insert(key.access_key_id, parsed);
    }
    Ok(scopes)
}

pub fn valid_bucket(name: &str) -> bool {
    (3..=63).contains(&name.len())
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'.'
        })
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.as_bytes()[name.len() - 1].is_ascii_alphanumeric()
        && !name.contains("..")
}

impl Config {
    pub fn load() -> Result<Self> {
        let mut credentials = HashMap::new();
        let access_key = secret("S3LITE_ACCESS_KEY_ID")?;
        let secret_key = secret("S3LITE_SECRET_ACCESS_KEY")?;
        match (access_key, secret_key) {
            (Some(access), Some(secret)) => {
                ensure!(
                    (3..=128).contains(&access.len())
                        && access.bytes().all(|b| b.is_ascii_graphic() && b != b'/'),
                    "S3LITE_ACCESS_KEY_ID must be 3-128 printable characters without '/'"
                );
                ensure!(
                    secret.len() >= 8,
                    "S3LITE_SECRET_ACCESS_KEY must have at least 8 characters"
                );
                credentials.insert(access, secret);
            }
            (None, None) => bail!(
                "Set S3LITE_ACCESS_KEY_ID and S3LITE_SECRET_ACCESS_KEY (or their _FILE variants)"
            ),
            _ => bail!("Set both S3LITE_ACCESS_KEY_ID and S3LITE_SECRET_ACCESS_KEY"),
        }
        let mut read_only = HashSet::new();
        match (
            secret("S3LITE_READ_ONLY_ACCESS_KEY_ID")?,
            secret("S3LITE_READ_ONLY_SECRET_ACCESS_KEY")?,
        ) {
            (Some(access), Some(secret)) => {
                ensure!(
                    (3..=128).contains(&access.len())
                        && access.bytes().all(|b| b.is_ascii_graphic() && b != b'/'),
                    "S3LITE_READ_ONLY_ACCESS_KEY_ID must be 3-128 printable characters without '/'"
                );
                ensure!(
                    secret.len() >= 8,
                    "S3LITE_READ_ONLY_SECRET_ACCESS_KEY must have at least 8 characters"
                );
                ensure!(
                    !credentials.contains_key(&access),
                    "The read-only access key must differ from the main access key"
                );
                credentials.insert(access.clone(), secret);
                read_only.insert(access);
            }
            (None, None) => {}
            _ => bail!(
                "Set both S3LITE_READ_ONLY_ACCESS_KEY_ID and S3LITE_READ_ONLY_SECRET_ACCESS_KEY"
            ),
        }
        let scopes = match env::var_os("S3LITE_SCOPED_KEYS_FILE") {
            Some(path) => parse_scoped_keys(
                &std::fs::read_to_string(&path).context("Read S3LITE_SCOPED_KEYS_FILE")?,
                &mut credentials,
                &mut read_only,
            )?,
            None => HashMap::new(),
        };
        let buckets = list("S3LITE_BUCKETS");
        let public_buckets = list("S3LITE_PUBLIC_BUCKETS");
        for bucket in buckets.iter().chain(&public_buckets) {
            ensure!(valid_bucket(bucket), "Invalid bucket name in configuration");
        }
        let lifecycle = match env::var_os("S3LITE_LIFECYCLE_FILE") {
            Some(path) => {
                let text = std::fs::read_to_string(&path).context("Read S3LITE_LIFECYCLE_FILE")?;
                let rules: Vec<LifecycleRule> =
                    serde_json::from_str(&text).context("Parse S3LITE_LIFECYCLE_FILE")?;
                for rule in &rules {
                    ensure!(
                        valid_bucket(&rule.bucket),
                        "Invalid bucket name in lifecycle rule"
                    );
                    ensure!(
                        rule.expire_days > 0,
                        "Lifecycle expire_days must be positive"
                    );
                }
                rules
            }
            None => Vec::new(),
        };
        let config = Self {
            listen: var("S3LITE_LISTEN", "127.0.0.1:9000".parse().unwrap())?,
            data: PathBuf::from(env::var_os("S3LITE_DATA").unwrap_or_else(|| "data".into())),
            region: var("S3LITE_REGION", "us-east-1".to_owned())?,
            credentials,
            read_only,
            scopes,
            buckets,
            public_buckets,
            cors_origins: list("S3LITE_CORS_ORIGINS"),
            max_object_bytes: var("S3LITE_MAX_OBJECT_BYTES", 5 * 1024 * 1024 * 1024)?,
            min_part_bytes: var("S3LITE_MIN_PART_BYTES", 5 * 1024 * 1024)?,
            trash_days: var("S3LITE_TRASH_DAYS", 0)?,
            lifecycle,
            maintenance_interval_secs: var("S3LITE_MAINTENANCE_INTERVAL_SECS", 3600)?,
            metrics_enabled: var("S3LITE_METRICS", false)?,
        };
        ensure!(
            config.max_object_bytes > 0,
            "S3LITE_MAX_OBJECT_BYTES must be positive"
        );
        ensure!(
            config.maintenance_interval_secs > 0,
            "S3LITE_MAINTENANCE_INTERVAL_SECS must be positive"
        );
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_keys_parse_and_cover() {
        let mut credentials = HashMap::from([("ADMIN".to_owned(), "admin-secret".to_owned())]);
        let mut read_only = HashSet::new();
        let scopes = parse_scoped_keys(
            r#"[{"access_key_id":"APP1","secret_access_key":"secret-one","scopes":["media/app1/"]},
                {"access_key_id":"READER","secret_access_key":"secret-two","read_only":true,"scopes":["media/app1/","media/app2/"]}]"#,
            &mut credentials,
            &mut read_only,
        )
        .unwrap();
        assert_eq!(credentials.len(), 3);
        assert!(read_only.contains("READER") && !read_only.contains("APP1"));
        let app1 = &scopes["APP1"];
        assert!(app1.iter().any(|s| s.covers("media", "app1/x.webp")));
        assert!(!app1.iter().any(|s| s.covers("media", "app2/x.webp")));
        assert!(!app1.iter().any(|s| s.covers("other", "app1/x.webp")));
        assert!(
            parse_scoped_keys(
                r#"[{"access_key_id":"ADMIN","secret_access_key":"xxxxxxxx","scopes":["media/"]}]"#,
                &mut credentials,
                &mut read_only
            )
            .is_err()
        );
        assert!(
            parse_scoped_keys(
                r#"[{"access_key_id":"NEW","secret_access_key":"xxxxxxxx","scopes":["media"]}]"#,
                &mut credentials,
                &mut read_only
            )
            .is_err()
        );
    }
}
