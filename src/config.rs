use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{HashMap, HashSet},
    env,
    net::SocketAddr,
    path::PathBuf,
    str::FromStr,
};

#[derive(Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub data: PathBuf,
    pub region: String,
    /// Access key ID to secret access key.
    pub credentials: HashMap<String, String>,
    /// Access keys limited to GET and HEAD requests.
    pub read_only: HashSet<String>,
    pub buckets: Vec<String>,
    pub public_buckets: Vec<String>,
    pub cors_origins: Vec<String>,
    pub max_object_bytes: u64,
    pub min_part_bytes: u64,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("data", &self.data)
            .field("region", &self.region)
            .field("access_keys", &self.credentials.len())
            .field("read_only_keys", &self.read_only.len())
            .field("buckets", &self.buckets)
            .field("public_buckets", &self.public_buckets)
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
        let buckets = list("S3LITE_BUCKETS");
        let public_buckets = list("S3LITE_PUBLIC_BUCKETS");
        for bucket in buckets.iter().chain(&public_buckets) {
            ensure!(valid_bucket(bucket), "Invalid bucket name in configuration");
        }
        let config = Self {
            listen: var("S3LITE_LISTEN", "127.0.0.1:9000".parse().unwrap())?,
            data: PathBuf::from(env::var_os("S3LITE_DATA").unwrap_or_else(|| "data".into())),
            region: var("S3LITE_REGION", "us-east-1".to_owned())?,
            credentials,
            read_only,
            buckets,
            public_buckets,
            cors_origins: list("S3LITE_CORS_ORIGINS"),
            max_object_bytes: var("S3LITE_MAX_OBJECT_BYTES", 5 * 1024 * 1024 * 1024)?,
            min_part_bytes: var("S3LITE_MIN_PART_BYTES", 5 * 1024 * 1024)?,
        };
        ensure!(
            config.max_object_bytes > 0,
            "S3LITE_MAX_OBJECT_BYTES must be positive"
        );
        Ok(config)
    }
}
