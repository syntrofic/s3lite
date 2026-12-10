//! S3 REST routing and handlers (path-style addressing).

use crate::{
    body::{BodyError, Intake, temp_guard},
    config::{Config, valid_bucket},
    sigv4::{self, AuthError, Parts},
    store::{Attributes, Entry, Meta, Store, StoreError},
    xml::{self, Writer},
};
use axum::{
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::Engine;
use std::{collections::BTreeMap, io::SeekFrom, sync::Arc, time::Instant};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;

const MAX_XML_BODY: u64 = 2 * 1024 * 1024;
const MAX_PART_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const MAX_KEY_BYTES: usize = 1024;
const STORED_HEADERS: [&str; 5] = [
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "expires",
];
const UNSUPPORTED_SUBRESOURCES: [&str; 26] = [
    "accelerate",
    "acl",
    "analytics",
    "attributes",
    "cors",
    "encryption",
    "intelligent-tiering",
    "inventory",
    "legal-hold",
    "lifecycle",
    "logging",
    "metrics",
    "notification",
    "object-lock",
    "ownershipControls",
    "policy",
    "publicAccessBlock",
    "replication",
    "requestPayment",
    "restore",
    "retention",
    "select",
    "tagging",
    "torrent",
    "versioning",
    "website",
];

pub struct App {
    pub config: Config,
    pub store: Arc<Store>,
    pub metrics: crate::metrics::Metrics,
}

pub struct S3Error {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
}

fn fail(status: u16, code: &'static str, message: &'static str) -> S3Error {
    S3Error {
        status: StatusCode::from_u16(status).expect("Valid status"),
        code,
        message,
    }
}

type Result<T> = std::result::Result<T, S3Error>;

fn internal(error: impl std::fmt::Display) -> S3Error {
    tracing::error!(%error, "Internal error");
    fail(
        500,
        "InternalError",
        "We encountered an internal error. Please try again.",
    )
}

fn store_error(error: anyhow::Error) -> S3Error {
    match error.downcast_ref::<StoreError>() {
        Some(StoreError::NoSuchBucket) => {
            fail(404, "NoSuchBucket", "The specified bucket does not exist.")
        }
        Some(StoreError::BucketNotEmpty) => fail(
            409,
            "BucketNotEmpty",
            "The bucket you tried to delete is not empty.",
        ),
        Some(StoreError::NoSuchUpload) => fail(
            404,
            "NoSuchUpload",
            "The specified multipart upload does not exist.",
        ),
        Some(StoreError::NoSuchKey) => fail(404, "NoSuchKey", "The specified key does not exist."),
        Some(StoreError::KeyExists) => fail(
            409,
            "PreconditionFailed",
            "An active object already exists at the restore destination.",
        ),
        Some(StoreError::InvalidRange) => fail(
            416,
            "InvalidRange",
            "The requested range is not satisfiable.",
        ),
        Some(StoreError::InvalidPart) => fail(
            400,
            "InvalidPart",
            "One or more of the specified parts could not be found.",
        ),
        Some(StoreError::InvalidPartOrder) => fail(
            400,
            "InvalidPartOrder",
            "The list of parts was not in ascending order.",
        ),
        Some(StoreError::EntityTooSmall) => fail(
            400,
            "EntityTooSmall",
            "Your proposed upload is smaller than the minimum allowed object size.",
        ),
        Some(StoreError::EntityTooLarge) => fail(
            400,
            "EntityTooLarge",
            "Your proposed upload exceeds the maximum allowed object size.",
        ),
        None => internal(error),
    }
}

fn body_error(error: BodyError) -> S3Error {
    match error {
        BodyError::TooLarge => fail(
            400,
            "EntityTooLarge",
            "Your proposed upload exceeds the maximum allowed object size.",
        ),
        BodyError::Sha256Mismatch => fail(
            400,
            "XAmzContentSHA256Mismatch",
            "The provided 'x-amz-content-sha256' header does not match what was computed.",
        ),
        BodyError::BadDigest => fail(
            400,
            "BadDigest",
            "The Content-MD5 you specified did not match what we received.",
        ),
        BodyError::ChecksumMismatch => fail(
            400,
            "BadDigest",
            "A checksum you specified did not match what we received.",
        ),
        BodyError::ChunkSignature => fail(
            403,
            "SignatureDoesNotMatch",
            "The chunk signature does not match.",
        ),
        BodyError::InvalidChunk => fail(
            400,
            "InvalidRequest",
            "The aws-chunked payload is malformed.",
        ),
        BodyError::IncompleteBody => fail(
            400,
            "IncompleteBody",
            "You did not provide the number of bytes specified by the Content-Length HTTP header.",
        ),
        BodyError::Io => internal("body write failed"),
    }
}

fn auth_error(error: AuthError) -> S3Error {
    match error {
        AuthError::Missing => fail(403, "AccessDenied", "Access Denied"),
        AuthError::Malformed => fail(
            400,
            "AuthorizationHeaderMalformed",
            "The authorization header or query parameters are malformed.",
        ),
        AuthError::UnknownAccessKey => fail(
            403,
            "InvalidAccessKeyId",
            "The AWS Access Key Id you provided does not exist in our records.",
        ),
        AuthError::Expired => fail(403, "AccessDenied", "Request has expired"),
        AuthError::Skewed => fail(
            403,
            "RequestTimeTooSkewed",
            "The difference between the request time and the current time is too large.",
        ),
        AuthError::SignatureMismatch => fail(
            403,
            "SignatureDoesNotMatch",
            "The request signature we calculated does not match the signature you provided.",
        ),
    }
}

struct Ctx<'a> {
    request_id: String,
    method: Method,
    bucket: String,
    key: String,
    query: Vec<(String, String)>,
    headers: HeaderMap,
    origin: Option<&'a str>,
}

impl Ctx<'_> {
    fn query(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
    fn has(&self, name: &str) -> bool {
        self.query.iter().any(|(key, _)| key == name)
    }
    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    }
    fn resource(&self) -> String {
        match (self.bucket.is_empty(), self.key.is_empty()) {
            (true, _) => "/".into(),
            (false, true) => format!("/{}", self.bucket),
            (false, false) => format!("/{}/{}", self.bucket, self.key),
        }
    }
}

fn error_response(ctx_id: &str, resource: &str, head: bool, error: S3Error) -> Response {
    let mut response = if head {
        error.status.into_response()
    } else {
        let mut body = Writer::bare("Error");
        body.field("Code", error.code)
            .field("Message", error.message)
            .field("Resource", resource)
            .field("RequestId", ctx_id);
        (
            error.status,
            [(header::CONTENT_TYPE, "application/xml")],
            body.finish("Error"),
        )
            .into_response()
    };
    if error.status == StatusCode::SERVICE_UNAVAILABLE {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    }
    response
}

fn xml_response(status: StatusCode, body: String) -> Response {
    (status, [(header::CONTENT_TYPE, "application/xml")], body).into_response()
}

fn quoted(etag: &str) -> String {
    format!("\"{etag}\"")
}

fn unquote(value: &str) -> String {
    value
        .trim()
        .trim_start_matches("W/")
        .trim_matches('"')
        .to_owned()
}

fn iso(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .unwrap_or_default()
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
}

fn http_date(ms: i64) -> String {
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_millis(ms.max(0) as u64);
    httpdate::fmt_http_date(time)
}

pub async fn handle(State(app): State<Arc<App>>, request: Request) -> Response {
    let started = Instant::now();
    let method = request.method().clone();
    let request_id = uuid::Uuid::new_v4().simple().to_string()[..16].to_ascii_uppercase();
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let mut response = if request.uri().path() == "/-/health" {
        StatusCode::NO_CONTENT.into_response()
    } else {
        route(&app, request, &request_id, origin.as_deref()).await
    };
    let status = response.status().as_u16();
    let response_bytes = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    if method != Method::HEAD {
        app.metrics.request(status, response_bytes);
    }
    let headers = response.headers_mut();
    headers.insert(
        "x-amz-request-id",
        HeaderValue::from_str(&request_id).expect("ASCII request id"),
    );
    headers.insert(header::SERVER, HeaderValue::from_static("s3lite"));
    if let Some(origin) = origin.as_deref()
        && allowed_origin(&app.config, origin)
        && let Ok(value) = HeaderValue::from_str(origin)
    {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static(
                "ETag, Content-Length, Content-Range, x-amz-request-id, x-amz-version-id",
            ),
        );
    }
    tracing::info!(method = %method, status = response.status().as_u16(), ms = started.elapsed().as_millis() as u64, "request");
    response
}

fn allowed_origin(config: &Config, origin: &str) -> bool {
    config
        .cors_origins
        .iter()
        .any(|allowed| allowed == "*" || allowed == origin)
}

async fn route(app: &App, request: Request, request_id: &str, origin: Option<&str>) -> Response {
    let (parts, body) = request.into_parts();
    let raw_path = parts.uri.path().to_owned();
    let raw_query = parts.uri.query().unwrap_or_default().to_owned();
    let query = sigv4::query_pairs(&raw_query);
    let trimmed = raw_path.strip_prefix('/').unwrap_or(&raw_path);
    let (bucket, key) = match trimmed.split_once('/') {
        Some((bucket, key)) => (sigv4::decode(bucket), sigv4::decode(key)),
        None => (sigv4::decode(trimmed), String::new()),
    };
    let ctx = Ctx {
        request_id: request_id.to_owned(),
        method: parts.method.clone(),
        bucket,
        key,
        query,
        headers: parts.headers.clone(),
        origin,
    };
    let head = ctx.method == Method::HEAD;
    if ctx.method == Method::OPTIONS {
        return preflight(app, &ctx);
    }
    let verified = {
        let header_lookup = |name: &str| -> Vec<String> {
            parts
                .headers
                .get_all(name)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .map(str::to_owned)
                .collect()
        };
        let signed = Parts {
            method: parts.method.as_str(),
            raw_path: &raw_path,
            query: &ctx.query,
            header: &header_lookup,
        };
        sigv4::verify(
            &signed,
            |access| app.config.credentials.get(access).cloned(),
            chrono::Utc::now(),
        )
    };
    let result = match verified {
        Ok(verified)
            if app.config.read_only.contains(&verified.access_key)
                && !matches!(ctx.method, Method::GET | Method::HEAD) =>
        {
            Err(fail(403, "AccessDenied", "Access Denied"))
        }
        Ok(verified) if !scope_allows(app, &verified.access_key, &ctx) => {
            Err(fail(403, "AccessDenied", "Access Denied"))
        }
        Ok(verified) => {
            if raw_path == "/metrics" {
                let result = (|| -> Result<Response> {
                    if !app.config.metrics_enabled {
                        return Err(fail(404, "NotFound", "Metrics are disabled."));
                    }
                    if ctx.method != Method::GET {
                        return Err(fail(405, "MethodNotAllowed", "Use GET for metrics."));
                    }
                    if app.config.read_only.contains(&verified.access_key)
                        || app.config.scopes.contains_key(&verified.access_key)
                    {
                        return Err(fail(403, "AccessDenied", "Administrator key required."));
                    }
                    Ok((
                        [(
                            header::CONTENT_TYPE,
                            "text/plain; version=0.0.4; charset=utf-8",
                        )],
                        app.metrics.render(&app.store),
                    )
                        .into_response())
                })();
                return result.unwrap_or_else(|error| {
                    error_response(&ctx.request_id, &ctx.resource(), head, error)
                });
            }
            tracing::debug!(payload = %if verified.payload.len() == 64 { "sha256" } else { verified.payload.as_str() }, "Authenticated request");
            let intake = Intake::new(
                &verified.payload,
                &verified.chunk,
                |name| ctx.header(name),
                app.config.max_object_bytes,
            );
            match intake {
                Ok(intake) => dispatch(app, &ctx, body, intake).await,
                Err(error) => Err(body_error(error)),
            }
        }
        Err(AuthError::Missing)
            if matches!(ctx.method, Method::GET | Method::HEAD)
                && !ctx.key.is_empty()
                && app.config.public_buckets.contains(&ctx.bucket) =>
        {
            dispatch(app, &ctx, body, Intake::anonymous(0)).await
        }
        Err(error) => Err(auth_error(error)),
    };
    result.unwrap_or_else(|error| error_response(&ctx.request_id, &ctx.resource(), head, error))
}

/// Scoped keys may touch objects under their prefixes and list within them; nothing else.
fn scope_allows(app: &App, access_key: &str, ctx: &Ctx<'_>) -> bool {
    let Some(scopes) = app.config.scopes.get(access_key) else {
        return true;
    };
    if ctx.bucket.is_empty() {
        return false;
    }
    if !ctx.key.is_empty()
        && !scopes
            .iter()
            .any(|scope| scope.covers(&ctx.bucket, &ctx.key))
    {
        return false;
    }
    if ctx.method == Method::PUT
        && ctx.headers.contains_key("x-amz-copy-source")
        && !copy_source(ctx)
            .is_ok_and(|(bucket, key)| scopes.iter().any(|scope| scope.covers(&bucket, &key)))
    {
        return false;
    }
    if !ctx.key.is_empty() {
        return true;
    }
    if ctx.method == Method::GET && ctx.has("uploads") {
        let prefix = ctx.query("prefix").unwrap_or_default();
        return scopes.iter().any(|scope| scope.covers(&ctx.bucket, prefix));
    }
    let listing =
        ctx.method == Method::GET && !UNSCOPED_BUCKET_QUERIES.iter().any(|name| ctx.has(name));
    let prefix = ctx.query("prefix").unwrap_or_default();
    listing && scopes.iter().any(|scope| scope.covers(&ctx.bucket, prefix))
}

const UNSCOPED_BUCKET_QUERIES: &[&str] =
    &["uploads", "location", "versioning", "policy", "acl", "cors"];

fn preflight(app: &App, ctx: &Ctx<'_>) -> Response {
    let Some(origin) = ctx
        .origin
        .filter(|origin| allowed_origin(&app.config, origin))
    else {
        return error_response(
            &ctx.request_id,
            &ctx.resource(),
            false,
            fail(
                403,
                "AccessForbidden",
                "CORSResponse: This CORS request is not allowed.",
            ),
        );
    };
    let mut response = StatusCode::OK.into_response();
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, PUT, POST, DELETE, HEAD"),
    );
    if let Some(requested) = ctx.headers.get(header::ACCESS_CONTROL_REQUEST_HEADERS) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, requested.clone());
    }
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("3600"),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    response
}

async fn dispatch(app: &App, ctx: &Ctx<'_>, body: Body, intake: Intake) -> Result<Response> {
    if let Some(name) = UNSUPPORTED_SUBRESOURCES.iter().find(|name| ctx.has(name)) {
        tracing::debug!(subresource = name, "Unsupported subresource");
        return Err(fail(
            501,
            "NotImplemented",
            "A header or query you provided implies functionality that is not implemented.",
        ));
    }
    if ctx.has("versionId") && ctx.query("versionId") != Some("null") {
        return Err(fail(400, "InvalidArgument", "Versioning is not supported."));
    }
    if ctx.bucket.is_empty() {
        return match ctx.method {
            Method::GET => Ok(list_buckets(app)),
            _ => Err(fail(
                405,
                "MethodNotAllowed",
                "The specified method is not allowed against this resource.",
            )),
        };
    }
    if !valid_bucket(&ctx.bucket) {
        return Err(fail(
            400,
            "InvalidBucketName",
            "The specified bucket is not valid.",
        ));
    }
    if ctx.key.is_empty() {
        return bucket_request(app, ctx, body, intake).await;
    }
    if ctx.key.len() > MAX_KEY_BYTES {
        return Err(fail(400, "KeyTooLongError", "Your key is too long."));
    }
    match ctx.method {
        Method::PUT if ctx.headers.contains_key("x-amz-copy-source") && !ctx.has("uploadId") => {
            copy_object(app, ctx).await
        }
        Method::PUT if ctx.has("uploadId") => upload_part(app, ctx, body, intake).await,
        Method::PUT => put_object(app, ctx, body, intake).await,
        Method::GET if ctx.has("uploadId") => list_parts(app, ctx),
        Method::GET => get_object(app, ctx, false).await,
        Method::HEAD => get_object(app, ctx, true).await,
        Method::DELETE if ctx.has("uploadId") => {
            let id = ctx.query("uploadId").unwrap_or_default();
            app.store
                .abort_upload(&ctx.bucket, &ctx.key, id)
                .map_err(store_error)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Method::DELETE => {
            app.store
                .delete(&ctx.bucket, &ctx.key)
                .map_err(store_error)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Method::POST if ctx.has("uploads") => create_upload(app, ctx),
        Method::POST if ctx.has("uploadId") => complete_upload(app, ctx, body, intake).await,
        _ => Err(fail(
            405,
            "MethodNotAllowed",
            "The specified method is not allowed against this resource.",
        )),
    }
}

fn list_buckets(app: &App) -> Response {
    let mut out = Writer::new("ListAllMyBucketsResult");
    out.open("Owner")
        .field("ID", "s3lite")
        .field("DisplayName", "s3lite")
        .close("Owner");
    out.open("Buckets");
    for (name, created) in app.store.buckets() {
        out.open("Bucket")
            .field("Name", name)
            .field("CreationDate", iso(created))
            .close("Bucket");
    }
    out.close("Buckets");
    xml_response(StatusCode::OK, out.finish("ListAllMyBucketsResult"))
}

async fn bucket_request(app: &App, ctx: &Ctx<'_>, body: Body, intake: Intake) -> Result<Response> {
    match ctx.method {
        Method::PUT => {
            // The optional CreateBucketConfiguration body only names a region; read and ignore it.
            intake.into_memory(body).await.map_err(body_error)?;
            app.store.create_bucket(&ctx.bucket).map_err(store_error)?;
            let mut response = StatusCode::OK.into_response();
            if let Ok(value) = HeaderValue::from_str(&format!("/{}", ctx.bucket)) {
                response.headers_mut().insert(header::LOCATION, value);
            }
            Ok(response)
        }
        Method::DELETE => {
            app.store.delete_bucket(&ctx.bucket).map_err(store_error)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Method::HEAD => {
            if !app.store.has_bucket(&ctx.bucket) {
                return Err(fail(
                    404,
                    "NoSuchBucket",
                    "The specified bucket does not exist.",
                ));
            }
            let mut response = StatusCode::OK.into_response();
            if let Ok(value) = HeaderValue::from_str(&app.config.region) {
                response.headers_mut().insert("x-amz-bucket-region", value);
            }
            Ok(response)
        }
        Method::GET if ctx.has("location") => {
            if !app.store.has_bucket(&ctx.bucket) {
                return Err(fail(
                    404,
                    "NoSuchBucket",
                    "The specified bucket does not exist.",
                ));
            }
            let region = if app.config.region == "us-east-1" {
                String::new()
            } else {
                xml::escape(&app.config.region)
            };
            Ok(xml_response(
                StatusCode::OK,
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<LocationConstraint xmlns=\"{}\">{region}</LocationConstraint>",
                    xml::NAMESPACE
                ),
            ))
        }
        Method::GET if ctx.has("uploads") => list_multipart_uploads(app, ctx),
        Method::GET => list_objects(app, ctx),
        Method::POST if ctx.has("delete") => delete_objects(app, ctx, body, intake).await,
        _ => Err(fail(
            405,
            "MethodNotAllowed",
            "The specified method is not allowed against this resource.",
        )),
    }
}

fn copy_source(ctx: &Ctx<'_>) -> Result<(String, String)> {
    let raw = ctx
        .header("x-amz-copy-source")
        .ok_or_else(|| fail(400, "InvalidArgument", "Copy source is required."))?;
    let (path, query) = raw.split_once('?').unwrap_or((&raw, ""));
    if let Some(version) = sigv4::query_pairs(query)
        .into_iter()
        .find(|(name, _)| name == "versionId")
        .map(|(_, value)| value)
        && version != "null"
    {
        return Err(fail(400, "InvalidArgument", "Versioning is not supported."));
    }
    let path = path.strip_prefix('/').unwrap_or(path);
    let (bucket, key) = path
        .split_once('/')
        .ok_or_else(|| fail(400, "InvalidArgument", "Copy source must be bucket/key."))?;
    let bucket = sigv4::decode(bucket);
    let key = sigv4::decode(key);
    if !valid_bucket(&bucket) || key.is_empty() || key.len() > MAX_KEY_BYTES {
        return Err(fail(400, "InvalidArgument", "Invalid copy source."));
    }
    Ok((bucket, key))
}

fn copy_range(value: Option<&str>) -> Result<Option<(u64, u64)>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let value = value
        .strip_prefix("bytes=")
        .ok_or_else(|| fail(400, "InvalidArgument", "Invalid copy source range."))?;
    let (start, end) = value
        .split_once('-')
        .ok_or_else(|| fail(400, "InvalidArgument", "Invalid copy source range."))?;
    let start: u64 = start
        .parse()
        .map_err(|_| fail(400, "InvalidArgument", "Invalid copy source range."))?;
    let end: u64 = end
        .parse()
        .map_err(|_| fail(400, "InvalidArgument", "Invalid copy source range."))?;
    if start > end {
        return Err(fail(400, "InvalidArgument", "Invalid copy source range."));
    }
    Ok(Some((start, end)))
}

async fn copy_object(app: &App, ctx: &Ctx<'_>) -> Result<Response> {
    let (source_bucket, source_key) = copy_source(ctx)?;
    let source = app
        .store
        .head(&source_bucket, &source_key)
        .map_err(store_error)?
        .ok_or_else(|| fail(404, "NoSuchKey", "The specified key does not exist."))?;
    let directive = ctx
        .header("x-amz-metadata-directive")
        .unwrap_or_else(|| "COPY".to_owned());
    let stored = match directive.as_str() {
        "COPY" => source.attributes.clone(),
        "REPLACE" => attributes(ctx)?,
        _ => {
            return Err(fail(400, "InvalidArgument", "Unknown metadata directive."));
        }
    };
    let store = Arc::clone(&app.store);
    let (destination_bucket, destination_key) = (ctx.bucket.clone(), ctx.key.clone());
    let meta = tokio::task::spawn_blocking(move || {
        store.copy_object(
            &source_bucket,
            &source_key,
            &destination_bucket,
            &destination_key,
            stored,
        )
    })
    .await
    .map_err(internal)?
    .map_err(store_error)?;
    let mut out = Writer::new("CopyObjectResult");
    out.field("ETag", quoted(&meta.etag))
        .field("LastModified", iso(source.modified_ms));
    Ok(xml_response(StatusCode::OK, out.finish("CopyObjectResult")))
}

fn list_multipart_uploads(app: &App, ctx: &Ctx<'_>) -> Result<Response> {
    if !app.store.has_bucket(&ctx.bucket) {
        return Err(fail(
            404,
            "NoSuchBucket",
            "The specified bucket does not exist.",
        ));
    }
    let prefix = ctx.query("prefix").unwrap_or_default();
    let max: usize = ctx
        .query("max-uploads")
        .and_then(|value| value.parse().ok())
        .unwrap_or(1000)
        .clamp(0, 1000);
    let key_marker = ctx.query("key-marker").filter(|value| !value.is_empty());
    let id_marker = ctx
        .query("upload-id-marker")
        .filter(|value| !value.is_empty());
    let mut uploads = app
        .store
        .list_uploads(&ctx.bucket, prefix, key_marker, id_marker, max + 1)
        .map_err(store_error)?;
    let truncated = uploads.len() > max;
    uploads.truncate(max);
    let mut out = Writer::new("ListMultipartUploadsResult");
    out.field("Bucket", &ctx.bucket)
        .field("KeyMarker", key_marker.unwrap_or_default())
        .field("UploadIdMarker", id_marker.unwrap_or_default())
        .field("MaxUploads", max)
        .field("IsTruncated", truncated);
    if let Some((id, upload)) = uploads.last() {
        out.field("NextKeyMarker", &upload.key)
            .field("NextUploadIdMarker", id);
    }
    for (id, upload) in uploads {
        out.open("Upload")
            .field("Key", &upload.key)
            .field("UploadId", id)
            .field("Initiated", iso(upload.initiated_ms));
        out.open("Initiator")
            .field("ID", "s3lite")
            .field("DisplayName", "s3lite")
            .close("Initiator");
        out.open("Owner")
            .field("ID", "s3lite")
            .field("DisplayName", "s3lite")
            .close("Owner");
        out.field("StorageClass", "STANDARD").close("Upload");
    }
    Ok(xml_response(
        StatusCode::OK,
        out.finish("ListMultipartUploadsResult"),
    ))
}

fn token_encode(kind: char, value: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{kind}{value}"))
}

fn token_decode(token: &str) -> Result<(bool, String)> {
    let invalid = || {
        fail(
            400,
            "InvalidArgument",
            "The continuation token provided is incorrect.",
        )
    };
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| invalid())?;
    let text = String::from_utf8(raw).map_err(|_| invalid())?;
    let mut chars = text.chars();
    match chars.next() {
        Some('k') => Ok((false, chars.as_str().to_owned())),
        Some('p') => Ok((true, chars.as_str().to_owned())),
        _ => Err(invalid()),
    }
}

fn list_objects(app: &App, ctx: &Ctx<'_>) -> Result<Response> {
    let v2 = ctx.query("list-type") == Some("2");
    let prefix = ctx.query("prefix").unwrap_or_default();
    let delimiter = ctx.query("delimiter").filter(|value| !value.is_empty());
    let url_encoding = match ctx.query("encoding-type") {
        None => false,
        Some("url") => true,
        Some(_) => {
            return Err(fail(
                400,
                "InvalidArgument",
                "Invalid Encoding Method specified in Request",
            ));
        }
    };
    let max: usize = match ctx.query("max-keys") {
        None => 1000,
        Some(value) => value
            .parse::<i64>()
            .map_err(|_| {
                fail(
                    400,
                    "InvalidArgument",
                    "Provided max-keys not an integer or within integer range",
                )
            })?
            .clamp(0, 1000) as usize,
    };
    let (after, after_prefix) = if v2 {
        match ctx.query("continuation-token") {
            Some(token) => {
                let (is_prefix, value) = token_decode(token)?;
                (Some(value), is_prefix)
            }
            None => (ctx.query("start-after").map(str::to_owned), false),
        }
    } else {
        (
            ctx.query("marker")
                .filter(|value| !value.is_empty())
                .map(str::to_owned),
            false,
        )
    };
    let listing = if max == 0 {
        if !app.store.has_bucket(&ctx.bucket) {
            return Err(fail(
                404,
                "NoSuchBucket",
                "The specified bucket does not exist.",
            ));
        }
        crate::store::Listing {
            entries: Vec::new(),
            truncated: false,
        }
    } else {
        app.store
            .list(
                &ctx.bucket,
                prefix,
                after.as_deref(),
                after_prefix,
                delimiter,
                max,
            )
            .map_err(store_error)?
    };
    let encode = |value: &str| {
        if url_encoding {
            sigv4::canonical_path(value)
        } else {
            value.to_owned()
        }
    };
    let mut out = Writer::new("ListBucketResult");
    out.field("Name", &ctx.bucket)
        .field("Prefix", encode(prefix));
    if let Some(delimiter) = delimiter {
        out.field("Delimiter", encode(delimiter));
    }
    out.field("MaxKeys", max);
    if url_encoding {
        out.field("EncodingType", "url");
    }
    out.field("IsTruncated", listing.truncated);
    if v2 {
        out.field("KeyCount", listing.entries.len());
        if let Some(token) = ctx.query("continuation-token") {
            out.field("ContinuationToken", token);
        }
        if let Some(start) = ctx.query("start-after") {
            out.field("StartAfter", encode(start));
        }
    } else {
        out.field("Marker", encode(ctx.query("marker").unwrap_or_default()));
    }
    let last = listing.entries.last().map(|entry| match entry {
        Entry::Object(meta) => ('k', meta.key.clone()),
        Entry::Prefix(prefix) => ('p', prefix.clone()),
    });
    if listing.truncated
        && let Some((kind, value)) = &last
    {
        if v2 {
            out.field("NextContinuationToken", token_encode(*kind, value));
        } else {
            out.field("NextMarker", encode(value));
        }
    }
    for entry in &listing.entries {
        if let Entry::Object(meta) = entry {
            out.open("Contents")
                .field("Key", encode(&meta.key))
                .field("LastModified", iso(meta.modified_ms))
                .field("ETag", quoted(&meta.etag))
                .field("Size", meta.size)
                .field("StorageClass", "STANDARD");
            if !v2 || ctx.query("fetch-owner") == Some("true") {
                out.open("Owner")
                    .field("ID", "s3lite")
                    .field("DisplayName", "s3lite")
                    .close("Owner");
            }
            out.close("Contents");
        }
    }
    for entry in &listing.entries {
        if let Entry::Prefix(prefix) = entry {
            out.open("CommonPrefixes")
                .field("Prefix", encode(prefix))
                .close("CommonPrefixes");
        }
    }
    Ok(xml_response(StatusCode::OK, out.finish("ListBucketResult")))
}

fn attributes(ctx: &Ctx<'_>) -> Result<Attributes> {
    let mut stored = Attributes {
        content_type: ctx.header("content-type"),
        ..Default::default()
    };
    for name in STORED_HEADERS {
        if let Some(value) = ctx.header(name) {
            let value = if name == "content-encoding" {
                value
                    .split(',')
                    .map(str::trim)
                    .filter(|item| *item != "aws-chunked" && !item.is_empty())
                    .collect::<Vec<_>>()
                    .join(", ")
            } else {
                value
            };
            if !value.is_empty() {
                stored.headers.insert(name.to_owned(), value);
            }
        }
    }
    let mut user = BTreeMap::new();
    let mut size = 0;
    for (name, value) in &ctx.headers {
        if let Some(stripped) = name.as_str().strip_prefix("x-amz-meta-") {
            let value = value
                .to_str()
                .map_err(|_| fail(400, "InvalidArgument", "User metadata must be ASCII."))?;
            size += stripped.len() + value.len();
            user.insert(stripped.to_owned(), value.to_owned());
        }
    }
    if size > 2048 {
        return Err(fail(
            400,
            "MetadataTooLarge",
            "Your metadata headers exceed the maximum allowed metadata size.",
        ));
    }
    stored.user = user;
    Ok(stored)
}

async fn put_object(app: &App, ctx: &Ctx<'_>, body: Body, intake: Intake) -> Result<Response> {
    if !app.store.has_bucket(&ctx.bucket) {
        return Err(fail(
            404,
            "NoSuchBucket",
            "The specified bucket does not exist.",
        ));
    }
    let stored = attributes(ctx)?;
    let temp = temp_guard(app.store.temp_path());
    let received = intake
        .into_file(body, temp.path())
        .await
        .map_err(body_error)?;
    app.metrics.uploaded(received.size);
    let store = Arc::clone(&app.store);
    let (bucket, key) = (ctx.bucket.clone(), ctx.key.clone());
    let path = temp.release();
    let etag = hex::encode(received.md5);
    let meta = tokio::task::spawn_blocking(move || {
        store.publish(
            &bucket,
            &key,
            crate::store::Written {
                path,
                size: received.size,
                etag,
                sha256: hex::encode(received.sha256),
                checksums: received.checksums,
            },
            stored,
        )
    })
    .await
    .map_err(internal)?
    .map_err(store_error)?;
    let mut response = StatusCode::OK.into_response();
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&quoted(&meta.etag)).map_err(internal)?,
    );
    for (name, algorithm) in crate::checksum::HEADERS {
        if let Some(value) = meta.checksums.get(algorithm) {
            response
                .headers_mut()
                .insert(name, HeaderValue::from_str(value).map_err(internal)?);
        }
    }
    Ok(response)
}

fn parse_range(value: &str, size: u64) -> Option<Option<(u64, u64)>> {
    // Some(None) means unsatisfiable, None means ignore the header.
    let spec = value.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start, end) = spec.split_once('-')?;
    let (start, end) = match (start.trim(), end.trim()) {
        ("", "") => return None,
        ("", suffix) => {
            let suffix: u64 = suffix.parse().ok()?;
            if suffix == 0 || size == 0 {
                return Some(None);
            }
            (size.saturating_sub(suffix), size - 1)
        }
        (start, end) => {
            let start: u64 = start.parse().ok()?;
            let end = if end.is_empty() {
                u64::MAX
            } else {
                end.parse().ok()?
            };
            if end < start {
                return None;
            }
            if start >= size {
                return Some(None);
            }
            (start, end.min(size - 1))
        }
    };
    Some(Some((start, end)))
}

fn parse_http_date(value: Option<String>) -> Option<i64> {
    value
        .and_then(|value| httpdate::parse_http_date(&value).ok())
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs() as i64)
}

fn matches_etag(list: &str, etag: &str) -> bool {
    list.split(',')
        .any(|item| item.trim() == "*" || unquote(item) == etag)
}

fn object_headers(response: &mut Response, meta: &Meta, ctx: &Ctx<'_>) -> Result<()> {
    let headers = response.headers_mut();
    let put = |headers: &mut HeaderMap, name: &str, value: &str| -> Result<()> {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(internal)?;
        let value = HeaderValue::from_str(value).map_err(internal)?;
        headers.insert(name, value);
        Ok(())
    };
    put(headers, "etag", &quoted(&meta.etag))?;
    put(headers, "last-modified", &http_date(meta.modified_ms))?;
    put(headers, "accept-ranges", "bytes")?;
    put(
        headers,
        "content-type",
        meta.attributes
            .content_type
            .as_deref()
            .unwrap_or("binary/octet-stream"),
    )?;
    for (name, value) in &meta.attributes.headers {
        put(headers, name, value)?;
    }
    for (name, value) in &meta.attributes.user {
        put(headers, &format!("x-amz-meta-{name}"), value)?;
    }
    for (name, algorithm) in crate::checksum::HEADERS {
        if let Some(value) = meta.checksums.get(algorithm) {
            put(headers, name, value)?;
        }
    }
    for (parameter, name) in [
        ("response-content-type", "content-type"),
        ("response-content-disposition", "content-disposition"),
        ("response-cache-control", "cache-control"),
        ("response-content-encoding", "content-encoding"),
        ("response-content-language", "content-language"),
        ("response-expires", "expires"),
    ] {
        if let Some(value) = ctx.query(parameter) {
            put(headers, name, value)?;
        }
    }
    Ok(())
}

async fn get_object(app: &App, ctx: &Ctx<'_>, head: bool) -> Result<Response> {
    let missing = || fail(404, "NoSuchKey", "The specified key does not exist.");
    for _attempt in 0..2 {
        let meta = app
            .store
            .head(&ctx.bucket, &ctx.key)
            .map_err(store_error)?
            .ok_or_else(missing)?;
        let modified = meta.modified_ms / 1000;
        if let Some(list) = ctx.header("if-match")
            && !matches_etag(&list, &meta.etag)
        {
            return Err(fail(
                412,
                "PreconditionFailed",
                "At least one of the pre-conditions you specified did not hold",
            ));
        }
        if ctx.header("if-match").is_none()
            && parse_http_date(ctx.header("if-unmodified-since"))
                .is_some_and(|since| modified > since)
        {
            return Err(fail(
                412,
                "PreconditionFailed",
                "At least one of the pre-conditions you specified did not hold",
            ));
        }
        let not_modified = match ctx.header("if-none-match") {
            Some(list) => matches_etag(&list, &meta.etag),
            None => parse_http_date(ctx.header("if-modified-since"))
                .is_some_and(|since| modified <= since),
        };
        if not_modified {
            let mut response = StatusCode::NOT_MODIFIED.into_response();
            response.headers_mut().insert(
                header::ETAG,
                HeaderValue::from_str(&quoted(&meta.etag)).map_err(internal)?,
            );
            response.headers_mut().insert(
                header::LAST_MODIFIED,
                HeaderValue::from_str(&http_date(meta.modified_ms)).map_err(internal)?,
            );
            return Ok(response);
        }
        let range = match ctx
            .header("range")
            .and_then(|value| parse_range(&value, meta.size))
        {
            Some(None) => {
                let mut error = error_response(
                    &ctx.request_id,
                    &ctx.resource(),
                    head,
                    fail(
                        416,
                        "InvalidRange",
                        "The requested range is not satisfiable",
                    ),
                );
                error.headers_mut().insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&format!("bytes */{}", meta.size)).map_err(internal)?,
                );
                return Ok(error);
            }
            Some(Some(range)) => Some(range),
            None => None,
        };
        let mut file = match tokio::fs::File::open(app.store.data_path(&ctx.bucket, &meta)).await {
            Ok(file) => file,
            // A concurrent overwrite replaced this version; read the new one.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(internal(error)),
        };
        let (status, length) = match range {
            Some((start, end)) => {
                file.seek(SeekFrom::Start(start)).await.map_err(internal)?;
                (StatusCode::PARTIAL_CONTENT, end - start + 1)
            }
            None => (StatusCode::OK, meta.size),
        };
        let body = if head {
            Body::empty()
        } else {
            Body::from_stream(ReaderStream::with_capacity(file.take(length), 64 * 1024))
        };
        let mut response = Response::builder()
            .status(status)
            .body(body)
            .map_err(internal)?;
        object_headers(&mut response, &meta, ctx)?;
        if range.is_some() {
            for (name, _) in crate::checksum::HEADERS {
                response.headers_mut().remove(name);
            }
        }
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(length));
        if let Some((start, end)) = range {
            response.headers_mut().insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes {start}-{end}/{}", meta.size))
                    .map_err(internal)?,
            );
        }
        return Ok(response);
    }
    Err(missing())
}

async fn delete_objects(app: &App, ctx: &Ctx<'_>, body: Body, intake: Intake) -> Result<Response> {
    let (data, _) = intake.into_memory(body).await.map_err(body_error)?;
    if data.len() as u64 > MAX_XML_BODY {
        return Err(fail(
            400,
            "MalformedXML",
            "The XML you provided was not well-formed.",
        ));
    }
    let items = xml::texts(&data).map_err(|_| {
        fail(
            400,
            "MalformedXML",
            "The XML you provided was not well-formed.",
        )
    })?;
    let quiet = items
        .iter()
        .any(|(path, value)| path == "Delete/Quiet" && value == "true");
    let keys: Vec<String> = items
        .into_iter()
        .filter(|(path, _)| path == "Delete/Object/Key")
        .map(|(_, value)| value)
        .collect();
    if keys.is_empty() || keys.len() > 1000 {
        return Err(fail(
            400,
            "MalformedXML",
            "The XML you provided was not well-formed.",
        ));
    }
    if !app.store.has_bucket(&ctx.bucket) {
        return Err(fail(
            404,
            "NoSuchBucket",
            "The specified bucket does not exist.",
        ));
    }
    let store = Arc::clone(&app.store);
    let bucket = ctx.bucket.clone();
    let results = tokio::task::spawn_blocking(move || {
        keys.into_iter()
            .map(|key| {
                let outcome = store.delete(&bucket, &key);
                (key, outcome.is_ok())
            })
            .collect::<Vec<_>>()
    })
    .await
    .map_err(internal)?;
    let mut out = Writer::new("DeleteResult");
    for (key, ok) in results {
        if ok && !quiet {
            out.open("Deleted").field("Key", key).close("Deleted");
        } else if !ok {
            out.open("Error")
                .field("Key", key)
                .field("Code", "InternalError")
                .field(
                    "Message",
                    "We encountered an internal error. Please try again.",
                )
                .close("Error");
        }
    }
    Ok(xml_response(StatusCode::OK, out.finish("DeleteResult")))
}

fn create_upload(app: &App, ctx: &Ctx<'_>) -> Result<Response> {
    let stored = attributes(ctx)?;
    let id = app
        .store
        .create_upload(&ctx.bucket, &ctx.key, stored)
        .map_err(store_error)?;
    let mut out = Writer::new("InitiateMultipartUploadResult");
    out.field("Bucket", &ctx.bucket)
        .field("Key", &ctx.key)
        .field("UploadId", id);
    Ok(xml_response(
        StatusCode::OK,
        out.finish("InitiateMultipartUploadResult"),
    ))
}

async fn upload_part(app: &App, ctx: &Ctx<'_>, body: Body, intake: Intake) -> Result<Response> {
    let number: u32 = ctx
        .query("partNumber")
        .and_then(|value| value.parse().ok())
        .filter(|value| (1..=10_000).contains(value))
        .ok_or_else(|| {
            fail(
                400,
                "InvalidArgument",
                "Part number must be an integer between 1 and 10000, inclusive",
            )
        })?;
    let id = ctx.query("uploadId").unwrap_or_default().to_owned();
    app.store
        .upload(&ctx.bucket, &ctx.key, &id)
        .map_err(store_error)?;
    if ctx.headers.contains_key("x-amz-copy-source") {
        let (source_bucket, source_key) = copy_source(ctx)?;
        let source = app
            .store
            .head(&source_bucket, &source_key)
            .map_err(store_error)?
            .ok_or_else(|| fail(404, "NoSuchKey", "The specified key does not exist."))?;
        let range = copy_range(ctx.header("x-amz-copy-source-range").as_deref())?;
        let store = Arc::clone(&app.store);
        let (bucket, key) = (ctx.bucket.clone(), ctx.key.clone());
        let temp = temp_guard(store.temp_path());
        let copy_temp = temp.path().to_owned();
        let written = tokio::task::spawn_blocking(move || {
            store.copy_to_temp(&source_bucket, &source_key, &copy_temp, range)
        })
        .await
        .map_err(internal)?
        .map_err(store_error)?;
        temp.release();
        let store = Arc::clone(&app.store);
        let part = tokio::task::spawn_blocking(move || {
            store.put_part(&bucket, &key, &id, number, written)
        })
        .await
        .map_err(internal)?
        .map_err(store_error)?;
        let mut out = Writer::new("CopyPartResult");
        out.field("ETag", quoted(&part.etag))
            .field("LastModified", iso(source.modified_ms));
        return Ok(xml_response(StatusCode::OK, out.finish("CopyPartResult")));
    }
    let temp = temp_guard(app.store.temp_path());
    let received = intake
        .into_file(body, temp.path())
        .await
        .map_err(body_error)?;
    app.metrics.uploaded(received.size);
    if received.size > MAX_PART_BYTES {
        return Err(fail(
            400,
            "EntityTooLarge",
            "Your proposed upload exceeds the maximum allowed object size.",
        ));
    }
    let store = Arc::clone(&app.store);
    let (bucket, key) = (ctx.bucket.clone(), ctx.key.clone());
    let path = temp.release();
    let etag = hex::encode(received.md5);
    let part = tokio::task::spawn_blocking(move || {
        store.put_part(
            &bucket,
            &key,
            &id,
            number,
            crate::store::Written {
                path,
                size: received.size,
                etag,
                sha256: hex::encode(received.sha256),
                checksums: received.checksums,
            },
        )
    })
    .await
    .map_err(internal)?
    .map_err(store_error)?;
    let mut response = StatusCode::OK.into_response();
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&quoted(&part.etag)).map_err(internal)?,
    );
    for (name, algorithm) in crate::checksum::HEADERS {
        if let Some(value) = part.checksums.get(algorithm) {
            response
                .headers_mut()
                .insert(name, HeaderValue::from_str(value).map_err(internal)?);
        }
    }
    Ok(response)
}

fn list_parts(app: &App, ctx: &Ctx<'_>) -> Result<Response> {
    let id = ctx.query("uploadId").unwrap_or_default();
    let upload = app
        .store
        .upload(&ctx.bucket, &ctx.key, id)
        .map_err(store_error)?;
    let marker: u32 = ctx
        .query("part-number-marker")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let max: usize = ctx
        .query("max-parts")
        .and_then(|value| value.parse().ok())
        .unwrap_or(1000)
        .clamp(1, 1000);
    let parts: Vec<_> = app
        .store
        .parts(&ctx.bucket, &ctx.key, id)
        .map_err(store_error)?
        .into_iter()
        .filter(|part| part.number > marker)
        .collect();
    let truncated = parts.len() > max;
    let mut out = Writer::new("ListPartsResult");
    out.field("Bucket", &ctx.bucket)
        .field("Key", &ctx.key)
        .field("UploadId", id)
        .field("PartNumberMarker", marker);
    let shown = &parts[..parts.len().min(max)];
    if let Some(last) = shown.last() {
        out.field("NextPartNumberMarker", last.number);
    }
    out.field("MaxParts", max)
        .field("IsTruncated", truncated)
        .field("StorageClass", "STANDARD");
    out.open("Initiator")
        .field("ID", "s3lite")
        .field("DisplayName", "s3lite")
        .close("Initiator");
    out.open("Owner")
        .field("ID", "s3lite")
        .field("DisplayName", "s3lite")
        .close("Owner");
    for part in shown {
        out.open("Part")
            .field("PartNumber", part.number)
            .field("LastModified", iso(part.modified_ms))
            .field("ETag", quoted(&part.etag))
            .field("Size", part.size);
        for (_name, algorithm) in crate::checksum::HEADERS {
            if let Some(value) = part.checksums.get(algorithm) {
                out.field(&format!("Checksum{algorithm}"), value);
            }
        }
        out.close("Part");
    }
    let _ = upload;
    Ok(xml_response(StatusCode::OK, out.finish("ListPartsResult")))
}

async fn complete_upload(app: &App, ctx: &Ctx<'_>, body: Body, intake: Intake) -> Result<Response> {
    let id = ctx.query("uploadId").unwrap_or_default().to_owned();
    let (data, _) = intake.into_memory(body).await.map_err(body_error)?;
    let malformed = || {
        fail(
            400,
            "MalformedXML",
            "The XML you provided was not well-formed or did not validate against our published schema.",
        )
    };
    if data.len() as u64 > MAX_XML_BODY {
        return Err(malformed());
    }
    let items = xml::texts(&data).map_err(|_| malformed())?;
    let mut parts = Vec::new();
    let mut number: Option<u32> = None;
    let mut etag: Option<String> = None;
    for (path, value) in items {
        match path.as_str() {
            "CompleteMultipartUpload/Part" => {
                number = None;
                etag = None;
            }
            "CompleteMultipartUpload/Part/PartNumber" => {
                number = Some(value.parse().map_err(|_| malformed())?)
            }
            "CompleteMultipartUpload/Part/ETag" => etag = Some(unquote(&value)),
            _ => {}
        }
        if let (Some(n), Some(e)) = (number, etag.as_ref()) {
            parts.push((n, e.clone()));
            number = None;
            etag = None;
        }
    }
    if parts.is_empty() {
        return Err(malformed());
    }
    let store = Arc::clone(&app.store);
    let (bucket, key) = (ctx.bucket.clone(), ctx.key.clone());
    let (min_part, max_object) = (app.config.min_part_bytes, app.config.max_object_bytes);
    let meta = tokio::task::spawn_blocking(move || {
        store.complete_upload(&bucket, &key, &id, &parts, min_part, max_object)
    })
    .await
    .map_err(internal)?
    .map_err(store_error)?;
    let mut out = Writer::new("CompleteMultipartUploadResult");
    out.field(
        "Location",
        format!("/{}/{}", ctx.bucket, sigv4::canonical_path(&ctx.key)),
    )
    .field("Bucket", &ctx.bucket)
    .field("Key", &ctx.key)
    .field("ETag", quoted(&meta.etag));
    for (_name, algorithm) in crate::checksum::HEADERS {
        if let Some(value) = meta.checksums.get(algorithm) {
            out.field(&format!("Checksum{algorithm}"), value);
        }
    }
    Ok(xml_response(
        StatusCode::OK,
        out.finish("CompleteMultipartUploadResult"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_byte_ranges() {
        assert_eq!(parse_range("bytes=0-9", 100), Some(Some((0, 9))));
        assert_eq!(parse_range("bytes=90-", 100), Some(Some((90, 99))));
        assert_eq!(parse_range("bytes=-10", 100), Some(Some((90, 99))));
        assert_eq!(parse_range("bytes=50-500", 100), Some(Some((50, 99))));
        assert_eq!(parse_range("bytes=100-", 100), Some(None));
        assert_eq!(parse_range("bytes=0-1,4-5", 100), None);
        assert_eq!(parse_range("items=0-1", 100), None);
    }

    #[test]
    fn round_trips_continuation_tokens() {
        let token = token_encode('p', "照片/2026/");
        assert_eq!(
            token_decode(&token).ok(),
            Some((true, "照片/2026/".to_owned()))
        );
        assert!(token_decode("!!").is_err());
    }
}
