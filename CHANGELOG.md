# Changelog

## 0.2.0

### Data safety and operations

- Store content SHA-256 and S3 SHA-256/CRC32/CRC32C/CRC64-NVME checksums for new objects.
- Add `s3lite fsck --deep/--fix` and `s3lite stats`.
- Fail startup when object metadata points to missing data instead of silently dropping the object.
- Add `s3lite init` and `s3lite key add/list/remove/rotate`; secrets are printed only at creation or rotation.
- Add `s3lite uploads list/abort` and `s3lite trash list/restore/purge`.
- Add optional administrator-only Prometheus `/metrics`.
- Enable GitHub Actions CI, AWS SDK/CLI compatibility tests, crash recovery tests and metrics authorization tests.

### S3 functionality

- Add `CopyObject` and `UploadPartCopy`.
- Add `ListMultipartUploads`.
- Add optional soft-delete trash with configurable retention.
- Add bucket/prefix lifecycle expiration rules.
- Apply scoped-key authorization to copy sources.
- Validate and return `x-amz-checksum-*` headers, including `aws-chunked` trailers.

### Compatibility

- Accept SigV4 header requests without `x-amz-content-sha256` by using the empty-payload hash, matching curl and other generic SigV4 clients.
- Keep path-style addressing and the existing single-binary, local-directory design.
