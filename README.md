# s3lite

一个用 Rust 写的轻量 S3 兼容对象存储：单个二进制，数据放在本地目录，配置只用环境变量。它只实现图片类服务实际要用到的 S3 子集，不打算成为完整的 MinIO。

## 设计定位

s3lite 面向**单人或单个公司/组织自用**，不是面向公众的多租户对象存储平台。使用者和密钥管理者属于同一个可信边界，可以按应用、成员或职责配置多个 key，以及只读或按桶/前缀授权的范围密钥，用于访问隔离和最小权限。

key 由管理员通过本地命令行、环境变量或凭据文件设定，也可以由 AI 在管理员授权下协助生成、配置和轮换；不提供在线注册、自助 key 管理、Web 管理台或完整 IAM/STS 体系。设计优先保持简单、低占用和易运维，不为了兼容完整 S3 而引入多租户、分布式集群和复杂账号系统。若未来出现跨信任边界、多节点或高可用需求，应重新评估选型，而不是默认扩展 s3lite。

Syntrofic 的图片服务（`image-service`）通过 S3 协议从这里拉取原图；任何 S3 客户端（AWS SDK、AWS CLI、boto3 等）都可以直接读写。

## 支持的操作

路径风格寻址（`http://host:9000/<bucket>/<key>`），签名为 AWS Signature V4。

| 类别 | 操作 |
| --- | --- |
| 桶 | ListBuckets、CreateBucket、HeadBucket、DeleteBucket（须为空）、GetBucketLocation |
| 对象 | PutObject、GetObject（单段 `Range`、`If-Match`/`If-None-Match`/`If-(Un)Modified-Since`、`response-*` 覆盖头）、HeadObject、DeleteObject、DeleteObjects |
| 列举 | ListObjectsV2（`prefix`、`delimiter`、`max-keys`、`continuation-token`、`start-after`、`encoding-type=url`）、ListObjects（V1，`marker`） |
| 分片上传 | CreateMultipartUpload、UploadPart、ListParts、CompleteMultipartUpload、AbortMultipartUpload；ETag 与 S3 相同（`md5(各分片 md5)-N`），除最后一片外每片至少 5 MiB |
| 鉴权 | `Authorization` 头签名、预签名 URL（`X-Amz-*` 查询参数，最长 7 天）、`aws-chunked` 流式上传（逐块验证 `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` 签名，接受 `STREAMING-UNSIGNED-PAYLOAD-TRAILER`）、`x-amz-content-sha256` 与 `Content-MD5` 校验 |
| 元数据 | `Content-Type`、`Cache-Control`、`Content-Disposition`、`Content-Encoding`、`Content-Language`、`Expires`、`x-amz-meta-*` |

未实现的请求返回标准的 `NotImplemented`：CopyObject/UploadPartCopy、版本控制、ACL/策略、标签、生命周期、对象锁、ListMultipartUploads、虚拟主机风格寻址等。权限模型：主密钥可读写全部桶；可另配只读密钥、按“桶/前缀”授权的范围密钥（见下文），并可把指定桶设为匿名只读。

## 范围密钥与签名注意事项

范围密钥（`S3LITE_SCOPED_KEYS_FILE`）让多个应用共用一个实例而互不可见。每个范围写作 `桶/前缀/`，例如 `photos/app/`：

- 对象请求（GET、HEAD、PUT、DELETE、分片上传）只有在对象键落在某个范围内时才放行，否则返回 `403 AccessDenied`。
- 列举（ListObjectsV2、ListObjects）**必须带 `prefix` 参数，且 `prefix` 要落在某个范围内**。不带 `prefix`、`prefix` 为空、只是范围的一部分（范围 `photos/app/` 下的 `app`、`ap`）或在范围之外，都返回 `403 AccessDenied`；`prefix=app/nested/` 这样比范围更窄的值可以。
- 桶级操作（ListBuckets、CreateBucket、DeleteBucket、GetBucketLocation 以及 `uploads`、`versioning`、`policy`、`acl`、`cors` 等子资源）一律拒绝。
- `"read_only": true` 的范围密钥再限制为 GET/HEAD。

SigV4 对查询串有严格要求：服务端先对参数名和值做百分号解码（权限判断用解码后的值），再按规范重新编码、按名称排序后验签。规范编码里除 `A-Z a-z 0-9 - . _ ~` 外的字符都要编码，所以 `prefix=app/` 签名时必须写成 `prefix=app%2F`，且请求行里的查询串要与签名所用的一致。AWS SDK 和 AWS CLI 会自动处理；自己拼 SigV4 的客户端如果在签名里漏编码 `/`，会得到 `403 SignatureDoesNotMatch`，容易误判为权限不足（权限不足是 `AccessDenied`）。

## 运行

```sh
cargo build --locked --release
S3LITE_ACCESS_KEY_ID=example-access \
S3LITE_SECRET_ACCESS_KEY=change-me-to-a-long-secret \
S3LITE_BUCKETS=photos \
S3LITE_DATA=./data ./target/release/s3lite
```

Docker：

```sh
docker build -t s3lite .
docker run -d -p 9000:9000 -v s3lite-data:/data \
  -e S3LITE_ACCESS_KEY_ID=example-access \
  -e S3LITE_SECRET_ACCESS_KEY_FILE=/run/secrets/s3lite_secret \
  -e S3LITE_BUCKETS=photos s3lite
```

镜像基于 `scratch`，只含静态二进制，以 UID 10001 运行，数据卷为 `/data`。生产环境请放在 HTTPS 反向代理之后，只对需要的内网服务开放端口。

| 变量 | 默认值 | 用途 |
| --- | --- | --- |
| `S3LITE_ACCESS_KEY_ID`、`S3LITE_SECRET_ACCESS_KEY` | 必填 | 主访问密钥，可读写；也可用 `*_FILE` 变体从文件读取 |
| `S3LITE_READ_ONLY_ACCESS_KEY_ID`、`S3LITE_READ_ONLY_SECRET_ACCESS_KEY` | 空 | 可选的只读密钥，只允许 GET 和 HEAD（读取、列举），写入和删除返回 `403 AccessDenied`；同样支持 `*_FILE` |
| `S3LITE_SCOPED_KEYS_FILE` | 空 | 可选，JSON 数组，每项 `{"access_key_id","secret_access_key","read_only":false,"scopes":["bucket/前缀/"]}`。范围密钥只能读写范围内的对象、只能在范围内列举（`prefix` 参数必须落在范围里），不能列 bucket、建删 bucket；`read_only: true` 时再限制为 GET/HEAD。适合多个应用共用一个 s3lite 而互不可见 |
| `S3LITE_LISTEN` | `127.0.0.1:9000`（镜像内 `0.0.0.0:9000`） | 监听地址 |
| `S3LITE_DATA` | `data`（镜像内 `/data`） | 数据目录 |
| `S3LITE_REGION` | `us-east-1` | `GetBucketLocation` 和 `HeadBucket` 返回的区域；签名接受客户端使用的任意区域 |
| `S3LITE_BUCKETS` | 空 | 启动时确保存在的桶，逗号分隔 |
| `S3LITE_PUBLIC_BUCKETS` | 空 | 允许匿名 `GET`/`HEAD` 对象的桶（启动时自动创建）；写入仍需签名 |
| `S3LITE_CORS_ORIGINS` | 空 | 允许浏览器直传的来源，逗号分隔，`*` 表示任意来源 |
| `S3LITE_MAX_OBJECT_BYTES` | 5 GiB | 单次 PUT 和分片合并后的对象上限 |
| `S3LITE_MIN_PART_BYTES` | 5 MiB | 分片（最后一片除外）的最小字节数 |
| `S3LITE_LOG` | `info` | 日志级别（`tracing` 过滤语法）；日志不记录密钥、签名和对象键 |

健康检查：`GET /-/health` 返回 `204`。

## 客户端示例

```sh
export AWS_ACCESS_KEY_ID=example-access AWS_SECRET_ACCESS_KEY=change-me-to-a-long-secret AWS_DEFAULT_REGION=us-east-1
aws --endpoint-url http://localhost:9000 s3 cp photo.jpg s3://photos/2026/photo.jpg
aws --endpoint-url http://localhost:9000 s3 presign s3://photos/2026/photo.jpg --expires-in 600
```

SDK 需要开启路径风格，例如 Rust 的 `force_path_style(true)`、JavaScript 的 `forcePathStyle: true`、boto3 的 `Config(s3={"addressing_style": "path"})`。

## 存储布局与一致性

- `<桶>/<哈希前两位>/<sha256(键)>.json` 保存对象元数据，`…-<uuid>.data` 保存该版本的字节。
- 每次写入先完整写入并 `fsync` 到 `.tmp/`，再改名为新的数据文件，最后原子替换元数据文件；读者看到的总是完整的旧版本或新版本。
- 启动时从元数据重建内存索引，删除崩溃遗留的临时文件和无主数据文件；超过 7 天未完成的分片上传每小时清理一次。
- 列举在内存索引上完成，不扫描磁盘。每个对象在内存中约占一个键加一条元数据的大小。

## 验证

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked          # 单元测试（含 AWS 文档中的 SigV4 和分块签名示例）+ AWS SDK for Rust 端到端测试（含只读密钥与范围密钥）
cargo build --locked && bash tests/awscli.sh   # AWS CLI v2 兼容性测试
```

### 持续集成

CI 定义在 [`ci/github-workflow.yml`](ci/github-workflow.yml)，包括 fmt、clippy、测试、AWS CLI 兼容性测试，以及 Docker 镜像构建与冒烟测试。推送这个仓库所用的令牌没有 GitHub `workflow` 权限，所以文件暂时没放进 `.github/workflows/`。启用方法：由有该权限的账号把文件移到 `.github/workflows/ci.yml` 后提交。可以在网页上新建该文件并粘贴内容，也可以先执行 `gh auth refresh -s workflow`，再运行：

```sh
git mv ci/github-workflow.yml .github/workflows/ci.yml
git commit -m "Enable CI" && git push
```

在开发机上的实测（x86_64 Linux，release 构建，glibc 动态链接）：二进制 1.8 MB（musl 静态链接版 1.9 MB）；空闲常驻内存约 4 MB；用 AWS CLI 分片上传并下载 200 MB 文件、同时用 32 个并发连接写入 3000 个 20 KB 对象后，峰值常驻内存约 40 MB。

## 许可证

MIT 或 Apache-2.0，任选其一。见 [LICENSE-MIT](LICENSE-MIT) 和 [LICENSE-APACHE](LICENSE-APACHE)。
