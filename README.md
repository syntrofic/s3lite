# s3lite

一个用 Rust 写的轻量 S3 兼容对象存储：单个二进制，数据放在本地目录，配置只用环境变量。它只实现图片类服务实际要用到的 S3 子集，不打算成为完整的 MinIO。

## 设计定位

s3lite 面向**单人或单个公司/组织自用**，不是面向公众的多租户对象存储平台。使用者和密钥管理者属于同一个可信边界，可以按应用、成员或职责配置多个 key，以及只读或按桶/前缀授权的范围密钥，用于访问隔离和最小权限。

版本变更见 [CHANGELOG.md](CHANGELOG.md)。

key 由管理员通过本地命令行、环境变量或凭据文件设定，也可以由 AI 在管理员授权下协助生成、配置和轮换；不提供在线注册、自助 key 管理、Web 管理台或完整 IAM/STS 体系。设计优先保持简单、低占用和易运维，不为了兼容完整 S3 而引入多租户、分布式集群和复杂账号系统。若未来出现跨信任边界、多节点或高可用需求，应重新评估选型，而不是默认扩展 s3lite。

Syntrofic 的图片服务（`image-service`）通过 S3 协议从这里拉取原图；任何 S3 客户端（AWS SDK、AWS CLI、boto3 等）都可以直接读写。

## 支持的操作

路径风格寻址（`http://host:9000/<bucket>/<key>`），签名为 AWS Signature V4。

| 类别 | 操作 |
| --- | --- |
| 桶 | ListBuckets、CreateBucket、HeadBucket、DeleteBucket（须为空）、GetBucketLocation |
| 对象 | PutObject、GetObject（单段 `Range`、`If-Match`/`If-None-Match`/`If-(Un)Modified-Since`、`response-*` 覆盖头）、HeadObject、DeleteObject、DeleteObjects、CopyObject |
| 列举 | ListObjectsV2（`prefix`、`delimiter`、`max-keys`、`continuation-token`、`start-after`、`encoding-type=url`）、ListObjects（V1，`marker`） |
| 分片上传 | CreateMultipartUpload、UploadPart、UploadPartCopy、ListParts、ListMultipartUploads、CompleteMultipartUpload、AbortMultipartUpload；ETag 与 S3 相同（`md5(各分片 md5)-N`），除最后一片外每片至少 5 MiB |
| 鉴权 | `Authorization` 头签名、预签名 URL（`X-Amz-*` 查询参数，最长 7 天）、`aws-chunked` 流式上传（逐块验证 `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` 签名，接受 `STREAMING-UNSIGNED-PAYLOAD-TRAILER`）、`x-amz-content-sha256` 与 `Content-MD5` 校验 |
| 校验和 | 校验并返回 `x-amz-checksum-sha256`、`x-amz-checksum-crc32`、`x-amz-checksum-crc32c`、`x-amz-checksum-crc64nvme`；支持普通请求头和 `aws-chunked` trailer |
| 元数据 | `Content-Type`、`Cache-Control`、`Content-Disposition`、`Content-Encoding`、`Content-Language`、`Expires`、`x-amz-meta-*`；新写入对象保存内容 SHA-256 |

未实现的请求返回标准的 `NotImplemented`：版本控制、ACL/策略、标签、对象锁、虚拟主机风格寻址等。权限模型：主密钥可读写全部桶；可另配只读密钥、按“桶/前缀”授权的范围密钥（见下文），并可把指定桶设为匿名只读。范围密钥读取复制源对象时，源对象也必须位于同一组授权范围内。

## 范围密钥与签名注意事项

范围密钥（`S3LITE_SCOPED_KEYS_FILE`）让多个应用共用一个实例而互不可见。每个范围写作 `桶/前缀/`，例如 `photos/app/`：

- 对象请求（GET、HEAD、PUT、DELETE、分片上传）只有在对象键落在某个范围内时才放行，否则返回 `403 AccessDenied`。
- 列举（ListObjectsV2、ListObjects）**必须带 `prefix` 参数，且 `prefix` 要落在某个范围内**。不带 `prefix`、`prefix` 为空、只是范围的一部分（范围 `photos/app/` 下的 `app`、`ap`）或在范围之外，都返回 `403 AccessDenied`；`prefix=app/nested/` 这样比范围更窄的值可以。
- 桶级操作（ListBuckets、CreateBucket、DeleteBucket、GetBucketLocation 以及 `uploads`、`versioning`、`policy`、`acl`、`cors` 等子资源）一律拒绝。
- `"read_only": true` 的范围密钥再限制为 GET/HEAD。

SigV4 对查询串有严格要求：服务端先对参数名和值做百分号解码（权限判断用解码后的值），再按规范重新编码、按名称排序后验签。规范编码里除 `A-Z a-z 0-9 - . _ ~` 外的字符都要编码，所以 `prefix=app/` 签名时必须写成 `prefix=app%2F`，且请求行里的查询串要与签名所用的一致。AWS SDK 和 AWS CLI 会自动处理；自己拼 SigV4 的客户端如果在签名里漏编码 `/`，会得到 `403 SignatureDoesNotMatch`，容易误判为权限不足（权限不足是 `AccessDenied`）。

## 命令行管理

key 由管理员在本地管理，不提供 Web 控制台或在线账号系统。

```sh
# 初始化数据目录、环境文件和范围 key 文件；管理员 secret 只输出一次
s3lite init --data ./data --env-file ./s3lite.env --keys-file ./s3lite-keys.json

# 添加应用 key；可重复 --scope，也可添加为只读
s3lite key add --file ./s3lite-keys.json --name chronoframe \
  --scope media/chronoframe/ --read-only

# 列表永不输出 secret
s3lite key list --file ./s3lite-keys.json

# 轮换或删除
s3lite key rotate --file ./s3lite-keys.json --access-key-id CHRONOFRAME_XXXX
s3lite key remove --file ./s3lite-keys.json --access-key-id CHRONOFRAME_XXXX

# 离线完整性检查；--deep 重新计算内容 SHA-256
s3lite fsck --data ./data --deep

# 只修复孤儿数据、临时文件和超过 7 天的未完成分片上传
s3lite fsck --data ./data --fix

# 查看容量
s3lite stats --data ./data

# 离线查看未完成分片；修改前停止服务
s3lite uploads list --data ./data
s3lite uploads abort --data ./data --upload-id <UUID> --yes

# 软删除回收站；修改前停止服务
s3lite trash list --data ./data
s3lite trash restore --data ./data --bucket media --key app/old.jpg
s3lite trash purge --data ./data --bucket media --key app/old.jpg --yes
```

`init`、`key add` 和 `key rotate` 会把 secret 输出一次；后续列表和日志不输出 secret。修改 key 文件后需要重启服务。所有命令支持 `--json`，便于 AI 在管理员授权下调用。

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
| `S3LITE_TRASH_DAYS` | 0 | 软删除保留天数；`0` 表示直接永久删除 |
| `S3LITE_LIFECYCLE_FILE` | 空 | JSON 数组文件，每项为 `{"bucket":"media","prefix":"tmp/","expire_days":30}` |
| `S3LITE_MAINTENANCE_INTERVAL_SECS` | 3600 | 清理过期回收站、未完成分片和生命周期对象的间隔 |
| `S3LITE_METRICS` | false | 启用仅管理员 key 可访问的 `GET /metrics` |

软删除只改变 S3 可见性，不立即释放数据空间；超过保留天数后由维护任务永久清理。生命周期规则按对象最后修改时间匹配，过期后直接永久删除，不进入回收站。
| `S3LITE_LOG` | `info` | 日志级别（`tracing` 过滤语法）；日志不记录密钥、签名和对象键 |

健康检查：`GET /-/health` 返回 `204`。

## 指标

设置 `S3LITE_METRICS=true` 后，可通过管理员 key 访问 `GET /metrics`。只读 key 和范围 key 会被拒绝，未签名请求也会被拒绝。

```sh
curl --aws-sigv4 'aws:amz:us-east-1:s3' \
  --user "$S3LITE_ACCESS_KEY_ID:$S3LITE_SECRET_ACCESS_KEY" \
  http://127.0.0.1:9000/metrics
```

指标包括请求数、错误数、上传/响应字节、活跃与回收站对象数量及容量、未完成分片数量。

## 客户端示例

```sh
export AWS_ACCESS_KEY_ID=example-access AWS_SECRET_ACCESS_KEY=change-me-to-a-long-secret AWS_DEFAULT_REGION=us-east-1
aws --endpoint-url http://localhost:9000 s3 cp photo.jpg s3://photos/2026/photo.jpg
aws --endpoint-url http://localhost:9000 s3 presign s3://photos/2026/photo.jpg --expires-in 600
```

SDK 需要开启路径风格，例如 Rust 的 `force_path_style(true)`、JavaScript 的 `forcePathStyle: true`、boto3 的 `Config(s3={"addressing_style": "path"})`。

## 存储布局与一致性

- `<桶>/<哈希前两位>/<sha256(键)>.json` 保存活跃对象元数据，`…-<uuid>.data` 保存字节；启用回收站后，删除的对象元数据使用同目录的 `.trash` 扩展名，数据文件保留原位。
- 回收站中的对象不出现在 S3 列举和读取中；可用 `s3lite trash restore` 恢复，或用 `trash purge` 永久删除。恢复目标已存在同名活跃对象时会拒绝覆盖。
- 每次写入先完整写入并 `fsync` 到 `.tmp/`，再改名为新的数据文件，最后原子替换元数据文件；读者看到的总是完整的旧版本或新版本。
- 新对象保存内容 SHA-256，`s3lite fsck --deep` 可检测静默损坏；旧对象没有 SHA-256 时仍检查元数据、文件存在性和大小。对象还保存 S3 SHA-256、CRC32、CRC32C 和 CRC64/NVME 校验和，用于请求校验和客户端回读。
- 启动时从元数据重建内存索引，删除崩溃遗留的临时文件和无主数据文件；元数据指向的数据文件缺失时启动失败并提示运行 `fsck`，不会静默删除对象记录。
- 超过 7 天未完成的分片上传每小时清理一次。
- 列举在内存索引上完成，不扫描磁盘。每个对象在内存中约占一个键加一条元数据的大小。

## 验证

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked          # 单元测试（含 AWS 文档中的 SigV4 和分块签名示例）+ AWS SDK for Rust 端到端测试（含只读密钥与范围密钥）
cargo build --locked && bash tests/awscli.sh   # AWS CLI v2 兼容性测试
```

### 持续集成

CI 定义在 [`.github/workflows/ci.yml`](.github/workflows/ci.yml)，对 `main` 推送和所有 PR 自动执行 fmt、clippy、单元测试、AWS SDK for Rust 端到端测试、AWS CLI 兼容性测试，以及 Docker 镜像构建与冒烟测试。

## 许可证

MIT 或 Apache-2.0，任选其一。见 [LICENSE-MIT](LICENSE-MIT) 和 [LICENSE-APACHE](LICENSE-APACHE)。
