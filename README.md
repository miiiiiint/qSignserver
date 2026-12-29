# SignServer

Linux NTQQ `wrapper.node` 签名服务，C#/.NET 实现。

## 环境要求

- Linux x64
- .NET 9.0 SDK（编译）或 Runtime（运行）
- Linux NTQQ `wrapper.node` 及其运行时依赖
- GCC（`wrapper.node` 目录缺少 `libsymbols.so` 时需要，用于自动生成）

## 文件说明

| 文件 | 说明 |
|------|------|
| `signserver.cs` | 服务端源码，负责加载 Linux ELF 原生模块、调用签名函数并提供 HTTP 服务 |
| `newsign.csproj` | .NET 项目文件 |
| `wrapper.node` | Linux NTQQ 原生模块，包含 `sign` 函数 |
| `custom_sbox.bin` | `--hybrid` 混合缓存模式使用的 256 字节 S-box |
| `oracle_cache.json` | `--hybrid` 模式运行时生成的持久化缓存 |
| `windows-archive/` | 归档的原 Windows 版本文件 |
| `LICENSE` | AGPL-3.0 许可证 |

## 快速开始

### 1. 编译

```bash
# 发布 Linux x64 单文件可执行程序
dotnet publish newsign.csproj \
  -c Release \
  -r linux-x64 \
  --self-contained true \
  -p:PublishSingleFile=true \
  -p:IncludeNativeLibrariesForSelfExtract=true \
  -o ./publish

# 开发时也可直接运行
dotnet run --project newsign.csproj -- --wrapper ./wrapper.node --port 8080
```

### 2. 运行

```bash
# 默认监听 0.0.0.0:8080，使用当前目录下的 wrapper.node
./publish/SignServer

# 指定端口
./publish/SignServer 9090

# 指定 wrapper.node、QQ 版本与签名偏移
./publish/SignServer \
  --wrapper /opt/QQ/resources/app/wrapper.node \
  --offset 0x69225AC \
  --version 3.2.36-55123 \
  --port 8080

# 启用混合缓存
./publish/SignServer \
  --wrapper ./wrapper.node \
  --hybrid \
  --hybrid-cache ./oracle_cache.json
```

`custom_sbox.bin` 需要与可执行文件位于同一目录（项目编译时会自动复制到输出目录）。

### 3. 参数说明

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `--host` | `0.0.0.0` | 监听地址 |
| `--port` | `8080` | 监听端口，也支持通过第一个位置参数指定 |
| `--wrapper` | `./wrapper.node` | `wrapper.node` 路径 |
| `--offset` | 自动检测 | 签名函数偏移，如 `0x69225AC` |
| `--version` | 自动读取 | QQ 版本号，如 `3.2.36-55123` |
| `--qq-dir` | - | QQ 安装目录，用于读取版本和 AppId |
| `--sub-appid` | 自动读取 | `appinfo` 接口返回的 SubAppId |
| `--qua` | 自动生成 | 签名上下文使用的 QUA |
| `--hybrid` | 关闭 | 启用混合缓存签名 |
| `--hybrid-cache` | `oracle_cache.json` | 混合缓存文件路径 |
| `--no-anticheat-patch` | 默认启用补丁 | 禁用 FGESDK 反作弊补丁及签名上下文初始化 |
| `--skip-self-test` | 关闭 | 跳过启动时的 `wtlogin.login` 自检 |

### 4. 运行时依赖

`wrapper.node` 自身的动态库依赖需要能被系统动态链接器解析；不同 QQ 版本依赖可能不同，可用 `ldd wrapper.node` 查看，缺失时按启动报错安装对应系统库。

服务启动时会以 `RTLD_GLOBAL` 方式尝试预加载以下常见库，**加载失败会跳过且不会阻止启动**，因此它们不是全部强制依赖；只有当 `wrapper.node` 实际需要对应库时才必须安装：

- `libgnutls.so.30`
- `libssl.so.3`
- `libcrypto.so.3`
- `libpsl.so.5`
- `libnghttp2.so.14`
- `libbrotlidec.so.1`
- `libzstd.so.1`
- `libldap.so`
- `liblber.so`
- `libcurl.so.4`
- `librtmp.so.1`
- `libssh2.so.4`

如果 `wrapper.node` 所在目录不存在 `libsymbols.so`，服务会写入 `libsymbols.c` 并调用 `/usr/bin/gcc` 自动生成该文件，此时需要安装 GCC 且该目录可写；也可以提前自行编译 `libsymbols.so` 放到该目录以跳过生成。

### 5. 支持的 QQ 版本

| QQ 版本 | 偏移 | 签名长度 |
|----------|------|----------|
| `3.2.36-55123` | `0x69225AC` | 48 字节 |
| `3.2.27-47354` | `0x56D81D1` | 32 字节 |
| `3.2.19-39038` | `0x5ADE220` | 32 字节 |
| `3.2.18-36497` | `0x59660D0` | 32 字节 |

已知版本会使用内置偏移表，未知版本会通过特征码自动探测偏移，也可以使用 `--offset` 手动指定。

### 6. 混合缓存

`--hybrid` 会按 `(cmd, MD5(src))` 缓存 `wrapper.node` 的首次签名结果，后续相同请求由纯托管实现计算签名，减少重复的原生调用。缓存默认持久化到 `oracle_cache.json`，可通过 `--hybrid-cache` 修改路径。

当前的纯托管混合缓存仅处理 32 字节旧版签名；48 字节签名会直接透传 `wrapper.node` 结果，不写入缓存。

## API 接口

支持以下兼容接口：

| 方法 | 路径 | 说明 |
|------|------|------|
| `POST` | `/` | Legacy 签名接口 |
| `POST` | `/api/sign/<version>` | Legacy 签名接口 |
| `POST` | `/api/sign/sec-sign` | Sec-sign 签名接口 |
| `POST` | `/sign/sec-sign` | Sec-sign 签名接口 |
| `GET` | `/appinfo`、`/api/sign/appinfo` | 应用信息 |
| `GET` | `/health`、`/healthz` | 健康检查 |
| `GET` | `/stats`、`/metrics` | 运行统计 |

### POST /

Legacy 签名接口，请求与响应均为 JSON 格式。

**请求体：**

```json
{
  "cmd": "string",
  "seq": 12345,
  "src": "hex_encoded_data"
}
```

| 字段 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `cmd` | string | 是 | 命令名称 |
| `seq` | number | 否 | 序列号，默认 `0` |
| `src` | string | 否 | 待签名数据，十六进制字符串（hex） |

**成功响应：**

```json
{
  "platform": "Linux",
  "version": "3.2.36-55123",
  "value": {
    "sign": "hex_string",
    "extra": "hex_string",
    "token": "hex_string"
  }
}
```

**错误响应：**

```json
{
  "error": "error_message"
}
```

缺少 `cmd`、JSON 格式错误、`seq` 不是整数或 `src` 不是合法十六进制时返回 HTTP `400`。

### Sec-sign 接口

`POST /api/sign/sec-sign`、`POST /sign/sec-sign`，以及请求体包含 `command` 或 `body` 字段的请求，会返回 Lagrange V2 的 sec-sign 响应格式。

**请求体：**

```json
{
  "command": "wtlogin.trans_emp",
  "seq": 1,
  "body": "0A0B0C"
}
```

**成功响应：**

```json
{
  "code": 0,
  "message": "",
  "platform": "Linux",
  "version": "3.2.36-55123",
  "value": {
    "sec_sign": "hex_string",
    "sec_extra": "hex_string",
    "sec_token": "hex_string"
  }
}
```

### 应用信息与状态接口

```bash
curl http://localhost:8080/appinfo
curl http://localhost:8080/health
curl http://localhost:8080/stats
```

`GET /health`（或 `/healthz`）响应：

```json
{
  "status": "ok",
  "uptime_seconds": 12.3,
  "platform": "Linux",
  "version": "3.2.36-55123"
}
```

`GET /appinfo`（或 `/api/sign/appinfo`）返回 `Os`、`Kernel`、`VendorOs`、`CurrentVersion`、`Qua`、`MiscBitmap`、`AppId`、`SubAppId`、`AppClientVersion`、`MainSigMap`、`SubSigMap`、`NTLoginType`、`PackageName`、`WtLoginSdk`、`PTVersion`、`SsoVersion` 等字段。

`GET /stats`（或 `/metrics`）返回运行时长和统计信息；原生模式下包含 `call_count`、`avg_native_ms`、`total_native_ms`，混合缓存模式下还会包含 `native_calls`、`cache_hits`、`cache_size`、`hit_rate`。

### 示例

```bash
curl -X POST http://localhost:8080/ \
  -H "Content-Type: application/json" \
  -d '{"cmd":"wtlogin.login","seq":1,"src":"00"}'

curl -X POST http://localhost:8080/api/sign/sec-sign \
  -H "Content-Type: application/json" \
  -d '{"command":"wtlogin.trans_emp","seq":1,"body":"0A0B0C"}'
```

## 许可证

AGPL-3.0，详见 `LICENSE`。
