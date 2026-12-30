# SignServer

Linux NTQQ `wrapper.node` 签名服务，C#/.NET 实现。[去除了部分检测位，不确定是否全部干净，目前测试未出现异常]

使用前需自行从对应版本的 QQ 安装目录中提取 `wrapper.node`。

## 运行

```bash
# 默认监听 0.0.0.0:8080，使用当前目录下的 wrapper.node
./publish/SignServer
```

`custom_sbox.bin` 需要与可执行文件位于同一目录（项目编译时会自动复制到输出目录）。

## 参数说明

| 参数          | 默认值              | 说明                  |
| ----------- | ---------------- | ------------------- |
| `--host`    | `0.0.0.0`        | 监听地址                |
| `--port`    | `8080`           | 监听端口，也支持通过第一个位置参数指定 |
| `--wrapper` | `./wrapper.node` | `wrapper.node` 路径   |

## 运行时依赖

自行提取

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

## 支持的 QQ 版本

| QQ 版本          | 偏移          | 签名长度  |
| -------------- | ----------- | ----- |
| `3.2.36-55123` | `0x69225AC` | 48 字节 |
| `3.2.27-47354` | `0x56D81D1` | 32 字节 |
| `3.2.19-39038` | `0x5ADE220` | 32 字节 |
| `3.2.18-36497` | `0x59660D0` | 32 字节 |

已知版本会使用内置偏移表，未知版本会通过特征码自动探测偏移，也可以使用 `--offset` 手动指定

## API 接口

支持以下兼容接口：

| 方法     | 路径                             | 说明            |
| ------ | ------------------------------ | ------------- |
| `POST` | `/`                            | Legacy 签名接口   |
| `POST` | `/api/sign/<version>`          | Legacy 签名接口   |
| `POST` | `/api/sign/sec-sign`           | Sec-sign 签名接口 |
| `POST` | `/sign/sec-sign`               | Sec-sign 签名接口 |
| `GET`  | `/appinfo`、`/api/sign/appinfo` | 应用信息          |
| `GET`  | `/health`、`/healthz`           | 健康检查          |
| `GET`  | `/stats`、`/metrics`            | 运行统计          |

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

| 字段    | 类型     | 必填 | 说明                 |
| ----- | ------ | -- | ------------------ |
| `cmd` | string | 是  | 命令名称               |
| `seq` | number | 否  | 序列号，默认 `0`         |
| `src` | string | 否  | 待签名数据，十六进制字符串（hex） |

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

## 许可证

AGPL-3.0，详见 `LICENSE`。
