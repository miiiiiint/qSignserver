# SignServer

Windows NTQQ `9.9.26-44343` 签名服务

## 环境要求

- Windows x64
- .NET 9.0 Runtime

## 文件说明

| 文件 | 说明 |
|------|------|
| `signserver.cs` | 服务端源码 |
| `wrapper.node` | NTQQ 9.9.26-44343 的原生 DLL，包含 `sign` 函数 |
| `newsign.csproj` | .NET 项目文件 |
| `dll/` | `wrapper.node` 运行时依赖的 DLL 文件 |

## 快速开始

### 1. 编译

```bash
dotnet publish -c Release -r win-x64
```

### 2. 运行


```bash
# 默认端口 8081
SignServer.exe

# 指定端口
SignServer.exe 9090
```

### 3. 所需 DLL 清单

以下 DLL 必须与 `wrapper.node` 和编译好的 `SignServer.exe` 放在同一目录

- `avif_convert.dll`
- `broadcast_ipc.dll`
- `ffmpeg.dll`
- `libglib-2.0-0.dll`
- `libgobject-2.0-0.dll`
- `libvips-42.dll`
- `LightQuic.dll`
- `ncnn.dll`
- `opencv.dll`
- `QBar.dll`
- `QQNT.dll`

## API 接口

### POST /

签名接口，请求与响应均为 JSON 格式。

**请求体：**

```json
{
  "cmd": "string",
  "seq": 12345,
  "src": "hex_or_base64_encoded_data"
}
```

| 字段 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `cmd` | string | 是 | 命令名称|
| `seq` | number | 否 | 序列号，默认 `0` |
| `src` | string | 否 | 待签名数据，支持 hex / base64 / 纯文本 |

**成功响应：**

```json
{
  "value": {
    "token": "hex_string",
    "extra": "hex_string",
    "sign": "hex_string"
  }
}
```
**错误响应：**

```json
{
  "error": "error_message"
}
```

### 示例

```bash
curl -X POST http://localhost:8081/ \
  -H "Content-Type: application/json" \
  -d '{"cmd":"sign","seq":1,"src":"deadbeef"}'
```
