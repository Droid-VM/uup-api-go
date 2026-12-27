# uup-api-go

[English](README.md) | 简体中文

一个独立、无第三方 Go 依赖的 HTTP 服务与命令行工具，用于提供 Windows Unified
Update Platform（UUP）目录查询服务并按需解析 Microsoft Windows Update（FE3）
下载链接。

## 主要特性

- **版本化 v1 REST API 与 OpenAPI 契约**：提供分页更新列表、目录筛选项
  （`/v1/options`）、版本修订详情、语言/版本变体、文件清单以及在线 OpenAPI
  规范（`/v1/openapi.json`）。
- **按需解析 FE3 下载链接**：仅针对请求的文件标识解析微软短时效下载地址，不持久化
  设备票据，也不将私有链接写入公共缓存。
- **内置定时目录同步调度器**：可选后台定时扫描 Windows 11（25H2/24H2/23H2/22H2/
  21H2、LTSC、Insider 各通道）、Windows 10（22H2 与 LTSC）以及 Windows Server
  （2025/23H2/2022/2019 与 Insider）活跃配置。
- **离线元数据导入**：支持将既有 UUP `fileinfo` JSON、Microsoft `SyncUpdates`
  SOAP XML 响应和 CompDB XML 包直接导入本地目录库。
- **流量与资源限制**：内置最大连接数、并发工作协程数、上游请求并发配额、全局与
  单 IP 限流、并发请求合并（single-flight）及支持 `ETag` 的内存响应缓存。
- **灵活部署**：原生支持 TLS 1.2+、自定义挂载前缀（`api_prefix`）以及显式配置
  受信任代理 CIDR 的反向代理模式。

## 环境要求

- Go 1.22 或更高版本（仅使用标准库，无外部模块依赖）。

## 构建与测试

```bash
go build -o uup-api ./cmd/uup-api
```

运行单元测试：

```bash
go test ./...
```

## 使用方法

### 生成默认配置文件

```bash
./uup-api config > config.json
```

### 启动服务

```bash
./uup-api serve -config config.json
```

常用命令行参数（显式传入的参数会覆盖 `-config` 中的对应字段）：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-config` | *(无)* | JSON 配置文件路径 |
| `-listen` | `127.0.0.1:8080` | HTTP/HTTPS 监听地址 |
| `-data` | `data` | UUP 数据目录（包含 `fileinfo/full`、`fileinfo/metadata`、`packs`） |
| `-api-prefix` | `/` | API 路由挂载前缀（例如 `/uup`） |
| `-ticket-file` | *(无)* | 仅属主可读（`0600`/`0400`）的 Windows Update 设备票据文件 |
| `-locations-dir` | *(无)* | 存放预解析 FE3 `<update-id>.xml` 响应的私有目录 |
| `-dns` | *(系统默认)* | 可选用于 FE3 连接的 DNS 服务器（`IP` 或 `IP:port`） |
| `-cors-origin` | *(无)* | 允许的 CORS 来源（`*` 或 `http(s)://host`） |

> 监听非回环地址时必须同时配置 `tls_cert` 与 `tls_key`，除非在 TLS 反向代理后
> 显式将 `allow_plain_http` 设为 `true`。

### 离线导入元数据

```bash
# 导入单个 fileinfo JSON 文件
./uup-api import-fileinfo -data ./data [-id UUID[_rev.N]] FILE.json

# 导入 SyncUpdates SOAP XML 响应
./uup-api import-sync -data ./data -arch arm64 -build 26100.1 -ring Retail RESPONSE.xml

# 将 CompDB XML 导入为 pack 索引
./uup-api import-pack -data ./data -id UPDATE_ID -lang en-us -edition PROFESSIONAL COMPDB.xml ...
```

## 配置示例

示例 `config.json`：

```json
{
  "listen": "127.0.0.1:8080",
  "data": "data",
  "api_prefix": "/uup",
  "proxy_route_root": "/",
  "trusted_proxies": ["127.0.0.1/32"],
  "allow_plain_http": true,
  "admin_token_file": "/etc/uup-api/admin.token",
  "cache_mib": 128,
  "metadata_ttl_seconds": 60,
  "link_ttl_seconds": 1800,
  "sync_interval_seconds": 21600
}
```

关键配置说明：

- `admin_token_file`：权限为 `0600` 或 `0400` 的普通文件，内容需包含至少 32 个
  非空白可打印 ASCII 字符，用于鉴权 `POST /v1/admin/sync`。
- `link_ttl_seconds`：下载链接的最长缓存时间。最早到期的链接剩余有效期过半时，
  会提前重新获取。
- `sync_interval_seconds`：设为 `0` 关闭后台同步，或设为 `60` 至 `604800` 秒。
  当未配置 `sync_targets` 时，将自动使用内置的 Windows 11 / 10 / Server 默认
  扫描列表。扫描目标设置 `"upgrade_to": "25H2"` 并使用较旧的 `client_build` 时，
  会查到功能更新，其中还包含预装应用。
- `proxy_route_root`：当受信任的反向代理在转发前剥离了 `api_prefix` 时，设为
  `"/"` 或 `"//"`。

## HTTP API 路由

所有接口均挂载于 `api_prefix` 下（默认为 `/`）：

| 方法 | 路径 | 访问级别 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/` | 公开 | 服务发现与 v1 根入口 |
| `GET` | `/v1/openapi.json` | 公开 | OpenAPI 3.x 接口定义 |
| `GET` | `/v1/options` | 公开 | 可用架构、版本、语言与发行版筛选项 |
| `GET` | `/v1/updates` | 公开 | 分页搜索与筛选更新列表 |
| `GET` | `/v1/updates/{id}/revisions/{revision}` | 公开 | 获取修订版本元数据 |
| `GET` | `/v1/updates/{id}/revisions/{revision}/variants` | 公开 | 获取可用语言与版本变体 |
| `GET` | `/v1/updates/{id}/revisions/{revision}/files` | 公开 | 获取筛选后的包文件清单 |
| `POST` | `/v1/updates/{id}/revisions/{revision}/download-links` | 分发 | 按需解析指定文件的短时效 FE3 下载地址 |
| `POST` | `/v1/admin/sync` | 管理 | 触发经鉴权的 Windows Update 目录扫描 |

所有公开 `GET` 接口均不访问微软上游服务器，且支持 `ETag` 缓存校验。

## 许可证

本项目基于 **GNU General Public License v3.0** 协议开源，详见 [LICENSE](LICENSE)。
