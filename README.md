# uup-api-go

English | [简体中文](README.zh.md)

A standalone, zero-third-party-dependency Go HTTP service and CLI for serving a
Windows Unified Update Platform (UUP) catalog and resolving Microsoft Windows
Update (FE3) delivery links.

## Features

- **Versioned v1 REST API & OpenAPI contract**: Paginated update listing,
  catalog filter options (`/v1/options`), revision details, language/edition
  variants, file lists, and live OpenAPI specification (`/v1/openapi.json`).
- **On-demand FE3 link resolution**: Resolves short-lived Microsoft delivery
  URLs for requested file identities without persisting device tickets or
  caching private links in public caches.
- **Built-in periodic catalog sync**: Optional background scheduler that scans
  active Windows 11 (25H2/24H2/23H2/22H2/21H2, LTSC, Insider channels),
  Windows 10 (22H2 & LTSC), and Windows Server (2025/23H2/2022/2019 & Insider)
  profiles on a configurable interval.
- **Offline & import tools**: Import existing UUP `fileinfo` JSON records,
  Microsoft `SyncUpdates` SOAP XML responses, and CompDB XML packs directly
  into the local store.
- **Traffic & resource bounds**: Enforces connection limits, concurrent worker
  and upstream budgets, global and per-IP rate limits, single-flight coalescing,
  and in-memory response caching with `ETag` support.
- **Flexible deployment**: Supports native TLS 1.2+, mount-point prefixes
  (`api_prefix`), and reverse proxies with explicit trusted proxy CIDRs.

## Requirements

- Go 1.22 or later (standard library only; no external Go modules).

## Building

```bash
go build -o uup-api ./cmd/uup-api
```

Run tests:

```bash
go test ./...
```

## Usage

### Generate Default Configuration

```bash
./uup-api config > config.json
```

### Run the Server

```bash
./uup-api serve -config config.json
```

Common CLI flags (explicit flags override values in `-config`):

| Flag | Default | Description |
| --- | --- | --- |
| `-config` | *(none)* | Path to a JSON configuration file |
| `-listen` | `127.0.0.1:8080` | HTTP/HTTPS listen address |
| `-data` | `data` | UUP database directory (`fileinfo/full`, `fileinfo/metadata`, `packs`) |
| `-api-prefix` | `/` | URL mount prefix (e.g. `/uup`) |
| `-ticket-file` | *(none)* | Owner-only (`0600`/`0400`) Windows Update device ticket file |
| `-locations-dir` | *(none)* | Private directory of pre-resolved FE3 `<update-id>.xml` responses |
| `-dns` | *(system)* | Optional DNS server (`IP` or `IP:port`) for FE3 queries |
| `-cors-origin` | *(none)* | Allowed CORS origin (`*` or `http(s)://host`) |

> Non-loopback listeners require `tls_cert` and `tls_key`, unless
> `allow_plain_http` is set to `true` (e.g. behind a TLS-terminating reverse
> proxy).

### Import Metadata Offline

```bash
# Import a fileinfo JSON entry
./uup-api import-fileinfo -data ./data [-id UUID[_rev.N]] FILE.json

# Import a SyncUpdates SOAP XML response
./uup-api import-sync -data ./data -arch arm64 -build 26100.1 -ring Retail RESPONSE.xml

# Import CompDB XML files into a pack index
./uup-api import-pack -data ./data -id UPDATE_ID -lang en-us -edition PROFESSIONAL COMPDB.xml ...
```

## Configuration

Example `config.json`:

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

Key configuration notes:

- `admin_token_file`: Private regular file (`0600` or `0400`) containing at
  least 32 printable non-space characters. Required to authorize `POST /v1/admin/sync`.
- `link_ttl_seconds`: Upper limit for reusing download links. Links are dropped
  earlier, once half of the shortest remaining link lifetime has passed.
- `sync_interval_seconds`: Set to `0` to disable background sync, or between
  `60` and `604800` seconds. When `sync_targets` is omitted, a curated default
  matrix of Windows 11, Windows 10, and Windows Server profiles is scanned.
  A target with `"upgrade_to": "25H2"` and an older `client_build` finds the
  feature update, which also carries the preinstalled apps.
- `proxy_route_root`: Set to `"/"` or `"//"` when a trusted reverse proxy
  strips `api_prefix` before forwarding requests.

## HTTP API Endpoints

All routes below are mounted under `api_prefix` (default `/`):

| Method | Path | Access | Description |
| --- | --- | --- | --- |
| `GET` | `/` | Public | Service discovery and v1 root links |
| `GET` | `/v1/openapi.json` | Public | OpenAPI 3.x contract |
| `GET` | `/v1/options` | Public | Available architectures, versions, languages, and editions |
| `GET` | `/v1/updates` | Public | Paginated catalog search and filtering |
| `GET` | `/v1/updates/{id}/revisions/{revision}` | Public | Revision metadata |
| `GET` | `/v1/updates/{id}/revisions/{revision}/variants` | Public | Available languages and editions |
| `GET` | `/v1/updates/{id}/revisions/{revision}/files` | Public | Filtered package file list |
| `POST` | `/v1/updates/{id}/revisions/{revision}/download-links` | Delivery | Resolve short-lived FE3 download URLs for requested files |
| `POST` | `/v1/admin/sync` | Admin | Trigger an authenticated Windows Update catalog scan |

Public `GET` endpoints never contact Windows Update and support `ETag`
revalidation.

## License

This project is licensed under the **GNU General Public License v3.0** — see
[LICENSE](LICENSE) for the full text.
