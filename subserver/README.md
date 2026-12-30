# Subserver - Clash Subscription Server

Go implementation of Clash subscription conversion service with integrated subconverter.

## Features

- Clash/Surfboard subscription generation
- Cloudflare better IPs integration
- Vmess node processing with SNI fix
- Built-in subconverter (no separate service needed)
- Concurrent conversion with lock management
- Response caching for performance

## Quick Start

### Docker Compose

```bash
cp .env.example .env
# Edit .env with your credentials
docker-compose up -d
```

### Manual Docker

```bash
docker run -d \
  -p 8080:8080 \
  -e SUBSCRIPTION_URLS=https://zcvss.com/microsoft/db134ff893149b3af98c893c910d89f3 \
  ghcr.io/hzhq1255/my-clash-config-rule/subserver:v0.0.4
```

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `SERVER_PORT` | No | 8080 | HTTP server port |
| `PUBLIC_ORIGIN` | No | `https://` + request host | Public HTTPS origin for Surfboard updates and Mihomo node downloads. Set explicitly behind a reverse proxy, e.g. `https://sub.example.com`. |
| `LOG_LEVEL` | No | info | Log level (debug/info) |
| `SUBSCRIPTION_URLS` | Yes | - | One or more direct subscription URLs, separated by newlines |
| `SUBSCRIPTION_USER_AGENT` | No | `mihomo/1.19.34` | Single-line User-Agent for upstream subscription requests only. Client headers are not forwarded. |
| `EXTEND_SUB_NODES` | No | - | Additional nodes to prepend |
| `GHPROXY_DOMAIN` | No | ghp.ci | GitHub proxy domain |
| `SUBCONVERTER_VERSION` | No | v0.9.2 | Subconverter version |
| `SUBCONVERTER_DOWNLOAD_URL` | No | - | Custom subconverter URL |

Deprecated but still parsed:

| Variable | Description |
|----------|-------------|
| `ZCSSR_USER_EMAIL` | Legacy login email, no longer used by the active subscription flow |
| `ZCSSR_USER_PASSWD` | Legacy login password, no longer used by the active subscription flow |
| `ZCSSR_DOMAIN` | Legacy site domain, kept for possible future authenticated requests |

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/sub/links.txt` | GET | Merged subscription (base64) |
| `/sub/normal-ruleset.yaml` | GET | Mihomo configuration with dynamic node and rule providers |
| `/sub/normal.yaml` | GET | Expanded Clash configuration (`?lite=true` for fewer rules) |
| `/sub/surfboard.txt` | GET | Surfboard fallback (`?lite=true` supported); only nodes exported by the converter are available |
| `/sub/convert_cf_better_ips` | GET | CF better IPs conversion |
| `/health` | GET | Process liveness; never contacts subscription sources |
| `/health/subscription` | GET | Source health using the same cache and refresh cooldown as downloads; does not run the converter |

The four subscription routes forward the first nonempty `Subscription-Userinfo`
header from an upstream that returned usable nodes. This is not a sum of
multiple plans. Extra self-hosted nodes do not contribute usage.

Each source is cached in memory for 5 minutes. After a failed refresh, requests
reuse its last usable nodes and metadata for at most 24 hours **from the last
success**. The next request after a 60-second cooldown retries that source.
Restarting the process clears this cache.

`X-Subscription-Status` reports `fresh`, `stale` (using older data), `partial`
(some sources unavailable, no stale data used), or `unavailable`. The source
health endpoint returns JSON `{"status":"fresh"}` with HTTP 200, or the other
states with HTTP 503. Downloads still work while stale or partial. If no
source is usable, downloads return 503 rather than a self-only subscription.

Each converted variant is reused
for up to 24 hours unless the merged content changes. Surfboard update headers
are added per request. Changes to the embedded Mihomo template require a
rebuild; the traditional outputs use the remote `Normal*.ini` files.

## Development

`🤖 AI节点` defaults to Yunyoo. Each fallback changes paths only within
one landing server; RackNerd is opt-in. `ai-chain` creates two TCP copies
in Ruleset. The expanded profiles use `service.ExpandedAI` after conversion
to attach `dialer-proxy` (Mihomo) or `underlying-proxy` (Surfboard).
Only original HK/JP/TW/SG airport nodes can be relays. Missing sites reject
traffic instead of selecting a different exit. Existing saved choices take
precedence over the defaults. Changing a server's upstream egress (e.g. WARP)
can still change its public IP.

Mihomo checks use HTTPS and require a 204 response. Ruleset groups share
the `custom` provider's 300-second checks (5-second timeout), including
direct AI nodes and relay candidates. `ai-chain` checks the separate chained
paths every 120 seconds (8-second timeout). Both providers skip idle rounds.
Normal and Lite keep explicit proxy lists, so checks remain per group and
can overlap. They use lazy checks, with 60 seconds for AI sites and 300
seconds for the relay pool. Surfboard keeps its existing HTTP probe format
and also uses the 300-second relay interval.

Edit `internal/handler/templates/normal_ruleset.yaml.tmpl` for public groups and
rule order. Run `go run ./cmd/renderini` from `subserver/` and review both
generated `clash/config/Normal*.ini` files. `go test ./...` checks for drift.
The INIs include explicit mainland game domains, not Mihomo GEOSITE rules.
Lite omits BanEasyListChina and UURemoteDirect. Publish the server with empty
group handling before updating the remote INIs.

```bash
# Install dependencies
go mod download

# Run tests
go test ./...

# Build
go build -o server ./cmd/server

# Run
./server
```

## Deployment

### Racknerd

Update `/root/services/docker-compose.yml`:

```yaml
services:
  sub-server:
    image: ghcr.io/hzhq1255/my-clash-config-rule/subserver:0.0.1
    # ... environment variables
```

Then:

```bash
docker-compose pull
docker-compose up -d sub-server
```

## License

MIT
