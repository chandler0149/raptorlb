# RaptorLB RESTful API Documentation

RaptorLB provides a built-in HTTP server to monitor status in real-time, toggle backends and inbounds dynamically, and manage AdBlock filter rules.

By default, the Web API can listen on a TCP port or a Unix Domain Socket (UDS). Configure this in your `config.yaml` under the `web` section:

```yaml
web:
  enabled: true
  listen: "0.0.0.0:9090" # or "unix:///var/run/raptorlb-web.sock"
```

---

## 1. Status & Metrics

### GET `/`
Returns basic API information and version.

**Response:**
```json
{
  "status": "ok",
  "name": "RaptorLB API",
  "version": "1.4.0-abcdef"
}
```

### GET `/api/status`
Returns the comprehensive real-time status of the proxy, including memory usage, backends, nested groups (tree), inbound listeners, active clients, and AdBlock metrics.

**Response:**
```json
{
  "backends": [
    {
      "name": "socks-us-1",
      "type": "socks5",
      "address": "12.34.56.78:1080",
      "healthy": true,
      "latency_ms": 145,
      "ewma_latency_ms": 138,
      "circuit_open": false,
      "total_checks": 100,
      "successful_checks": 98,
      "health_rate": 0.98,
      "active_connections": 10,
      "tx_bytes": 1048576,
      "rx_bytes": 2097152,
      "enabled": true
    }
  ],
  "tree": [
    {
      "name": "us-fallback",
      "strategy": "failover",
      "children": ["socks-us-1", "direct-out"]
    }
  ],
  "memory": {
    "rss": 15432000,
    "vmsize": 20045000
  },
  "system": {
    "pid": 12345,
    "uptime_secs": 86420,
    "open_fds": 128,
    "max_fds": 65536,
    "threads": 8,
    "load_avg": [0.42, 0.35, 0.28],
    "vol_ctx_switches": 142050,
    "invol_ctx_switches": 3120,
    "version": "1.5.2-abcdef"
  },
  "inbounds": [
    {
      "name": "SOCKS5 (127.0.0.1:1080)",
      "listen": "127.0.0.1:1080",
      "inbound_type": "socks5",
      "active_connections": 5,
      "total_connections": 100,
      "tx_bytes": 50000,
      "rx_bytes": 80000,
      "enabled": true
    }
  ],
  "clients": [],
  "domains": [],
  "blocked_domains": [],
  "adblock": {
    "enabled": true,
    "block_rules_count": 50432,
    "allow_rules_count": 12,
    "blocked_requests": 34
  }
}
```

---

## 2. Dynamic Control (Backends & Inbounds)

### POST `/api/backends/{name}/enable`
Enables a specific backend node by name.

**Response:** `200 OK` or `404 Not Found`

### POST `/api/backends/{name}/disable`
Disables a specific backend node by name. Disabled backends will immediately stop receiving new connections, but active connections are not forcefully dropped.

**Response:** `200 OK` or `404 Not Found`

### POST `/api/groups/{name}/reorder`
Reorders the failover member priority of a routing group dynamically (and persists the order to SQLite when `run_dir` is configured). Any existing members not listed in `order` remain appended in their previous order.

**Payload:**
```json
{
  "order": ["member-2", "member-1", "member-3"]
}
```

**Response:** `200 OK` (`{"status": "ok", "group": "telegram-group", "order": ["member-2", "member-1", "member-3"]}`) or `404 Not Found`

### POST `/api/failover/reorder`
Reorders the global default fallback (`failover_order`) priority dynamically (and persists the order to SQLite when `run_dir` is configured).

**Payload:**
```json
{
  "order": ["global-fallback", "local-socks5-uds"]
}
```

**Response:** `200 OK` (`{"status": "ok", "order": ["global-fallback", "local-socks5-uds"]}`)

### GET `/api/connections`
Lists all currently active relayed connections (client IP, inbound, protocol, target, backend, duration, bytes up/down).

**Response:**
```json
{
  "total": 1,
  "connections": [
    {
      "id": 42,
      "client": "192.168.1.10",
      "inbound": "SOCKS5 (0.0.0.0:1081)",
      "protocol": "SOCKS5",
      "target": "example.com:443",
      "backend": "us-east-1",
      "started_at": "2026-12-12T05:40:00Z",
      "duration_secs": 18,
      "bytes_up": 4096,
      "bytes_down": 65536
    }
  ]
}
```

### POST `/api/connections/{id}/kill`
Immediately terminates an active connection by ID.

**Response:** `200 OK` (`{"killed": true, "id": 42}`) or `404 Not Found`

### POST `/api/connections/kill_all`
Immediately terminates all active relayed connections.

**Response:** `200 OK` (`{"killed": 12}`)

---

## 3. Filter Engine & AdBlock

### GET `/api/filter/items`
Retrieves all configured custom rules and remote rule URLs.

**Response:**
```json
{
  "rules": ["||example.com^", "@@||whitelist.com^"],
  "urls": [
    {
      "url": "https://example.com/adblock.txt",
      "tag": "Ads",
      "rule_count": 15200
    }
  ]
}
```

### POST `/api/filter/items`
Adds a new filter item. You can either provide a direct custom rule, or a remote URL to subscribe to.

**Payload for Rule:**
```json
{
  "type": "rule",
  "rules": ["||malware.com^"]
}
```

**Payload for URL:**
```json
{
  "type": "url",
  "url": "https://example.com/ads.txt",
  "tag": "Ads"
}
```
*Note: When adding a URL, the proxy will attempt to download and parse it immediately before returning `200 OK`.*

### DELETE `/api/filter/items`
Deletes an existing filter item. The payload format is identical to the `POST` request.

### POST `/api/filter/settings`
Updates the global settings for the filter engine.

**Payload:**
```json
{
  "enabled": true,
  "block_private_addresses": false
}
```

### GET `/api/filter/check?target={domain_or_ip}`
Checks whether a specific target (domain or IP address) is currently blocked by the filter engine.

**Example Request:** `GET /api/filter/check?target=ads.example.com`

**Response:**
```json
{
  "blocked": true
}
```
