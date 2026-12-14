# Generated sing-box Configuration

Every link is turned into a complete, ready-to-import sing-box config. It works as a system VPN through TUN and also exposes a local SOCKS/HTTP proxy. This page explains each section and how it changes between sing-box versions.

Reference: <https://sing-box.sagernet.org/configuration/> (stable 1.14.4 at the time of writing).

## Supported versions

| Version line | DNS format | WireGuard | Rule-set download |
|---|---|---|---|
| 1.11.x | Legacy (`address`) + FakeIP | Endpoint | `download_detour: proxy` |
| 1.12.x | Typed (`type`) | Endpoint | `download_detour: proxy` |
| 1.13.x | Typed | Endpoint | `download_detour: proxy` |
| 1.14.x | Typed | Endpoint | `http_clients` + `route.default_http_client` |

Versions below 1.11.0 are rejected because the config uses rule actions (`sniff`, `hijack-dns`, `reject`) and endpoints, both introduced in 1.11.

The 1.14.x output validates against the official [`schema.json`](https://sing-box.sagernet.org/schema.json) for all supported protocols. On older versions, the only fields the current schema flags are ones those versions require (legacy DNS fields on 1.11, `download_detour` on 1.12–1.13).

## Sections

### `log`

```json
{ "level": "warn", "timestamp": true }
```

### `dns`

Two servers:

| Tag | 1.12+ (typed) | 1.11 (legacy) | Used for |
|---|---|---|---|
| `remote` | DoT `dns.adguard-dns.com`, `detour: proxy` | `tls://dns.adguard-dns.com`, `detour: proxy` | Everything else (default / `final`) |
| `local` / `dns-local` | `type: local` (system resolver) | `address: local` | Proxy server hostname, directly routed domains |

Notes:

- **`detour: proxy` on `remote`**: typed DNS servers (1.12+) dial **directly** by default. Without the detour, "remote" DNS would bypass the proxy and leak.
- **`local` uses the system resolver** rather than encrypted DNS to a public resolver. DoT to `1.1.1.1:853` is commonly reset on filtered networks, which used to make startup fail.
- Rules send `time.apple.com` and the `geosite-category-ir` rule-set to the local server. `raw.githubusercontent.com` uses remote DNS through the proxy; on 1.11 it has an explicit rule before FakeIP.
- **1.11 only:** a `fakeip` server answers A/AAAA queries from `tun-in` (ranges `198.18.0.0/15`, `fc00::/18`). It also sets `independent_cache: true`, which is deprecated in 1.14 and therefore not emitted for newer versions.
- `strategy: prefer_ipv4`.

### `http_clients` (1.14+ only)

```json
[{ "tag": "rule-set-http", "detour": "proxy" }]
```

Since 1.14, remote rule-sets are downloaded through an HTTP client. `download_detour` and the implicit default client are deprecated and will be removed in 1.16. Downloads go through the proxy because `raw.githubusercontent.com` is often unreachable directly. A failed initial download stops sing-box from starting; after that, rule-sets are cached in the cache file.

Each remote rule-set explicitly selects `http_client: rule-set-http`, so changing the default HTTP client does not send its downloads directly. This follows the official [rule-set fields](https://sing-box.sagernet.org/en/docs/configuration/rule-set/).

### Startup failure: `lookup raw.githubusercontent.com` / `1.1.1.1:853`

This error means the DNS connection failed before the rule-set could be downloaded. The generated config uses the [system resolver](https://sing-box.sagernet.org/en/docs/configuration/dns/server/local/) for bootstrap and the proxy for rule-set downloads, without a direct connection to a public DoT server.

Rebuild or update the converter/bot, generate a new config for the sing-box core version installed in your client, and replace the old imported profile. Updating this project does not modify JSON files already imported into an Android client. With the bot, use `/singbox <version> <URI>`; locally, use `cargo run -p singbox -- <version> '<URI>' config.json`.

The proxy must be reachable for the first download. If its server address is a hostname, the system resolver must be able to resolve it. The cache file reduces downloads on subsequent starts but does not supply rule-sets for a fresh installation.

### `inbounds`

| Tag | Type | Details |
|---|---|---|
| `mixed-in` | `mixed` (SOCKS + HTTP) | `127.0.0.1:2080`. Loopback only, because it has no authentication. |
| `tun-in` | `tun` | `tun0`, addresses `172.18.0.1/30` and `fdfe:dcba:9876::1/126`, `auto_route`, `strict_route`, MTU 1358, `udp_timeout: 5s`, private ranges excluded from the route. |

The TUN `gso` field is not emitted. It was a no-op since 1.11 and was removed in 1.13, where including it makes the config fail to load.

### `endpoints` / `outbounds`

- The proxy is always tagged **`proxy`**.
- **WireGuard** becomes an *endpoint* (1.11+), using the `address` + `peers` layout. The WireGuard outbound was deprecated in 1.11 and removed in 1.13.
- A `direct` outbound is always added, because route and DNS rules reference it.

See [protocols.md](protocols.md) for how each link maps to an outbound.

### `route`

Rules, in order:

1. `sniff`: on **all** inbounds, so domain and QUIC rules also match mixed-inbound traffic.
2. `protocol: dns` → `hijack-dns`.
3. `ip_is_private` → `direct`.
4. UDP 443 / QUIC → `reject`. This forces HTTP/3 to fall back to TCP through the proxy, and it sits *before* the catch-all rule so it actually matches.
5. Ads and trackers (`geosite-category-public-tracker`, `geosite-category-ads`, `geosite-category-ads-all`) → `reject`.
6. Iran (`geosite-category-ir`, `geoip-ir`) → `direct`.
7. `mixed-in`, `tun-in` → `proxy`.

Other settings: `final: proxy`, `auto_detect_interface: true`, `override_android_vpn: true`, plus `default_domain_resolver: { server: local }` on 1.12+.

Rule-sets are remote binary files from `SagerNet/sing-geosite` and `SagerNet/sing-geoip` (`rule-set` branch). Ad lists update every `1d`; the Iran lists every `168h`.

The removed `geosite-google-ads.srs` URL returns HTTP 404 and is no longer generated or referenced. The other five URLs were checked successfully on 2026-12-14. A fatal download failure can cancel other downloads; `context canceled` does not by itself mean those URLs are broken.

### `experimental`

```json
{ "cache_file": { "enabled": true } }
```

This caches downloaded rule-sets and other state between restarts.
