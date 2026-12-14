# Changelog

All notable changes to this project. Versions match the git tags; each release is deployed automatically (see [docs/bot.md](docs/bot.md#deployment)).

## [2.0.2]

### Fixed

- Removed the missing `geosite-google-ads.srs` download and its routing references. Its HTTP 404 response prevented sing-box from starting and canceled other rule-set downloads.
- GitHub DNS queries now use remote DNS through the proxy instead of the local resolver, with an explicit rule before FakeIP on sing-box 1.11.
- Each remote rule-set explicitly selects the proxy HTTP client on sing-box 1.14+.
- Added regression coverage for DNS bootstrap, proxy downloads and rule-set references across sing-box 1.11–1.14. The five remaining rule-set URLs were verified successfully.

## [2.0.1]

### Fixed

- **sing-box failed to start on filtered networks.** Initial rule-set downloads resolved `raw.githubusercontent.com` through DNS-over-TLS to `1.1.1.1:853`. That connection was reset by the network, and a failed rule-set download aborts startup.
  - The `local` DNS server now uses the **system resolver** (`type: local` on 1.12+, `address: local` on 1.11).
  - Rule-sets are now **downloaded through the proxy**: the HTTP client `detour` on 1.14+, `download_detour` on older versions.

## [2.0.0]

Major release: a full review of the project, and support for sing-box 1.13 and 1.14 based on the official documentation (stable 1.14.4).

### Breaking

- The mixed (SOCKS/HTTP) inbound now listens on **`127.0.0.1`** instead of `::`. It has no authentication and was reachable from the whole network.
- sing-box versions below **1.11.0** are rejected.

### Added

- **sing-box 1.13 and 1.14** support. The bot accepts any patch release of 1.11–1.14 (e.g. `1.14.4`, `v1.13`).
- 1.14+: rule-sets are downloaded through a top-level `http_clients` entry and `route.default_http_client`, replacing the deprecated `download_detour`.
- 1.12+: DNS rules so Iranian and other directly routed domains are resolved by the local server.
- WireGuard: `wg://` scheme, `reserved`, pre-shared key, multiple addresses, automatic `/32` or `/128` prefixes.
- Shadowsocks: URL-safe or unpadded base64, plain `method:password` user info (2022 ciphers), the legacy all-base64 format, and SIP002 plugin options (`obfs-local`, `v2ray-plugin`).
- WebSocket early data from Xray-style paths (`/path?ed=2048`).
- `singbox` CLI: `cargo run -p singbox -- <version> <URI> [output.json]`.
- Unit tests for link parsing, the generated config per version, and bot version handling.
- Documentation: `STRUCTURE.md`, `docs/`, this changelog.

### Fixed: link parsing

- **VMess:** most links failed. The transport was read from `type` instead of `net`, and TLS from `security` instead of `tls`. Numeric or string `port`/`aid` are now accepted, and the field is emitted as `alter_id` instead of the invalid `alterId`.
- **WireGuard:**
  - The endpoint was tagged `wg-endpoint`, so traffic never reached it; it's now tagged `proxy`.
  - It used outbound-style fields that sing-box rejects; it now uses the correct `address` + `peers` layout.
  - It was missing entirely from 1.11 configs.
  - An invalid `mtu` crashed the program instead of returning an error.
- **VLESS / Trojan:** links without `type=` failed (they now default to TCP). Trojan now defaults to TLS. Passwords and UUIDs are percent-decoded. An empty REALITY `sid` is allowed.
- **TLS:** `insecure` was always `false`; it now honours `insecure` / `allowInsecure`. `server_name` falls back to the host header.
- **Plain TCP** emitted `"transport": {}`, which sing-box rejects.

### Fixed: generated config

- The QUIC rule pointed at a non-existent `block` outbound, and it came after the catch-all rule so it never matched. It's now `action: reject`, placed before that rule.
- A `direct` outbound is always present; WireGuard configs were missing it, although the rules reference it.
- The TUN `gso` field, removed in sing-box 1.13, is no longer emitted. With it, every 1.13+ config failed to load.
- Typed (1.12+) remote DNS now goes through the proxy (`detour: proxy`). These servers dial directly by default, which leaked DNS.
- Sniffing applies to every inbound, so domain and QUIC rules also match mixed-inbound traffic.

### Fixed: bot

- Error replies were sent as unescaped MarkdownV2, which Telegram rejected, so users got no response. All replies are now plain text.
- Conversion errors were swallowed and a missing file was sent anyway. Errors are now reported to the user.
- Files are sent from memory. This removes the name collisions between concurrent requests and the 30-second handler delay.
- `/help` showed literal `*` and backticks.
- Switched from the unmaintained `dotenv` to `dotenvy`, and removed unused dependencies.
- Allowed `unreachable_code` only for the teloxide `BotCommands` derive, which newer rustc flags.

### Changed: CI and release

- `rust-ci.yml`: fixed the invalid branch filter (`-"*"`), and replaced the archived `actions-rs` actions with `dtolnay/rust-toolchain` and `Swatinem/rust-cache`. Clippy now runs with `-D warnings`.
- `release.yml` runs only on `v*` tags, has `contents: write` permission, and uses `softprops/action-gh-release@v2`. The deploy step no longer prints SCP debug output, and writes `.env` with owner-only permissions.
- The workspace uses Cargo resolver 2.

## [1.0.0] and earlier

The initial versions of the bot and converter, before this changelog was kept.

[2.0.2]: https://github.com/XigmaDev/uri2json/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/XigmaDev/uri2json/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/XigmaDev/uri2json/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/XigmaDev/uri2json/releases/tag/v1.0.0
