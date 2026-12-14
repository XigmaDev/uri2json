# Project Structure

uri2json is a Cargo workspace with two crates:

- **`singbox`**: a library (plus a small CLI) that turns a proxy share link into a complete sing-box JSON configuration.
- **`bot`**: a Telegram bot that exposes the library through the `/singbox` command.

```
uri2json/
├── Cargo.toml                  # Workspace definition (resolver 2)
├── Cargo.lock
├── .env.template               # TELOXIDE_TOKEN placeholder for the bot
├── README.md                   # Overview and quick start
├── STRUCTURE.md                # This file
├── CHANGELOG.md                # Release history
├── docs/
│   ├── configuration.md        # The generated sing-box config, per version
│   ├── protocols.md            # Supported share-link formats and parameters
│   ├── bot.md                  # Bot commands, running and deployment
│   └── development.md          # Build, test, CLI, CI and release process
├── .github/workflows/
│   ├── rust-ci.yml             # fmt + build + test + clippy on every push/PR
│   └── release.yml             # On v* tags: checks, GitHub release, deploy
├── singbox/                    # Conversion library + CLI
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs              # Exposes `config`, `error`, `protocol`
│       ├── main.rs             # CLI: singbox <version> <URI> [output.json]
│       ├── config.rs           # SingBoxConfig builder and `generate()`
│       ├── error/mod.rs        # ConversionError
│       └── protocol/
│           ├── mod.rs          # Link parsing → Protocol → outbound/endpoint JSON
│           ├── tls/mod.rs      # TLS / uTLS / REALITY options
│           └── transport/mod.rs# V2Ray transports (ws, grpc, http, ...)
└── bot/                        # Telegram bot
    ├── Cargo.toml
    └── src/
        ├── main.rs             # Dispatcher, command handlers
        └── utils.rs            # Supported versions, messages
```

## Data flow

```
Telegram message "/singbox 1.14.4 vless://..."
        │
        ▼
bot/src/main.rs  handle_singbox()
   ├─ utils::normalize_version()      "1.14" / "v1.14.4" → "1.14.4", rejects unsupported lines
   └─ singbox::config::generate(version, uri)
          ├─ SingBoxConfig::new(version)          parse semver, reject < 1.11.0
          ├─ Protocol::parse_uri(uri)             protocol/mod.rs
          │     ├─ parse_tls()                    → tls::TlsConfig
          │     └─ parse_transport()              → transport::TransportConfig
          ├─ add_dns_server / add_dns_rule        version-specific DNS
          ├─ add_mixed_inbound / add_tun_inbound
          ├─ add_outbound(protocol)               outbound, or WireGuard endpoint; adds `direct`
          ├─ set_route()                          rules, rule-sets, HTTP client (1.14+)
          ├─ add_default_experimental()           cache file
          └─ to_json_string()
        │
        ▼
JSON sent back as an in-memory document (singbox_<version>_<timestamp>.json)
```

## Modules

### `singbox/src/protocol/mod.rs`

- `Protocol`: one variant per supported protocol (`Shadowsocks`, `Vmess`, `Vless`, `Trojan`, `Wireguard`) holding the parsed fields.
- `Protocol::parse_uri(&str)`: dispatches on the scheme (`ss`, `vmess`, `vless`, `trojan`, `wg`/`wireguard`).
- `Protocol::to_singbox_outbound(&Version)`: returns `ConfigType::Endpoint` for WireGuard (sing-box 1.11+) and `ConfigType::Outbound` for everything else. The proxy is always tagged `proxy`.
- Helpers handle the messy parts of real-world links: padded and unpadded, standard and URL-safe base64; percent-decoding; IPv6 brackets; Xray-style `?ed=` early data in WebSocket paths; WireGuard address prefixes.

### `singbox/src/config.rs`

- `SingBoxConfig`: holds each top-level section and gates its output on the target version.
- `generate(version, uri)`: the single entry point used by both the bot and the CLI.
- `MIN_VERSION`: 1.11.0, because the config relies on rule actions and endpoints.

### `singbox/src/error/mod.rs`

`ConversionError` covers every failure (invalid URI, missing field, unsupported transport, bad version, ...). It implements `Display` and `std::error::Error`. The bot shows the `Display` text to the user.

### `bot/src/main.rs`

- `commands::Command`: the bot commands (`/start`, `/help`, `/singbox`, `/xray`). It lives in its own module so the `unreachable_code` allow needed for the teloxide derive doesn't apply to the rest of the bot.
- `handle_singbox()`: validates the arguments, calls `generate()`, and replies with the file or a plain-text error.

### `bot/src/utils.rs`

`SUPPORTED_VERSIONS`, `normalize_version()`, and the welcome and help texts.

## Tests

Unit tests live next to the code (`#[cfg(test)]`):

- `singbox/src/protocol/mod.rs`: link parsing for every protocol and edge case.
- `singbox/src/config.rs`: the generated config per version. Covers route targets existing, WireGuard endpoints, DNS format, HTTP client, and removed fields.
- `bot/src/utils.rs`: version normalisation.

Run them with `cargo test`.
