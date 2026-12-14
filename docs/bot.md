# Telegram Bot

## Commands

| Command | Description |
|---|---|
| `/start` | Welcome message |
| `/help` | Commands, versions and protocols |
| `/singbox <version> <URI>` | Convert a link into a sing-box config file |
| `/xray` | Placeholder (coming soon) |

`<version>` accepts any patch release of a supported line: `1.14`, `1.14.4` and `v1.14.4` all work. Supported lines are listed in `SUPPORTED_VERSIONS` in [`bot/src/utils.rs`](../bot/src/utils.rs): currently 1.11, 1.12, 1.13 and 1.14.

On success, the bot replies with a document named `singbox_<version>_<YYYYMMDD_HHMMSS>.json`. The file is built in memory, so nothing is written to disk and concurrent requests can't collide. On failure, it replies with a plain-text error.

All replies are plain text. Earlier versions sent unescaped MarkdownV2, which Telegram rejected, so users received nothing.

## Running locally

```sh
cp .env.template .env      # set TELOXIDE_TOKEN (from @BotFather)
cargo run -p bot
```

Set `RUST_LOG=info` (or `debug`) for logs.

## Deployment

Pushing a `v*` tag runs [`.github/workflows/release.yml`](../.github/workflows/release.yml):

1. **lint-build-test**: `cargo fmt --check`, `cargo test`, `cargo clippy -D warnings`.
2. **release**:
   - builds `cargo build --release -p bot`;
   - creates a GitHub release with `target/release/bot` attached, and uploads it as a workflow artifact;
   - copies the binary to `/home/<SSH_USERNAME>/uri2json_bot/` over SCP;
   - over SSH, writes `.env` (mode 600) with the bot token, marks the binary executable, and runs `sudo systemctl restart uri2json.service`.

### Required repository secrets

| Secret | Used for |
|---|---|
| `SSH_HOST`, `PORT` | Server address and SSH port |
| `SSH_USERNAME` | Login user (also the home directory name) |
| `SSH_PRIVATE_KEY` | Deploy key |
| `BOT_TOKEN` | Written to `.env` as `TELOXIDE_TOKEN` |

The server needs a `uri2json.service` systemd unit that runs `~/uri2json_bot/bot` from that directory, so `.env` is picked up.
