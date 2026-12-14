# Supported Share Links

| Scheme | Protocol | sing-box output |
|---|---|---|
| `ss://` | Shadowsocks | `shadowsocks` outbound |
| `vmess://` | VMess | `vmess` outbound |
| `vless://` | VLESS (incl. REALITY, Vision) | `vless` outbound |
| `trojan://` | Trojan | `trojan` outbound |
| `wg://`, `wireguard://` | WireGuard | `wireguard` endpoint |

The `#name` fragment is ignored. Anything that can't be converted returns a clear error, for example `Missing field: ...`, `Invalid transport type: xhttp`, or `Unsupported protocol: hysteria2`.

## Shadowsocks

Three formats are accepted:

```
ss://BASE64(method:password)@host:port[/?plugin=...]#name      SIP002
ss://method:percent-encoded-password@host:port#name            plain user info (2022 ciphers)
ss://BASE64(method:password@host:port)#name                     legacy
```

- Base64 may be standard or URL-safe, padded or not.
- `plugin`: the SIP002 value is `name;opts`. `obfs-local` / `simple-obfs` and `v2ray-plugin` are supported; others return an error.

## VMess

`vmess://BASE64(JSON)`. The JSON keys are mapped as follows:

| JSON key | Meaning |
|---|---|
| `add`, `port`, `id` | Server, port (number or string), UUID |
| `aid` | `alter_id` (number or string, default 0) |
| `scy` / `security` | Cipher (default `auto`) |
| `net` | Transport (`tcp`, `ws`, `grpc`, `h2`/`http`, `httpupgrade`, `quic`) |
| `type` | TCP header type (`http` → HTTP transport) |
| `host`, `path` | Host header and path; `path` is the service name for gRPC |
| `tls` | `tls` or `reality` enables TLS |
| `sni`, `alpn`, `fp`, `pbk`, `sid` | TLS / REALITY options |
| `allowInsecure`, `skip-cert-verify` | Skip certificate verification |

## VLESS

```
vless://UUID@host:port?security=reality&sni=...&pbk=...&sid=...&fp=chrome&flow=xtls-rprx-vision&type=tcp#name
```

`flow` is passed through. `packet_encoding` is always `xudp`.

## Trojan

```
trojan://PASSWORD@host:port?sni=...&type=ws&path=/ws#name
```

The password is percent-decoded. TLS is **on by default**; `security=none` disables it.

## WireGuard

```
wg://PRIVATE_KEY@host:port?publickey=...&address=10.0.0.2,fd00::2&reserved=1,2,3&mtu=1280&presharedkey=...#name
```

| Parameter | Aliases | Notes |
|---|---|---|
| user info | `privatekey`, `private_key` | Private key (percent-encode `+ / =`) |
| `publickey` | `public_key`, `peer_public_key` | Required |
| `address` | `ip` | Comma-separated. `/32` or `/128` is added when there's no prefix. |
| `reserved` | | Three comma-separated bytes |
| `mtu` | | Number; invalid values are an error |
| `presharedkey` | `preshared_key`, `pre_shared_key` | Optional |

Output is an endpoint with a single peer and `allowed_ips: ["0.0.0.0/0", "::/0"]`.

## Common query parameters (VLESS, Trojan, and mapped VMess)

### TLS

| Parameter | Effect |
|---|---|
| `security` | `tls`, `reality` or `none`. Default `none`, except Trojan (`tls`). |
| `sni` / `peer` | `server_name`. Falls back to the first `host` value. |
| `alpn` | Comma-separated list |
| `fp` | uTLS fingerprint (default `chrome`; uTLS is always enabled with TLS) |
| `insecure`, `allowInsecure`, `allow_insecure` | `1` / `true` → `insecure: true` |
| `pbk` | REALITY public key (required for REALITY) |
| `sid` | REALITY short ID (may be empty) |

### Transport (`type`)

| `type` | Parameters | Output |
|---|---|---|
| `tcp`, `raw`, missing | `headerType=http` + `host`, `path` turns it into HTTP | No `transport` object (plain TCP) |
| `http`, `h2` | `host` (comma list), `path`, `method`, `headers` | `http` |
| `ws`, `websocket` | `path` (supports `?ed=2048`), `host`, `ed` / `max_early_data`, `early_data_header_name` | `ws`; early data uses the `Sec-WebSocket-Protocol` header (Xray-compatible) |
| `grpc` | `serviceName` | `grpc` |
| `httpupgrade` | `host`, `path` | `httpupgrade` |
| `quic` | | `quic` |

Transports sing-box doesn't support (e.g. `xhttp`, `splithttp`, `kcp`) return `Invalid transport type`.
