# @justfeng/hh-hub-relay

Stateless, Zero-Knowledge E2EE Hub Relay server with a lightweight metadata Admin Dashboard for **hi harness** remote access.

- **Zero-Knowledge**: Relays opaque `@justfeng/hh-secure-transport` ciphertext frames blindly. Never stores or decrypts chat messages, pairing codes, or Runtime tokens.
- **Role-Isolated Auth**:
  - `--host-token` *(required, auto-generated if omitted)*: Authorizes Runtime Hosts (`@justfeng/hh-hub-connector`) to register on `/v1/relay/host`, preventing unauthorized Hosts from using your private Hub.
  - `--admin-token` *(required, auto-generated if omitted)*: Protects `/admin` dashboard and `/api/hosts/:hostId/disconnect`.
  - Client authentication is enforced end-to-end by the Runtime Host via one-time QR pairing codes and `Ed25519` device keys (unknown `hostId`s are immediately rejected with `503 host_offline` plus per-IP rate limiting).
- **Heartbeat & Zombie Reaper**: Runs a 20-second server-side WebSocket `ping/pong` heartbeat on every connected Host tunnel and terminates dead/sleeping sockets automatically so offline Hosts are never reported as online ghosts.
- **Lightweight Online Status Probe**: Exposes `GET /v1/relay/host-status?hostId=<hostId>` returning only `{ ok, hostId, online }` so paired clients can poll Host availability cheaply without sending RPCs.
- **Native HTTPS/WSS**: Built-in `--cert` and `--key` support — deploy directly on any port without Nginx.

## Dependencies

- **Runtime Dependency**: `ws` (`8.22.0`), Node.js `>= 22`.
- **Used Together With**:
  - Host plugin: `@justfeng/hh-hub-connector` (`>=0.1.4`)
  - Transport protocol: `@justfeng/hh-secure-transport` (`>=0.1.3`)
  - Client UI: `hi-harness-mobile-hub-client-demo`

## Startup & Deployment

### Quick Start via `npx`

```bash
# HTTP/WS (e.g. behind a TLS proxy or local testing)
npx @justfeng/hh-hub-relay --host 0.0.0.0 --port 8787

# Native HTTPS/WSS on a standalone port (no Nginx required)
npx @justfeng/hh-hub-relay \
  --host 0.0.0.0 \
  --port 8787 \
  --cert /path/to/fullchain.pem \
  --key /path/to/privkey.pem \
  --host-token "<your-host-secret>" \
  --admin-token "<your-admin-secret>"
```

### Environment Variables

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--host` | `HUB_HOST` | `0.0.0.0` | Listen interface |
| `--port` | `HUB_PORT` | `8787` | Listen port |
| `--host-token` | `HUB_HOST_TOKEN` | *(auto-generated)* | Secret required by `@justfeng/hh-hub-connector` |
| `--admin-token` | `HUB_ADMIN_TOKEN` | *(auto-generated)* | Secret required to unlock `/admin` dashboard |
| `--cert` | `HUB_TLS_CERT` | *(none)* | Path to PEM certificate chain (enables HTTPS/WSS) |
| `--key` | `HUB_TLS_KEY` | *(none)* | Path to PEM private key |

### Endpoints

- `GET /health` — Public health & connected-host count
- `GET /v1/relay/host-status?hostId=<hostId>` — Lightweight Host online boolean probe (`{ ok, hostId, online }`, CORS-enabled)
- `GET /admin` — Metadata-only Admin Dashboard (requires `Admin Token`)
- `WS /v1/relay/host?hostId=<hostId>&token=<hostToken>` — Outbound Host tunnel (with 20s heartbeat)
- `POST /v1/relay/rpc` — Opaque E2EE RPC forwarding (CORS-enabled)
- `WS /v1/relay/stream?hostId=<hostId>&deviceId=<deviceId>` — Opaque E2EE sync stream forwarding

## Testing

```bash
npm test
```

## License

Apache-2.0
