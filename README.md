# SIWE Gateway Proxy

Gate any localhost HTTP service behind Ethereum wallet authentication. ~100 lines of Express. Zero centralized auth dependencies — your wallet is your credential.

## How It Works

```
Browser → Cloudflare Tunnel (or any reverse proxy) → SIWE Proxy (:3839) → Your Service (:3838)
```

1. Unauthenticated requests redirect to `/login`
2. User connects wallet (MetaMask, Rainbow, etc.) and signs a SIWE message
3. Proxy verifies the signature and checks the address against an allowlist
4. On success, sets an HttpOnly session cookie — no re-signing for 24 hours
5. Authenticated requests proxy through to the upstream service

## Quick Start

```bash
cp allowlist.example.json allowlist.json
# Edit allowlist.json with your wallet address(es)

npm install
npm start
```

## Configuration

All via environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `3839` | Proxy listen port (binds to 127.0.0.1 only) |
| `UPSTREAM` | `http://127.0.0.1:3838` | Service to proxy to |
| `APP_NAME` | `SIWE Gateway` | Displayed on the login page |
| `ALLOWLIST_PATH` | `./allowlist.json` | Path to wallet allowlist |
| `SESSION_SECRET` | Random (per restart) | Session signing secret |
| `SESSION_MAX_AGE` | `86400000` (24h) | Session cookie lifetime in ms |
| `NONCE_TTL` | `300000` (5min) | Nonce expiry in ms |

## Security Properties

- **Localhost only** — binds to `127.0.0.1`, never `0.0.0.0`
- **Cryptographic nonces** — 16 bytes random, single-use, 5-minute TTL
- **Session cookies** — HttpOnly, Secure, SameSite=Strict
- **Case-insensitive allowlist** — handles EIP-55 checksum variations
- **EIP-6963 support** — works with modern wallet injection (MetaMask 2024+)
- **Trust proxy** — correctly handles X-Forwarded-Proto from reverse proxies

## Systemd Service

```ini
[Unit]
Description=SIWE Gateway Proxy
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/node /path/to/server.js
Restart=on-failure
Environment=UPSTREAM=http://127.0.0.1:3838
Environment=PORT=3839

[Install]
WantedBy=default.target
```

```bash
# As a user service:
systemctl --user daemon-reload
systemctl --user enable --now siwe-gateway

# Enable linger so it runs without login:
sudo loginctl enable-linger $USER
```

## Use With Cloudflare Tunnel

Point your tunnel at the proxy port, not the upstream service:

```yaml
# ~/.cloudflared/config.yml
ingress:
  - hostname: myapp.example.com
    service: http://127.0.0.1:3839  # proxy, not :3838
  - service: http_status:404
```

## Why SIWE Instead of OAuth/Passwords

- **No centralized auth provider** — no Google, no GitHub, no Cloudflare Access
- **No passwords to leak** — ECDSA signatures are not brute-forceable
- **Your key, your access** — wallet addresses are the allowlist
- **Works everywhere** — any device with a browser wallet
- **Auditable** — the entire auth layer is ~100 lines you can read in 5 minutes
