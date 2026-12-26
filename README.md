# Open Games

An open-source, **0%-developer-cut** Steam replacement built end-to-end in [Blood](https://blood-lang.org).

## Core Tenets

- **0% profit taken from game developers** on game sales.
- **Any build size, DRM or DRM-free:** Content-addressed chunking + Zstandard compression + zero-egress object storage (Cloudflare R2) + optional P2P WebSeed.
- **Post-quantum security by default:** Audited OpenSSL (`ML-DSA-65` signatures, `X25519MLKEM768` hybrid KEM, `AES-256-GCM` chunk AEAD) isolated behind Blood's typed capability system (`pqcrypto.Crypto`).
- **Pluggable direct-to-dev payments (Model B first):** Decoupled entitlement protocol supporting Free/PWYW, Redeem Keys, and developer-owned payment webhooks (with optional platform MoR pluggable later).
- **Discord-first community:** Verified-owner role sync and automated release announcements while keeping platform overhead minimal.
- **Cross-platform native & web:** Single All-Blood workspace targeting Windows, macOS, Linux (Steam Deck), and web.

## Workspace Layout

- [`pkg/pqcrypto`](pkg/pqcrypto) — Post-quantum cryptography service (`ML-DSA-65`, `X25519MLKEM768`, `AES-256-GCM`, `SHA-256`, `HMAC-SHA256`, `PBKDF2-SHA256`, CSPRNG) backed by audited OpenSSL over C FFI.
- [`pkg/core`](pkg/core) — Shared domain models, game listings, and PQ-signed entitlement tickets.
- [`pkg/depot`](pkg/depot) — FastCDC content-defined chunker, Zstandard packer, `binfmt` PE/ELF/Mach-O binary inspector, DRM (`X25519MLKEM768` + `AES-256-GCM`) & DRM-free engine, `ML-DSA-65` manifest signing, and streaming O(1)-RAM delta patcher.
- [`pkg/depot_http`](pkg/depot_http) — Remote HTTP `depot.ChunkStore` client for talking to `apps/server` or any compatible depot/R2 broker.
- [`pkg/sdk`](pkg/sdk) — C-ABI shared library (`libopengames`) + generated C header (`opengames.h`) for offline `ML-DSA-65` entitlement verification from any game engine (Unreal, Unity, Godot, C++, Rust, Blood).
- [`apps/cli`](apps/cli) — `og` developer & power-user CLI (`keygen`, `inspect`, `push`, `install`, `verify`) supporting both local (`--store`) and remote (`--remote` + `--token`) depots.
- [`apps/server`](apps/server) — All-Blood HTTP API server: auth (PBKDF2-SHA256 + bearer sessions + device `X25519MLKEM768` keys), catalog & verified-owner reviews, ML-DSA-65 signed entitlements, Model B payments (Free/PWYW, single-use redeem keys, HMAC-SHA256 external payment webhooks with refund revocation), HTTP depot/chunk broker (`HEAD`/`PUT`/`GET`), Discord owner role-sync, and developer portal endpoints (my games, listing edits, redeem key batches).
- [`apps/launcher`](apps/launcher) — Native GPU desktop launcher built with Blood `pkg/ui` (Store, Library, Downloads, Settings). Runs on a sample catalog until it is connected to `apps/server`.
- [`apps/launcher-engine`](apps/launcher-engine) — `og_engine`: download queue, install/update/repair planning, `opengames://` handling, launching and crash capture, HTTPS through libcurl/WinHTTP. Still uses a provisional manifest format; to be switched to `pkg/depot`.
- [`apps/web`](apps/web) — Server-rendered web store, account pages and developer portal (`/dev`), no JavaScript. Runs on mock data by default; set `OG_API_URL=http://127.0.0.1:8080` to use `apps/server`.

## Development

Requires Blood `0.0.22+` and OpenSSL `3.5+` (or `4.x`).

```sh
blood pkg lock
blood check
blood test
blood build cli.main -o target/og
blood build server.main -o target/og-server
blood build launcher.main -o target/og-launcher
blood build og.web.main -o target/og-web
blood build sdk --emit cdylib --emit-header target/opengames.h -o target/libopengames.dylib
```

### Running the Server

The server reads configuration from environment variables and falls back to `.env` (mounted from the 1Password `Open Games` environment locally):

```sh
OG_PORT=8080 OG_DB_BACKEND=sqlite OG_DB_PATH=./data/open-games.db OG_STORE_DIR=./data/store ./target/og-server
```

To run against PostgreSQL (`sql.pg`):

```sh
OG_DB_BACKEND=postgres DATABASE_URL=postgres://user:pass@host:5432/opengames ./target/og-server
```

Optional 1Password / `.env` integrations:
- **Cloudflare R2 (`$0` egress presigned URLs):** `R2_ACCOUNT_ID`, `R2_BUCKET`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`
- **Live Discord OAuth + Bot Role Sync:** `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `DISCORD_BOT_TOKEN`, `DISCORD_REDIRECT_URI`

### Quick CLI Demo

```sh
./target/og keygen --out ./keys
./target/og inspect ./my-game-build
./target/og push ./my-game-build --store ./store --game my-game --version 1.0.0 --key ./keys/publisher.mldsa65.key
./target/og install ./installed --store ./store --game my-game --pub-key ./keys/publisher.mldsa65.pub
./target/og verify ./installed --store ./store --game my-game --pub-key ./keys/publisher.mldsa65.pub
```

## Server settings worth knowing

- `OG_SCANNER_TOKEN`: bearer token of the service that records malware scan results (`POST /api/dev/games/{slug}/releases/{channel}/{version}/scan`). A developer's own session is refused, so nobody can mark their own build clean. At least 16 characters.
- `OG_OWNER_MAY_SCAN=1`: development only. Lets a game's owner record the scan result when no scanning service is set up.
- Discord accounts are linked only through Discord's own sign-in (`/api/discord/oauth-url`, then `/api/discord/callback`). `POST /api/discord/connect`, which took an ID from the client, now answers 410.
- Redeem keys are returned once, when a batch is generated. Only hashes are stored.
- An account can register up to five device keys for licensed builds; `drm-grant?device=<sha256 of the public key>` picks one.

## License

[MIT](LICENSE)
