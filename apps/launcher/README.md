# Open Games launcher

Native desktop client written in Blood with the `ui` library (Win32 + Direct3D 12 on Windows, Metal on macOS).
The engine it calls is the `og_engine` package in `apps/launcher-engine`. Both are members of the repository's root workspace, so run blood from the repository root.

```sh
blood pkg fetch   # once per fresh clone
blood test -k launcher
blood run launcher.main
```

- `ui/src/theme.blood`: design tokens (light and dark) and shared styles.
- `ui/src/icons.blood`: line icons drawn as strokes.
- `ui/src/engine.blood`: the interface the views read, with the seven install states and a sample catalog. The engine replaces `Engine.demo()`.
- `ui/src/state.blood`, `shell.blood`, `views.blood`: messages, window frame and pages.

Status: scaffold. `blood check`, `blood test` and `blood build launcher.main` pass on Blood 0.0.22. `launcher --shot out.png --page N [--dark]` renders a page to a PNG.

Queue contents, the action each install state offers and what an action does come from `og_engine` (see `ui/src/bridge.blood`). The catalog is still sample data and no download is started yet. On Linux the engine links libcrypto and libcurl (install `libcurl4-openssl-dev`).

`launcher --server https://host` loads the catalog from the server's `/api/games`; with `OG_TOKEN` set it also loads the account and library. Only https servers are accepted, so the plain-http mock API server cannot be used directly. Without `--server` the launcher shows the sample catalog.

Downloads run through the engine (`ui/src/worker.blood`): one chunk per tick with `og_engine.install.begin` and `step`. `--depot DIR` installs from a local depot folder, otherwise from `--server`; `--library DIR` is where games go (default: the per-user data folder, such as `~/Library/Application Support/OpenGames/library` on macOS). A game installs only when its publisher key is known and the engine verifies the build. Server listings do not carry a usable publisher key yet, so server installs are refused until that is defined.

With `--server`, sign-in, register, log out, claim free, redeem and checkout go to the server (`ui/src/account.blood`) over the engine's HTTPS GET and POST. A game is owned only when the server's entitlement list says so. Paid games open the developer's https checkout page in the browser and the launcher polls the intent. These calls have unit tests for their parsing and guards but have not been run against a live server, because the mock API server is plain http.

Trying a real install without a server: `launcher --make-sample-depot DIR` writes one small signed sample build (throwaway key, needs OpenSSL 3.5+ in the build), then `launcher --depot DIR --library LIB --install sky` installs it with no window and exits 0 only if the engine verified it. A game's key is read from `DIR/{slug}/publisher.pk`; a missing or wrong key installs nothing (exit 5).

## Cover art

A game's listing names its images by https address: the cover first, then screenshots. On start the launcher downloads the cover and up to three screenshots per game over the engine's HTTPS transport, keeps them in a cache folder (`OG_ART_DIR`, default the per-user cache folder (`~/Library/Caches/OpenGames/art` on macOS)), and draws them in place of the gradient covers and tiles. A game with no usable image keeps its gradient. The first start with an empty cache opens an empty window for a few seconds while the images arrive.

The sample catalog lists real games and points at their art on the publisher's public store CDN so the screens can be judged with real art. Nothing is copied into this repository, and the sample must be replaced before any public release.

## Against the real server (`apps/server`)
`og-launcher --server https://games.example` loads the catalog from the server instead of
the sample one. Sign in, register, claim, redeem, checkout and the library use the server's
own shapes (`ui/src/catalog.blood`, `ui/src/account.blood`), and installs verify each build
against the publisher key on the listing. The launcher only talks HTTPS, and `apps/server`
speaks plain HTTP, so a local server needs a TLS proxy in front whose certificate the
machine trusts.

To prove the whole path against a running server, publish a free DRM-free game with slug
`kiln` (`og push <dir> --remote http://127.0.0.1:8080 --token <token> --game kiln ...`, then
mark its scan clean and publish it) and run. Recording a scan needs the scanning
service's token (`OG_SCANNER_TOKEN` on the server, sent as the bearer token), or
`OG_OWNER_MAY_SCAN=1` on a development server so the owner can do it:

```sh
OG_LIVE_SERVER=https://localhost:8443 blood test -k "live server: register"
```

It registers an account, loads the catalog, claims the game, downloads and installs the
build, and verifies every chunk. Without `OG_LIVE_SERVER` the test does nothing.

Listings carry the server's tags, cover art and screenshots, sizes and latest version.

Licensed (DRM) builds install too. Before the first install after signing in, the launcher
loads or creates this device's X25519MLKEM768 keypair in `<library>/.og/device/` (an
owner-only folder; the secret key never leaves the device) and registers the public key
with the account (`POST /api/auth/device-key`). The engine then asks the server for the
build key wrapped for this device, naming the device by the SHA-256 of its public key.
An account can have up to five devices registered; a sixth replaces the oldest. To prove that path, publish a free game
with DRM on (`og push ... --drm --kem-pub <pub> --kem-key <key> --remote ...`) and run the
live test with `OG_LIVE_DRM_GAME=<slug>` as well.
