# Development

## Setup

```bash
poetry install                 # app + dev tools; the virtualenv lives in ~/.cache/pypoetry
cp .env.example .env           # set SECRET_KEY, APP_ENV=development
poetry run python src/manage.py init-db
poetry run python src/manage.py create-invite
poetry run python -m src.app   # http://localhost:5000, debug mode
```

## Checks

```bash
poetry run pytest              # test suite (in-memory database, temporary data folder)
poetry run pytest --cov        # with coverage report
poetry run ruff check          # lint (pycodestyle, pyflakes, import order, bugbear, pyupgrade)
poetry run ruff format         # format
poetry run mypy src            # type check
```

- The test that compares the browser's key derivation with the Python version needs `node`; it's skipped otherwise
- All tool caches and coverage data are kept in `~/.cache`, not in the project (it lives in a synced folder). pytest's own cache is disabled for the same reason

## Container

- `Dockerfile` (two stages), `docker/entrypoint.sh` (ownership, generated `SECRET_KEY`, database setup, first invite), `docker/run_as.py` (drops root to `PUID:PGID`), `docker/manage` (management commands as that user), `docker/gunicorn.conf.py` (server defaults)
- Unraid template: `unraid/enclave.xml`. CI/publishing: `.github/workflows/docker-publish.yml`. 

## Dependencies

- Dependabot (`.github/dependabot.yml`) opens weekly PRs for Python packages (minor and patch updates grouped), the Docker base image and GitHub Actions, and security PRs as soon as an advisory appears. The workflow runs the tests on every PR
- Not covered by Dependabot: the vendored Argon2 library in `src/static/vendor/hash-wasm/` (see `SOURCE.txt` for version and checksum) and `POETRY_VERSION` in the `Dockerfile`; check these by hand now and then
- Manual audit: `poetry run pip freeze > /tmp/req.txt && pipx run pip-audit -r /tmp/req.txt --no-deps --disable-pip`

## Layout and conventions

- All application code is in `src/`: `app.py` (factory), `routes.py`, `models.py`, `security.py`, `config.py`
- Templates in `src/templates/`, static files in `src/static/`; reference static files with `asset_url('path')` (adds a content hash for caching)
- Every `<form method="POST">` needs `<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">` (a test checks this). `fetch()` calls get the `X-CSRFToken` header automatically (wrapper in `e2e-encryption.js`)
- Inline `<script>` tags need `nonce="{{ csp_nonce }}"`; inline event handlers (`onclick=` etc.) are blocked by the Content-Security-Policy. Use `addEventListener`, and `data-confirm="…"` on forms for confirmation dialogs
- Colours are CSS variables defined in `src/static/css/app.css` (a light set in `:root`, a dark set in `:root[data-theme="dark"]`). Don't hard-code colours in page styles; add a variable to both sets instead
- The service worker (`src/static/js/sw.js`) only caches static files with a `?v=` content hash. Never let it cache pages, API responses or media. It also serves `/__stream/<token>/<name>`: decrypted byte ranges of a file (video playback, downloads)
- The chunked file format lives in `src/static/js/chunked-file.js`, shared by the pages and the service worker (`importScripts`). Changing it changes the stored file format
- Upload chunks are sent as `Blob` bodies on purpose: Chromium keeps `fetch()` `ArrayBuffer` bodies in memory (a 1.5 GB upload grew the tab by 1.5 GB)
- Mobile browsers (Chrome on Android, iOS) hand downloads to the system download manager, which refetches the URL from the network and bypasses the service worker. `e2eDownloadMedia` therefore decrypts in the page into a Blob there (built from per-chunk Blobs so the browser can page it to disk) instead of using `/__stream/`
- Testing notes: headless Chromium cancels every download answered by a service worker (even a plain-text one), so test downloads in a normal browser window. Playwright's network tracking keeps copies of request bodies, which distorts memory measurements of uploads
- Fingerprint + PIN (`PinUnlock` in `e2e-encryption.js`; the design is described in the comment above it): one device secret (passkey PRF in a browser, `Vault.kt` in the app) and a table of `PIN_SLOTS` equal-size slots in localStorage. Nothing may reveal which or how many accounts have a slot: no usernames in storage, credential names or page text, the same UI for everyone. `e2ePinSignIn` signs in to the account the PIN belongs to (another account's PIN in the unlock prompt switches accounts; `POST /login` ends the current session). Test it in Chromium with a virtual authenticator (DevTools protocol `WebAuthn.addVirtualAuthenticator` with `hasPrf: true`). Note: after one failed user verification, Chromium's virtual authenticator keeps refusing even when switched back, so run such a test last
- Auto-lock (controller in `base.html`, setting on the Account page, stored per device in `localStorage.auto_lock`): anything that opens a system UI hiding the page (file picker, passkey sheet, download dialog) must call `enclaveLock.expectExternal()` first, and long-running work (uploads, in-page decryption for downloads) must hold `enclaveLock.hold()`, otherwise the lock reloads the page in the middle of it. Headless Chromium doesn't change `document.hidden`; test by overriding it and dispatching `visibilitychange`
- Android app (`android/`): a WebView wrapper; the web app detects it through `enclaveApp` in `e2e-encryption.js` (null in a browser). The app injects `window.EnclaveApp` (`WebViewCompat.addWebMessageListener`, restricted to the configured server's origin); requests are JSON `{id, method, params}`, handled in `Bridge.kt`. In the app, `PinUnlock` takes its device secret from the Keystore (`Vault.kt`, one alias `enclave:device`) instead of a passkey, and downloads stream decrypted chunks to `Downloads.kt`. The app reports background/foreground to `enclaveLock.appVisibility()`, because the WebView's `document.hidden` stopped updating after the PIN screen (API 36 emulator)
- `enclavePinUnlock` (base.html, used by the login page and the unlock prompt) starts the fingerprint check by itself after `enclavePage.whenVisible()`: browsers only allow passkey prompts in a focused, visible page (Safari may also want a tap; then the *Fingerprint + PIN* button is the fallback), and the app's `Vault` additionally holds the system prompt back until the activity is in the foreground (`runWhenForeground`). The fingerprint opens a `PinUnlock` session; the PIN dialog (`#pin-modal`) tries PINs against it and closes on `enclave-hidden` (page or app in the background), which ends the session. On signed-out pages a small `enclaveLock` shim receives the app's `appVisibility()` reports
- The app handles `onRenderProcessGone` (Android kills WebView renderers under memory pressure, mostly in the background) by creating a fresh WebView; unhandled, WebView kills the whole app. Test it with DevTools `Page.crash`
- Testing the app: run an emulator, `adb reverse tcp:5077 tcp:5077` and enter `http://localhost:5077` as the server (localhost is a secure context, so WebCrypto works). Debug builds allow attaching DevTools/Playwright to the WebView: `adb forward tcp:9333 localabstract:webview_devtools_remote_$(adb shell pidof app.enclave.android)`, then `connect_over_cdp('http://localhost:9333')`. `screencap` is black for every app on a headless emulator, so check `FLAG_SECURE` with `adb shell dumpsys window windows` (`fl=… SECURE`). With only a device PIN set (`adb shell locksettings set-pin 1234`), the fingerprint prompt asks for the PIN
- The key derivation exists twice and must stay identical: `src/static/js/e2e-encryption.js` (`deriveAccountKeys`) and `src/security.py` (`derive_account_keys`). A test checks this
- No database migrations before the first production release: after model changes, empty `DATA_DIR` and run `init-db`

## Ideas

- [ ] Keep the unlocked private key as a non-extractable key in IndexedDB instead of caching the wrap key in sessionStorage
- [ ] Per-user storage quotas and a per-upload file count limit
- [ ] Two-factor authentication
- [ ] Batch download of albums
