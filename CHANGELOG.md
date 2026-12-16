# Changelog

## 0.3.1

Found by building the package and running the built executable.

### Fixed
- A request made while Microsoft Entra ID cannot be reached (no network, a proxy that refuses,
  DNS or TLS failure, or an HTTP 5xx answer from the sign-in service) is now answered with `503` and error type `entra_unreachable` in JSON.
  Before, the failure escaped as a plain-text `500` with a traceback in the log. The answer and
  the warning in the log name the kind of failure only, not proxy addresses or URLs.
- Other sign-in failures that the sign-in library lets through (a tenant or authority it
  rejects, a scope it does not allow, a token cache that cannot be written, a sign-in window
  that timed out) are answered with `401 entra_auth_error` and say what failed, instead of a
  plain-text `500`. `serve --login-first` prints the failure and exits with code 1 instead of
  a traceback. Error text, including the description Entra ID sends, is cut to one bounded
  line; a sign-in or device-code answer without a token is never quoted whole; and the hint
  about a proxy or sign-in page is given only for failures it can explain.
- A running proxy did not notice a sign-in made with `entragate login` or `Sign-In.cmd`
  (which sign in in their own process and save the token cache): it kept answering
  `401 entra_auth_error` until it was restarted, although the user guide says to run
  `Sign-In.cmd` for exactly that error. It also kept using an account after
  `entragate logout`. The proxy now reads the token cache again when the file has changed
  since it last read or wrote it, before it answers a request or a status check.
- When a sign-in can no longer be renewed (the refresh token was refused: expired, revoked or
  after a password change), the `401 entra_auth_error` now says the sign-in expired or was
  revoked, instead of claiming there was no cached session.
- When nobody is signed in, a request is answered from the local token cache alone
  (`401 entra_auth_error`); Entra ID is no longer contacted first.
- `entragate install-autostart` (and therefore Setup) failed with "The system cannot find the
  file specified" for an account that has no `HKCU\...\Run` registry key yet, for example one
  that has never signed in interactively. The key is now created when it is missing.
- `Uninstall.cmd` started from the installed bin folder (where Setup puts it) removed
  nothing under `%LOCALAPPDATA%\entragate` and still printed that it had uninstalled: a folder
  that is the current directory of the running script cannot be removed. Uninstall now leaves
  the folder first. If the folder still cannot be removed completely (a terminal is open in
  it), it says so and ends with an error. A command prompt that `Uninstall.cmd` was typed
  into closes when it is done.

### Tests
- The suite collects 192 tests: 191 pass and 1 is skipped when the tests are not run elevated.
- New tests sign in with the real sign-in library (device code) against a stand-in identity
  provider on loopback (`tests/test_device_code_sign_in.py`), and send requests through an
  in-process proxy that was started before the sign-in: token injection, API key remapping,
  Server-Sent Events passed on one at a time, and one refresh and replay after an upstream
  `401`.
- The Windows package was built from the lock file and the built executables were exercised in
  isolation (start, status, gates, limits, rotate, restart, stop, port-in-use cases). Sign-in,
  token injection and the Setup script were not part of that run.
- New CI job `package-setup-e2e`, on every push and pull request: builds the package with
  `scripts/build-package.ps1`, checks the zip against its `.sha256`, and on the hosted Windows
  runner runs the installer without sign-in (`install-user.ps1 -SkipLogin`, started the way
  `Setup.cmd` starts it), a second install over the running proxy, `rotate-secret`,
  `restart`, `stop`, the registered autostart command, `start`, and `Uninstall.cmd`. It
  checks the installed files, the user `PATH` (seeded with a quoted entry, a `%VAR%` entry and
  the bin folder with a trailing backslash), the autostart entry, the published environment
  variables, `entragate status`, the health endpoint, the refusals for a missing secret, a bad
  `Host` and a web-page `Origin`, the `401` answers without an API key and without sign-in,
  and that Uninstall leaves nothing behind. It uses made-up IDs and a stand-in upstream on
  loopback. It does not run `Setup.cmd` itself (which always attempts sign-in) or a real
  logon; `docs/EDGE_CASES.md` section 1.9 has the full list of what the CI jobs do not
  cover. The autostart and Uninstall fixes above were found by this job.
- `package-setup-e2e` also signs in with the installed `Sign-In.cmd` against a stand-in
  identity provider (device code; an AD FS-shaped `azure_ad.authority` on loopback whose
  certificate comes from a certificate authority made for the run and trusted only through
  `REQUESTS_CA_BUNDLE`), then checks through the installed proxy: the issued token in
  `Authorization`, the harness's API key moved to the gateway's key headers, events of a
  stream passed on one at a time, one refresh and replay after an upstream `401`, and that
  Uninstall removes the real token cache. The fix for a sign-in made while the proxy runs
  was found while writing these checks.
- New CI job `package-standard-user-e2e`: a throwaway local account that is a member of
  Users only runs `install-user.ps1 -SkipLogin` and later `uninstall-user.ps1` through a
  scheduled task with its own profile. Checks the account's own `HKCU` and
  `%LOCALAPPDATA%`, that the proxy runs under its SID, and that the runner's administrator
  account is refused at the peer-SID gate even with the right URL secret.
- New CI job `package-upgrade-e2e`: builds 0.3.0 from its release commit, installs it, and
  installs this version over the running 0.3.0 proxy: one proxy, the new version, the same
  port and URL secret, the config kept, the `Path` entry once.
- The package is built once per run (`build-package`) and shared by the three jobs.
- `package-setup-e2e` also lets a token expire and has its refresh token refused, through
  the installed proxy that is signed in and without restarting it: the stand-in identity
  provider issues access tokens that the sign-in library caches for 20 seconds, the next
  request after that is served with a new token obtained with the refresh token (no user
  interaction, the upstream receives the new token); then the stand-in revokes the refresh
  tokens, requests get `401 entra_auth_error` in JSON at once (nothing forwarded, no sign-in
  started by the proxy), and `entragate login` restores service. `proxy.log` holds no token,
  device code, API key or URL secret. The same checks run against an in-process proxy in
  `tests/test_device_code_sign_in.py`. No change to the product was needed.
- `package-standard-user-e2e` also signs the standard account in for real: a Remote Desktop
  session from the runner to itself (`mstsc /v:127.0.0.2`, with Network Level
  Authentication). It checks that Explorer starts the account's `HKCU\...\Run` entry:
  one proxy in that session under the account's SID, started by the account's
  `explorer.exe`, answering the account's health request on the URL that Setup published,
  and gone after logoff.

## 0.3.0

Control commands, request limits and build hardening. No change to your proxy URL.

### Security
- `entragate stop`, `restart` and `rotate-secret` no longer send the URL secret to the listener at
  all. The proxy's instance proof (`GET /_entragate/proof`) now also carries a one-time challenge
  (valid for 30 seconds, single use; it carries its own expiry, so the proxy stores nothing when it issues one). The command line repeats the proof
  immediately before the command and authorises it with an HMAC-SHA256 over the action, the port
  and that challenge, sent to `/_entragate/rotate-secret` or `/_entragate/shutdown`. A listener
  that is not your proxy receives neither the secret nor a command, and a captured request can
  be neither replayed nor used for the other action.
- Browser-extension origins (`chrome-extension`, `moz-extension`, `safari-web-extension`,
  `ms-browser-extension` and `extension` schemes) are refused like web pages unless the exact
  origin is listed in `server.allowed_origins`. Other non-web schemes (desktop webviews such as
  `vscode-webview://`) still pass that gate and still need the URL secret.
- Request bodies are limited (see `server.max_request_body_mb` below).
- WebSocket upgrade requests are refused explicitly before any token is fetched.
- Build dependencies are hash-pinned (see Changed).

### Added
- `server.max_request_body_mb` (default 512; 0 = no limit). A larger request gets `413
  request_too_large`. With a declared `Content-Length` this happens before a token is fetched; a
  streamed body is cut off when it passes the limit.
- CORS for allow-listed origins: for a request whose `Origin` passed all four gates, the proxy
  answers a pre-flight (`OPTIONS` with `Access-Control-Request-Method`) itself with `204`, and adds
  `Access-Control-Allow-Origin` (that origin, never `*`) and `Vary: Origin` to responses,
  replacing any CORS headers sent by the upstream. Callers without an `Origin` header and refused
  origins get no CORS headers.
- WebSocket upgrade requests are answered `501 websocket_not_supported`. Streaming over HTTP
  (SSE) is supported.
- `requirements/build.lock`: hash-pinned third-party dependencies for the packaged executables.
- If the running proxy is an older version than the command line, `stop` and `rotate-secret`
  print a hint that names both versions.

### Changed
- `entragate stop` waits for the proxy process itself to exit, not just for the listener to
  close: it opens a handle to the process before asking it to stop. The proxy gives in-flight
  responses up to 30 seconds to finish; `stop` waits up to 40 seconds after the listener closes
  and reports failure if the process is still there.
- `scripts/build-package.ps1` installs the third-party packages from `requirements/build.lock`
  with `pip --require-hashes` (and the project itself with `--no-deps`). It needs a `.venv` in
  the repository root and installs the lock itself.
- CI audits the lock file with `pip-audit` and proves in a clean virtual environment that it
  installs with `--require-hashes` on Python 3.11-3.13.
- Install and uninstall recognise `PATH` entries written with surrounding quotes, `%VAR%`
  references or a trailing backslash: no duplicate entry on install, and the entry is removed on
  uninstall. Other entries are written back unchanged.

### Removed
- The control endpoints `/<secret>/_proxy/rotate-secret` and `/<secret>/_proxy/shutdown` (they
  now answer 404). They put the URL secret in the request path.

### Behaviour changes to be aware of
- The `/_proxy/rotate-secret` and `/_proxy/shutdown` endpoints are gone. Only the command line
  uses the new `/_entragate/...` control endpoints, and they need a fresh challenge; scripts that
  called the old paths must use `entragate stop` / `rotate-secret` instead.
- Request bodies over 512 MiB are refused with `413` unless `server.max_request_body_mb` is raised
  or set to 0.
- Browser-extension origins are refused unless allow-listed in `server.allowed_origins`.
- WebSocket upgrade requests get `501 websocket_not_supported`.
- Building the packaged executables needs `.venv` and `requirements/build.lock`; the script
  installs the lock itself and fails if a package does not match its hash.

### Tests
- The suite collected 171 tests at this release.
  The ACL test that used to be skipped when elevated now asserts in both cases. They use fakes,
  local test servers and the real Win32 calls on the test machine.
- Not tested against a real Microsoft Entra tenant, a real Azure AI Gateway, two real users on a
  session host, or a built Setup package.

## 0.2.0

Security hardening release. **Your proxy URL changes**: it now ends in a private secret
(`http://127.0.0.1:<port>/<secret>`). Harnesses that read `ENTRAGATE_URL` pick this up from a new
terminal; harnesses with a pasted URL need the new one from `entragate env` / `Status.cmd`.

### Security
- Every request must carry a per-user 256-bit URL secret (DPAPI-encrypted at rest, never
  forwarded). The TCP peer-SID check remains as defence in depth.
- Log protection: the URL secret is replaced with `<url-secret>` in every log handler, and
  aiohttp's "bad request" log line (which would contain the raw request line) is filtered, so
  `proxy.log` should never contain the secret.
- `Host` and `Origin` checks stop DNS-rebinding and calls from web pages.
- `C:\ProgramData\entragate\config.toml` is used only when it is owned by an administrator
  principal, its ACL is administrator-only writable, and the file has no more than one hard
  link; the current directory is no longer searched for a config.
- Upstream and route URLs must be valid `https://` URLs with a valid host and port (loopback
  `http://` excepted); a bad value produces a clear `ConfigError`.
- The request path and query are forwarded without decoding; `.`/`..` segments are rejected,
  including when disguised by repeated percent-encoding, backslashes or `;params`. The path
  namespaces `_proxy` and `_entragate` are reserved and never forwarded upstream.
- The CLI recognises the running proxy with an HMAC-SHA256 proof, keyed by the URL secret over a
  nonce and the port that was reached, instead of trusting `runtime.json`, and never sends the
  URL secret to an unverified listener. A listener that cannot prove itself is treated as
  "occupied, unproven", never as "absent"; a port is free, a proven own instance, or
  occupied-unproven.
- Bind-first start-up: the proxy binds its preferred port before anything else. If it cannot,
  it probes the holder. Its own running proxy: no second copy is started. Otherwise it moves to
  another port and logs a warning saying why (unbindable, own-process or foreign). The URL
  secret is replaced only in the "foreign" case (holder not proven to be the same user).
- At start-up the proxy also looks for another user's process listening on *all* addresses at
  its port (which a loopback bind does not conflict with) and treats it like a held port.
- `entragate rotate-secret` fails closed (see below).
- The URL secret file is created atomically. An unreadable or corrupt secret file is an error
  (`UrlSecretError`) for ordinary commands and is repaired only by `serve`.
- Install/uninstall no longer kill a PID read from `runtime.json`; they stop processes by
  install-folder path. `PATH` is edited through the raw registry value, so `%VAR%` entries are
  preserved and uninstall removes only its own entry.

### Fixed
- `/_proxy/health` no longer freezes the proxy while an interactive sign-in is in progress.
- An upstream `401` caused by a bad API key no longer triggers a token refresh and replay. A
  token-related `401` triggers one forced refresh and replay, limited to one forced refresh per
  30 seconds; inside that cooldown the request is still replayed once if a newer token is
  already available.
- An upstream failure before response headers were sent returns a `502` that names only the
  exception type (the detail goes to the log). A failure after headers were sent aborts the
  connection, so the client sees a truncated stream instead of a clean end.
- `scripts/start-proxy.ps1 -ConfigPath ... -LoginFirst` passed `--config` in the wrong position.

### Added
- `entragate start`, `stop`, `restart`, `rotate-secret`, `config-path`, `clear-env`.
- `entragate rotate-secret` refuses when a port is occupied by something that cannot prove it is
  your proxy (and is not known to belong to another user): it prints that the secret was NOT
  changed and exits 1. `--force` replaces the stored secret anyway.
- `entragate config-path` exits 0 when it finds a config and 3 when there is none. Setup uses it
  to decide whether to copy a config, and never overwrites an existing user config.
- One proxy per user: a second `serve` exits instead of starting a duplicate.
- The last used port is remembered, so the URL stays stable after a port collision.
- `server.allowed_origins` setting.
- Uninstall calls `stop`, `uninstall-autostart`, `logout` and `clear-env`, and removes the
  published environment variables and the PATH entry. Setup uses `entragate start` and exits 1,
  pointing to `proxy.log`, if the proxy did not start.

### Changed
- `entragate status --json` no longer includes a `url` field, because the URL contains the
  secret. It prints `address` (host and port only), `running`, `pid`, `preferred_port`,
  `authenticated`, `account`, `tenant_id`, `upstream_base_url` and related fields; use
  `entragate env` (or `ENTRAGATE_URL`) to get the URL.
- Default port range is `41000-49151` (below the Windows dynamic port range).
- CI runs on Python 3.11-3.13 and adds `pip-audit` and a PowerShell parse check.

### Behaviour changes to be aware of
- `entragate rotate-secret` may refuse and exit 1 ("the secret was NOT changed") when a port of
  yours is held by something that cannot prove it is your proxy. Stop that process (or run
  `entragate stop`) and retry, or use `--force`.
- `entragate status --json` has no `url` field. Scripts that read it must call `entragate env`.
- A fixed `server.port` that cannot be bound now fails (`entragate serve` exits 1 with an error)
  instead of silently moving to another port. If the holder is not proven to be your own
  program, your URL secret is replaced as well.
- Ordinary commands (`status`, `env`, `start`, ...) stop with an error if the stored URL secret
  file cannot be read; run `entragate rotate-secret` (or let `serve` repair it).

### Testing
- The automated tests use fakes, local test servers and the real Win32 calls on the test
  machine. They were not run against a real Microsoft Entra tenant, a real Azure AI Gateway or a
  real multi-user Remote Desktop server.
