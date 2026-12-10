# Changelog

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
- The automated tests (154) use fakes, local test servers and the real Win32 calls on the test
  machine. They were not run against a real Microsoft Entra tenant, a real Azure AI Gateway or a
  real multi-user Remote Desktop server.
