# EntraGate — Per-User Azure AI Gateway Proxy for Windows

A lightweight, **zero-admin, per-user local reverse proxy** for Windows and Windows Terminal Servers (RDSH / AVD multi-session) that lets **any AI harness** (Claude Code, Codex, Cline, Roo Code, OpenCode, Aider, Cursor, OpenAI/Anthropic/Azure SDKs) talk to **Azure AI Gateway** — whether deployed as the dedicated **Azure AI Gateway** resource ([ai.gateway.azure.com](https://ai.gateway.azure.com/), `Microsoft.ApiManagement/aigateways`) or via **Azure API Management (APIM)** — when the gateway requires **both**:

1. A per-user **Microsoft Entra ID JWT** (`Authorization: Bearer <jwt>`), and
2. An **API key** (`Ocp-Apim-Subscription-Key` and/or `api-key`).

---

## Why This Approach?

Running AI coding tools against an enterprise **Azure AI Gateway** (either the dedicated [Azure AI Gateway](https://ai.gateway.azure.com/) resource or an Azure API Management gateway) on shared **Windows Terminal Servers (RDSH / AVD multi-session)** hits three problems at once that off-the-shelf tools don't solve together:

1. **Harnesses only speak API keys, while Azure AI Gateway requires Entra ID JWT + API key:**
   Enterprise gateways typically validate a **per-user Microsoft Entra ID JWT** (`Authorization: Bearer <jwt>`) for identity, MFA/Conditional Access, per-user rate limits, and audit attribution, *alongside* a gateway API/subscription key (`Ocp-Apim-Subscription-Key` / `api-key`). Most AI harnesses (Claude Code, Codex, Cline, Roo Code, OpenCode, Aider, SDKs) only accept a single static API key—and OpenAI-compatible tools put that API key right into `Authorization: Bearer`, colliding directly with the JWT. Handling Microsoft login and header remapping in a local reverse proxy solves this **once for every harness**, without waiting for tool-specific Entra plugins.

2. **A normal `localhost` proxy is unsafe on Windows Terminal Servers:**
   On Windows, `127.0.0.1` is **machine-global**, not isolated per user or RDP session. If User A runs a standard localhost proxy on a shared port, User B collides on startup—and even if each user picks a different port, User B can connect to User A's port and silently make requests using **User A's Entra ID identity**. On Windows, binding without `SO_EXCLUSIVEADDRUSE` also allows another user to shadow-bind/hijack a port.

3. **Zero-admin, user-space isolation beats heavy privileged services:**
   Instead of requiring IT to install and maintain a `LocalSystem` Windows Service + cross-session IPC daemon—or forcing users to embed awkward local proxy secrets into their harness API keys—EntraGate runs entirely in **user space** inside each user's own session:
   - **Two independent local gates:** Each user's proxy URL contains a **private 256-bit secret** (`http://127.0.0.1:<port>/<secret>`) that is stored DPAPI-encrypted and published only to that user's own `HKCU\Environment`; a request without it is rejected before any token is touched. In addition, every loopback connection is looked up in the Windows TCP table (`GetExtendedTcpTable` → owning PID → `OpenProcessToken` → Windows SID) and refused with `403 Forbidden` when it belongs to another user.
   - **Native session security:** Interactive Microsoft login / WAM SSO happens naturally inside the user's own desktop session, and MSAL tokens are encrypted at rest with **Windows DPAPI** under that user's own Windows credentials.
   - **Stable & frictionless for users:** Each user's port is derived from their Windows SID (`41000–49151`, below the Windows dynamic port range) and then remembered, so harness URLs stay stable across logins; `HKCU\Environment` publishes `ENTRAGATE_URL` without admin rights, `truststore` automatically trusts corporate Windows root CAs, and standalone `.exe` packaging + `Setup.cmd` eliminates any Python/pip setup.

---

## How Terminal Server Multi-User Isolation Works

On a Windows Terminal Server, `127.0.0.1` is shared across all logged-in user sessions, so a port number on its own protects nothing. A request only reaches your Entra ID token after it has passed **every** one of these checks, in this order:

1. **TCP peer-SID check (`win_peer_auth.py`):** For each accepted connection the proxy calls Win32 `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_CONNECTIONS)`, finds the PID that owns the client socket, opens its process token and compares the **Windows User SID** with its own. A mismatch (or a process it is not allowed to inspect) **fails closed with `403 Forbidden`**. Optional `strict_session_id = true` also pins callers to the same RDS session.
   - This is **defence in depth, not the boundary**: the TCP table reports the process that *created* a socket, and process IDs are reused, so it is not a strong proof of who is using a connection.
2. **`Host` header check:** Only `127.0.0.1:<port>` and `localhost:<port>` are accepted, which stops DNS-rebinding attacks from a browser.
3. **`Origin` check:** Requests from web pages (`http://` / `https://` origins and `null`) and from browser extensions (`chrome-extension://`, `moz-extension://`, `safari-web-extension://`, `ms-browser-extension://`) are rejected, so a site or extension in your browser cannot drive your proxy. Desktop webviews with their own scheme (`vscode-webview://…`) pass this gate but still need the URL secret; any origin you trust can be listed exactly in `server.allowed_origins`. For such a listed origin the proxy answers CORS pre-flight requests itself and adds `Access-Control-Allow-Origin` (that origin, never `*`) to responses.
4. **Private URL secret (`win_env.py`) — the authorisation boundary:** A random 256-bit secret is the first path segment of your URL. It is compared in constant time, stored DPAPI-encrypted in `%LOCALAPPDATA%\entragate\url_secret.bin`, published only to your own `HKCU\Environment`, redacted to `<url-secret>` in every log handler, and stripped before the request leaves the machine. `entragate rotate-secret` replaces it immediately.

Supporting measures:

- **Exclusive loopback binding (`SO_EXCLUSIVEADDRUSE`):** the listener binds strictly to `127.0.0.1` and cannot be shadow-bound by another user.
- **One proxy per user, recognised without revealing the secret (`instance.py`):** the CLI and a second `serve` identify your running proxy with an HMAC-SHA256 challenge keyed by the URL secret and covering a random nonce and the port that was reached, so the secret is never sent to "whatever is listening on my port". The control commands `stop`, `restart` and `rotate-secret` never send the secret at all: the proof answer also carries a one-time challenge (valid 30 s, single use), the command line repeats the proof immediately before the command and authorises it with an HMAC over the action, the port and that challenge. A listener that is not your proxy receives neither the secret nor a command, and a captured request cannot be replayed or used for the other action. A listener that cannot prove itself is treated as *occupied, unproven*, never as *absent*: a port is either free, proven to be your own proxy, or occupied by something unproven.
- **Bind first, then investigate (`proxy.py`):** the proxy binds its preferred port before doing anything else. If it cannot, it checks who holds the port. If that is your own running proxy, no second one is started. Otherwise it moves to another port and logs a warning that says why (the port cannot be bound at all, it is held by another of your own programs, or it is held by a process that is not proven to be yours). Only in the last case is the **URL secret replaced**, because harnesses with a saved URL would be sending it to that process. With a fixed `server.port`, a port that cannot be bound is an error (`entragate serve` exits with code 1) instead of a silent move.
- **Log protection (`logsafe.py`):** the URL secret is replaced with `<url-secret>` in every log handler, and aiohttp's "bad request" log line (which would contain the raw request line) is reduced to one line naming only the error type, so `proxy.log` should never contain the secret.
- **Request size limit:** bodies over `server.max_request_body_mb` (default 512 MiB, 0 = no limit) are refused with `413 request_too_large`; with a declared `Content-Length` this happens before a token is fetched, and a streamed body is cut off when it passes the limit.
- **Reserved paths:** the first path segments `_proxy` and `_entragate` belong to EntraGate and are never forwarded upstream. Dot-segment (`.` / `..`) detection also covers repeated percent-encoding, backslashes and `;parameter` suffixes.
- **Administrator-controlled shared config only (`win_acl.py`):** `C:\ProgramData\entragate\config.toml` is used only when the file and folder are owned by SYSTEM / Administrators, are not user-writable, and the file has a single hard link; the current directory is never searched. The upstream must be `https://` with a valid host and port.
- **DPAPI-encrypted token cache (`dpapi.py`):** each user's MSAL cache is encrypted with `CryptProtectData` under their own Windows credentials in `%LOCALAPPDATA%\entragate\token_cache.bin`.

### What this does not protect against

- **Administrators and SYSTEM** can read any user's memory, registry and files. No user-space design changes that.
- **Programs running as you** can read your URL secret and your token cache, exactly as they can read your browser cookies.
- **A process that occupies your usual port while your proxy is not running.** A harness that still has your old URL will send that process your gateway API key and your prompt. It does not receive an Entra ID token, and if it is still there when your proxy next starts (and is not proven to be one of your own programs), the URL secret it saw is retired automatically; but nothing authenticates the proxy *to the harness*. `entragate status` shows whether your own proxy is the one answering.
- **Tampered binaries.** The build script does not code-sign the executables; sign them (and prefer an allow-listed install location) before a production roll-out. Third-party dependencies of the packaged executables are installed from a hash-pinned lock file (`requirements/build.lock`).
- **Port occupation.** Another user can occupy ports to slow your proxy down or make it move to another port; it cannot stop the attempt.
- **Plaintext copies of the URL.** While the proxy is published, the full URL (with the secret) is also stored in `runtime.json`, `published_env.json` and your user environment, readable only by you (and by programs running as you).
- **A malformed request line** is echoed back to the sender in the `400` answer (the web library's stock answer). It is not logged, and nothing crosses a user boundary.
- **`ssl_verify = false`** is allowed for broken corporate TLS setups; it logs a warning on every start.
- **Not tested against real services.** Nothing has been tested against a real Entra tenant, a real gateway or two real users on a session host. In CI on hosted runners, a built package is installed, re-installed over a running proxy and uninstalled; installed and uninstalled by a standard (non-administrator) account; and installed over a running 0.3.0. One job signs in with `Sign-In.cmd` against a stand-in identity provider (device code, AD FS-shaped authority on loopback) and checks token injection, API key remapping, streaming, the refresh after a `401`, the refresh of an expired token and the answer when the refresh token is refused through the installed proxy, with a stand-in gateway. The standard account is also signed in for real through a Remote Desktop session from the runner to itself, and its logon autostart is checked. `Setup.cmd` itself, browser or broker sign-in, Microsoft's own sign-in service and a console logon are not part of these runs (see [docs/EDGE_CASES.md](docs/EDGE_CASES.md), section 1.9).

See [docs/EDGE_CASES.md](docs/EDGE_CASES.md) for unusual situations and how EntraGate behaves in them, and [docs/SECURITY_CONTROLS.md](docs/SECURITY_CONTROLS.md) for the full list of controls and limits.

---

## Universal Harness Header Remapping

Harnesses only know how to send a single API key, in different headers depending on the tool. This proxy extracts the key automatically, strips conflicting auth headers, and forwards both credentials to Azure AI Gateway:

| Harness / SDK | Incoming Key Header | Sent Upstream to Azure AI Gateway |
|---|---|---|
| OpenAI SDK, Codex, Cline, Roo Code, OpenCode, Aider | `Authorization: Bearer <key>` | `Authorization: Bearer <Entra JWT>` + `Ocp-Apim-Subscription-Key: <key>` + `api-key: <key>` |
| Claude Code, Anthropic SDK | `x-api-key: <key>` | `Authorization: Bearer <Entra JWT>` + `Ocp-Apim-Subscription-Key: <key>` + `api-key: <key>` |
| Azure OpenAI SDK | `api-key: <key>` | `Authorization: Bearer <Entra JWT>` + `Ocp-Apim-Subscription-Key: <key>` + `api-key: <key>` |
| Native APIM client | `Ocp-Apim-Subscription-Key: <key>` | `Authorization: Bearer <Entra JWT>` + `Ocp-Apim-Subscription-Key: <key>` + `api-key: <key>` |
| Gemini / Google SDK | `x-goog-api-key: <key>` or `?key=<key>` | `Authorization: Bearer <Entra JWT>` + `Ocp-Apim-Subscription-Key: <key>` + `api-key: <key>` |

Full **SSE streaming** (`text/event-stream`) is forwarded chunk-by-chunk with zero buffering. WebSocket upgrade requests are not supported and are refused explicitly with `501 websocket_not_supported` before any token is fetched; streaming over plain HTTP works. The request path and query string are forwarded byte-for-byte (percent-encoding is never decoded and re-encoded). If Azure AI Gateway rejects the JWT with `401`, the proxy forces one silent Entra ID token refresh and replays the request once; a `401` that is about the API key (`WWW-Authenticate` without `Bearer`) is passed straight through. Forced refreshes are limited to one per 30 seconds; inside that window the request is still replayed once if a newer token is already available.

If the upstream cannot be reached before any response headers were sent, the harness gets a `502` that names only the exception type (the detail goes to `proxy.log`). If the upstream stream breaks after headers were sent, the connection is aborted, so the harness sees a truncated stream rather than a clean end.

---

## Setup

### Option A: Super-Simple End-User Setup (No Python, No Admin Required)

1. Unzip `dist/entragate-windows-x64.zip`.
2. Double-click **`Setup.cmd`** and sign in to your Microsoft account when your browser opens.
3. Point your AI harness's base URL at `$env:ENTRAGATE_URL` and use your normal Azure AI Gateway API key. That URL contains your private secret: treat it like a password and do not paste it into tickets or chats.

Setup never overwrites a config file you already have. If the proxy does not start, Setup exits with an error and points to `%LOCALAPPDATA%\entragate\proxy.log`.

See [docs/USER_SETUP_GUIDE.md](docs/USER_SETUP_GUIDE.md) for the complete end-user & IT admin guide.

### Documentation & Diagrams

- **[User & IT Setup Guide](docs/USER_SETUP_GUIDE.md)** — 2-click end-user install, harness table, and 5-minute IT prep.
- **[Software Architecture Document](docs/ARCHITECTURE.md)** — Terminal Server deployment diagram, component architecture, threat model, ADRs, and scan results.
- **[Flows & How It Works](docs/FLOWS_AND_HOW_IT_WORKS.md)** — Sequence & state diagrams for login, SSE streaming, cross-user 403 blocking, header remapping, and token refresh.
- **[Security controls](docs/SECURITY_CONTROLS.md)** — Security controls: each control, the threat it addresses, where it lives in code, how it is tested, and its limits — for EntraGate and for the alternative service-based design.

### Option B: Developer / Source Setup & Packaging

#### 1. Entra ID App Registration (One-Time Admin Setup)

In Microsoft Entra ID:
1. Create (or reuse) a **Public Client** App Registration.
2. Under **Authentication → Add a platform → Mobile and desktop applications**, add redirect URI: `http://localhost` (and enable **Allow public client flows** if you want `device_code` mode).
3. Under **API permissions**, grant delegated permission to your Azure AI Gateway API scope (e.g., `api://<gateway-app-id>/ai.invoke` or `https://cognitiveservices.azure.com/.default`).

#### 2. Install & Build Standalone Windows Package

```powershell
cd entragate
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev,scan,build]"

# Optional: enable Windows WAM silent SSO
pip install -e ".[broker]"

# Run tests & security scanners
pytest -v
ruff check src tests
bandit -r src
mypy --ignore-missing-imports src
pip-audit

# Build standalone Windows EXEs + ready-to-share ZIP bundle.
# The script needs the .venv created above; it installs the third-party packages itself from the
# hash-pinned requirements\build.lock (pip --require-hashes), installs the project with --no-deps,
# then runs PyInstaller.
powershell -ExecutionPolicy Bypass -File .\scripts\build-package.ps1
```

The lock file covers the `build` and `broker` extras. How to regenerate it (`pip-compile --generate-hashes ...`) is written at the top of `requirements/build.lock`; CI audits it with `pip-audit` and checks that it installs with `--require-hashes` on Python 3.11-3.13. The resulting executables are not code-signed.

### 3. Configure

Copy `config.example.toml` to one of these locations (first match wins):

1. `--config <path>` or the `ENTRAGATE_CONFIG` environment variable
2. **Per-user:** `%LOCALAPPDATA%\entragate\config.toml`
3. **Shared for all Terminal Server users:** `C:\ProgramData\entragate\config.toml`
4. Next to the packaged `entragate.exe`

The shared file contains no secrets, but it decides where every user's token is sent, so it is honoured **only when it is administrator-controlled**: the file and its folder must be owned by SYSTEM / Administrators and must not be writable by ordinary users, and the file must not have more than one hard link. Create the folder from an **elevated** prompt (or deploy it with GPO/Intune). By default any user can create folders under `C:\ProgramData`, so a file that fails this check is ignored, and `entragate status` reports it. `entragate config-path` prints the file that will actually be used.

Edit `tenant_id`, `client_id`, `scopes`, and `upstream_base_url`. The upstream must be a valid `https://` URL with a valid host and port (plain `http://` is accepted only for a loopback address); an invalid value stops the command with a configuration error that names the setting.

### 4. Sign In & Start (Per User, No Admin Needed)

```powershell
# Interactive Microsoft login (opens your browser once, caches refresh token encrypted with DPAPI)
entragate login

# Start the proxy in the background (picks your stable per-user port and sets HKCU env vars)
entragate start

# Or start automatically on every Windows logon (registers HKCU\...\Run with pythonw.exe):
entragate install-autostart
```

To inspect your current port and sign-in status (it also tells you the next step if something is missing):

```powershell
entragate status
```

By default the proxy starts on your usual port. If it cannot use that port it moves to another one and says why in `proxy.log`. If you set a fixed `server.port` in `config.toml`, the proxy never moves: when that port is not available, `entragate serve` exits with code 1 and an error, and `entragate start` reports that EntraGate did not start.

To load your per-user proxy URL into an already-open PowerShell terminal:

```powershell
. .\scripts\use-proxy.ps1
```

---

## Pointing Any Harness at the Proxy

Once running, every user has their own `ENTRAGATE_URL` of the form `http://127.0.0.1:<port>/<private-secret>` (run `entragate env` to see yours). Point your harness's base URL at it and configure your normal Azure AI Gateway API key:

- **OpenAI-compatible harnesses (Codex, Cline, Roo Code, OpenCode, Aider):**
  - `OPENAI_BASE_URL = "$env:ENTRAGATE_URL/openai/v1"` (or whatever path your APIM exposes)
  - `OPENAI_API_KEY = "<your-apim-subscription-key>"`
- **Claude Code / Anthropic SDK:**
  - `ANTHROPIC_BASE_URL = "$env:ENTRAGATE_URL/anthropic"`
  - `ANTHROPIC_API_KEY = "<your-apim-subscription-key>"`
- **Azure OpenAI SDK:**
  - `AZURE_OPENAI_ENDPOINT = "$env:ENTRAGATE_URL"`
  - `AZURE_OPENAI_API_KEY = "<your-apim-subscription-key>"`

---

## CLI Reference

| Command | Description |
|---|---|
| `entragate start` / `stop` / `restart` | Run the proxy in the background, stop it cleanly, or restart it (for example after editing `config.toml`). `start` does nothing if it is already running. `stop` never sends your URL secret (see above) and waits for the proxy process itself to exit: the proxy gives in-flight responses up to 30 s to finish, and `stop` waits up to 40 s after the listener closes and reports failure if the process is still there. If the running proxy is an older version than the command, it prints a hint naming both versions |
| `entragate serve` | Run the per-user proxy in the foreground on `127.0.0.1:<port>` (what `start` and logon autostart launch) |
| `entragate login [--force]` | Run Microsoft Entra ID sign-in and store DPAPI-encrypted token cache |
| `entragate logout` | Clear cached accounts and delete DPAPI token cache |
| `entragate status [--json]` | Show Windows SID, RDS Session ID, usual port, whether *your* proxy is running (address and PID), and signed-in account. Neither the plain nor the `--json` output contains the URL or its secret; use `entragate env` for the URL |
| `entragate env [--shell powershell\|cmd\|sh]` | Print shell export commands for this user's proxy URL (includes the private secret) |
| `entragate rotate-secret [--force]` | Replace your private URL secret now; a running proxy stops accepting the old URL immediately (the request is authorised without sending the secret). It fails closed: if a port of yours is occupied by something that cannot prove it is your proxy (and is not known to belong to another user), it prints that the secret was NOT changed and exits with code 1. Stop that process (or run `entragate stop`) and retry; `--force` replaces the stored secret anyway |
| `entragate config-path` | Print the config file that will be used (exit code 0 if found, 3 if there is none) |
| `entragate install-autostart` | Register per-user background startup in `HKCU\...\Run` |
| `entragate uninstall-autostart` | Remove per-user startup entry |
| `entragate clear-env` | Remove the `HKCU\Environment` variables EntraGate published (only if you have not changed them since) |
