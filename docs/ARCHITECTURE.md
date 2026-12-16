# Software Architecture Document — `entragate` (Windows Terminal Server Edition)

**Version:** 0.3.0  
**Target Platform:** Windows 10/11 & Windows Server RDSH / Azure Virtual Desktop (Multi-Session)  
**Privilege Model:** 100% User-Space (Zero Admin / Zero UAC Required)  

---

## 1. Architectural Problem & Goals

### Why Naive Local Proxies Break on Windows Terminal Servers
On Windows Terminal Servers (RDSH / AVD multi-session), the TCP/IP loopback interface (`127.0.0.1` / `::1`) is **machine-global**, not isolated per RDP session or per Windows user. If User A runs a typical localhost proxy on `127.0.0.1:4000`:
1. **Port Collision:** User B cannot bind `127.0.0.1:4000`.
2. **Cross-User Token Leakage:** Even if User A and User B bind different ports (`41234` vs `46789`), User B can connect to `127.0.0.1:41234` and send requests authenticated with **User A's Microsoft Entra ID JWT**.
3. **Port Hijacking (`SO_REUSEADDR`):** On Windows, binding without `SO_EXCLUSIVEADDRUSE` allows another local user to shadow-bind the same port and intercept traffic.

### Design Goals
1. **Per-User Isolation on Shared Windows Hosts:** User B must not be able to obtain or ride User A's Entra ID token. The boundary is a per-user secret that only User A's session holds, backed by an OS-level check of who owns each connection. Administrators, SYSTEM and software running as User A are outside this boundary (see section 4).
2. **Universal AI Harness Compatibility:** Work unmodified with any harness (Claude Code, Codex, Cline, Roo Code, OpenCode, Aider, Cursor, OpenAI/Anthropic/Azure/Gemini SDKs) by transparently remapping whichever API key header the harness sends alongside the user's Entra ID JWT.
3. **Zero-Admin User Experience:** No Windows Service installation, no admin privileges, no Python install required for end users (shipped as standalone Windows `.exe` binaries + one-click `Setup.cmd`).
4. **Enterprise Ready:** Automatic Windows Certificate Store trust (`truststore`), corporate `HTTPS_PROXY` support, DPAPI-encrypted per-user token storage, and zero secret logging.

---

## 2. Multi-User Terminal Server Deployment Architecture

Each logged-in Terminal Server user runs their own copy of `entragate` inside their own Windows session on a stable, exclusively bound loopback port. Every request must carry that user's private URL secret, and every incoming TCP connection is additionally checked against the Windows TCP table, before any token operation occurs.

```mermaid
flowchart TB
    subgraph TS["Windows Terminal Server (RDSH / AVD Multi-Session)"]
        subgraph SessionA["User Session A (Alice - SID ...-1001)"]
            HarnessA1["Claude Code / Cline / Codex"]
            ProxyA["Alice's entragate.exe\n127.0.0.1:43821 (SO_EXCLUSIVEADDRUSE)"]
            CacheA["DPAPI Token Cache\n%LOCALAPPDATA% (Alice-only key)"]
            EnvA["HKCU\\Environment\nENTRAGATE_URL=:43821/<Alice secret>"]
            HarnessA1 -->|"HTTP /<secret>/... + API Key"| ProxyA
            ProxyA <-->|"CryptProtect/Unprotect"| CacheA
            ProxyA -.->|"Publishes URL"| EnvA
        end

        subgraph SessionB["User Session B (Bob - SID ...-1002)"]
            HarnessB1["OpenCode / Aider / Python SDK"]
            ProxyB["Bob's entragate.exe\n127.0.0.1:47109 (SO_EXCLUSIVEADDRUSE)"]
            CacheB["DPAPI Token Cache\n%LOCALAPPDATA% (Bob-only key)"]
            EnvB["HKCU\\Environment\nENTRAGATE_URL=:47109/<Bob secret>"]
            HarnessB1 -->|"HTTP /<secret>/... + API Key"| ProxyB
            ProxyB <-->|"CryptProtect/Unprotect"| CacheB
            ProxyB -.->|"Publishes URL"| EnvB
        end

        Kernel["Windows Kernel TCP Table & Token Store\nGetExtendedTcpTable + OpenProcessToken"]
        Config["Admin-owned config.toml\nC:\\ProgramData\\entragate\\\n(ignored unless owner + ACL are admin-only)"]

        ProxyA <-->|"Verify Caller PID -> SID == Alice"| Kernel
        ProxyB <-->|"Verify Caller PID -> SID == Bob"| Kernel
        Config -.-> ProxyA
        Config -.-> ProxyB

        HarnessB1 -.->|"Cross-User Attempt to :43821\nBLOCKED: 403 (wrong SID, no URL secret)"| ProxyA
    end

    subgraph Cloud["Microsoft Azure"]
        Entra["Microsoft Entra ID\nOAuth 2.0 Auth Code + PKCE / WAM"]
        APIM["Azure AI Gateway\n(ai.gateway.azure.com resource or APIM)\nValidates Entra JWT + API/Subscription Key"]
        Models["Azure AI Foundry / OpenAI / Anthropic Backends"]
        APIM --> Models
    end

    ProxyA -->|"Interactive Login / Silent Refresh"| Entra
    ProxyB -->|"Interactive Login / Silent Refresh"| Entra
    ProxyA -->|"TLS + Authorization: Bearer (Alice JWT)\n+ Ocp-Apim-Subscription-Key / api-key"| APIM
    ProxyB -->|"TLS + Authorization: Bearer (Bob JWT)\n+ Ocp-Apim-Subscription-Key / api-key"| APIM
```

---

## 3. Internal Component & Module Architecture

The codebase is organized into small, single-responsibility Python modules under `src/entragate/` with only **three** runtime third-party packages to track (`aiohttp` with its own URL library `yarl`, `msal`, `truststore`) and pure `ctypes` Win32 bindings (zero C compiler or `pywin32` dependency).

```mermaid
flowchart LR
    CLI["cli.py\nstart / stop / serve / login / status / env /\nrotate-secret / config-path / autostart"]
    CFG["config.py\nTOML loader, trusted-location discovery,\nhttps + 127.0.0.1 enforcement"]
    ACL["win_acl.py\nNTFS owner + DACL check\nfor the machine-wide config"]
    ENV["win_env.py\nPort selection, URL secret (DPAPI),\nruntime.json, HKCU env & Run autostart"]
    INST["instance.py\nHMAC instance proof (nonce + port),\nfree / proven / unproven port states"]
    LOGSAFE["logsafe.py\nURL-secret redaction in every log handler,\nmalformed-request log filter"]
    PROXY["proxy.py\naiohttp streaming reverse proxy,\npeer / Host / Origin / URL-secret gates"]
    PEER["win_peer_auth.py\nGetExtendedTcpTable -> PID ->\nOpenProcessToken -> SID check"]
    HDR["headers.py\nHarness key extraction,\nAPIM/JWT remapping, routing"]
    AUTH["auth.py\nMSAL PublicClientApplication,\nsingleflight lock, silent refresh"]
    DPAPI["dpapi.py\nWin32 CryptProtectData /\nCryptUnprotectData (ctypes)"]

    CLI --> CFG
    CLI --> ENV
    CLI --> INST
    CLI --> AUTH
    CLI --> PEER
    CLI --> PROXY
    CLI --> LOGSAFE

    CFG --> ACL
    PROXY --> PEER
    PROXY --> HDR
    PROXY --> AUTH
    PROXY --> ENV
    PROXY --> INST
    PROXY --> LOGSAFE
    ENV --> LOGSAFE
    INST --> ENV
    ENV --> DPAPI
    AUTH --> DPAPI
```

### Module Responsibilities

| Module | Purpose | Key Security / Engineering Properties |
|---|---|---|
| [`proxy.py`](../src/entragate/proxy.py) | Async streaming HTTP reverse proxy and local request gates | One gate middleware in front of a single catch-all route: peer SID → `Host` → `Origin` → URL secret (constant-time compare) → dot-segment rejection (repeated percent-decoding, backslashes, `;params`). `SO_EXCLUSIVEADDRUSE` loopback socket, **bound first** at start-up and investigated only if that fails (`run_proxy_server`); raw (still percent-encoded) path and query forwarded unchanged; the first path segments `_proxy` and `_entragate` (any spelling) are never forwarded upstream; `/_entragate/proof` answers the instance proof and issues a one-time control challenge (valid 30 s, single use, self-describing so that issuing one stores nothing); `POST /_entragate/rotate-secret` and `/_entragate/shutdown` are accepted only with an HMAC over action + port + that challenge (the URL secret is not in the request). Upgrade requests for WebSocket are refused with `501 websocket_not_supported` before any token is fetched. Request bodies over `server.max_request_body_mb` (default 512, 0 = none) get `413 request_too_large`: before a token is fetched when `Content-Length` is declared, mid-stream otherwise. For a request whose `Origin` passed all four gates the proxy answers CORS pre-flight itself (`204`) and sets `Access-Control-Allow-Origin` (that origin, never `*`) and `Vary: Origin`, replacing upstream CORS headers; browser-extension origins are refused like web pages unless allow-listed. On shutdown in-flight responses get up to 30 s to finish. A forced token refresh happens only for `Bearer` 401s, at most once per 30 s; inside that cooldown the request is still replayed once if a newer token is already available. Upstream failure before headers were sent gives a `502` naming only the exception type; failure after headers were sent aborts the connection so the client sees a truncated stream. `auto_decompress=False` to preserve compression/SSE verbatim; hybrid body buffering (≤16 MiB for a clean `Content-Length` & single 401 retry) + streaming for larger/chunked uploads. |
| [`win_peer_auth.py`](../src/entragate/win_peer_auth.py) | TCP peer-to-SID check (defence in depth) | Fail-closed; checks `127.0.0.1`, active TCP states (`ESTAB`, `FIN_WAIT1/2`, `CLOSE_WAIT`), exact `TokenUser` SID match, optional `strict_session_id`, zero handle leaks (`CloseHandle` / `LocalFree` in `finally`). Limitation: the TCP table reports the PID that *created* the socket and PIDs are reused, which is why this is not the authorisation boundary. |
| [`win_env.py`](../src/entragate/win_env.py) | Per-user port, URL secret & Windows integration | `SHA-256(SID)` default port in `41000–49151` (below the Windows dynamic range), last-used port remembered; 256-bit URL secret stored DPAPI-encrypted, created atomically (create-if-absent) and replaced atomically; an unreadable or corrupt secret file raises `UrlSecretError` for ordinary commands and is repaired only by `serve`; writes `HKCU\Environment` + broadcasts `WM_SETTINGCHANGE`; registers silent `HKCU\...\Run` autostart (`entragate-bg.exe` when frozen). |
| [`instance.py`](../src/entragate/instance.py) | Recognising this user's own proxy | Challenge/response (proof v2): the proxy returns `HMAC-SHA256(url_secret, context + port + nonce)`, so the CLI and a second `serve` can identify it **without sending the secret** to whatever holds the port, and a proof relayed from a proxy on another port does not verify. The proof answer carries a one-time challenge; control commands (`stop`, `rotate-secret`) repeat the proof, then are authorised by `HMAC-SHA256(url_secret, action + port + challenge)` (`compute_control_mac`), so a listener that is not the user's proxy never receives the secret or a command, and a captured request cannot be replayed or reused for the other action. `ProcessExitWaiter` holds a handle to the proxy process so `stop` can wait for that very process to exit. `inspect_port` reports three states: free, proven own instance, occupied-unproven. A listener that cannot prove itself is never treated as absent. Loopback-only requests with an overall deadline and a small response cap. |
| [`logsafe.py`](../src/entragate/logsafe.py) | Keeping the URL secret out of logs | A handler-level filter replaces every registered secret (including retired ones) with `<url-secret>` in messages and tracebacks; a logger-level filter on `aiohttp.server` reduces aiohttp's "bad request" record, which would contain the raw request line, to one line naming only the error type. |
| [`config.py`](../src/entragate/config.py) | Config discovery & validation | Precedence: `--config` → `ENTRAGATE_CONFIG` → `%LOCALAPPDATA%` → `C:\ProgramData` (only if administrator-controlled) → `<exe-dir>`. The current directory is never searched. Hard-rejects any `server.host != "127.0.0.1"`, any upstream or route target that is not a valid `https` URL with a valid host and port (loopback `http` excepted), and URLs with embedded credentials; a bad value raises `ConfigError` naming the setting. |
| [`win_acl.py`](../src/entragate/win_acl.py) | Trust check for the machine-wide config | Reads owner + DACL with `GetNamedSecurityInfoW`; requires SYSTEM / Administrators / TrustedInstaller ownership of file and folder, no write/delete/re-permission rights for anyone else, no NULL DACL, no junctions or symlinks, and no more than one hard link on the file; unknown ACE types and any inspection error fail closed. |
| [`auth.py`](../src/entragate/auth.py) | Microsoft Entra ID token manager | Lazy MSAL initialization (offline-safe startup & `status`); `threading.Lock` singleflight prevents parallel browser popups; `get_status()` never waits on that lock, so `/_proxy/health` stays responsive during an interactive login; supports browser PKCE, Windows WAM broker, and Device Code fallback. |
| [`dpapi.py`](../src/entragate/dpapi.py) | Per-user OS encryption | Direct `crypt32.dll` `CryptProtectData`/`CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN` and tenant+client entropy; atomic `.tmp` replace writes. |
| [`headers.py`](../src/entragate/headers.py) | Universal harness credential remapper | Extracts API key from `Ocp-Apim-Subscription-Key`, `api-key`, `x-api-key`, `x-goog-api-key`, `Authorization`, or query params; strips hop-by-hop + conflicting auth headers; longest segment-boundary route matching; builds the upstream URL from the raw encoded path. |
| [`cli.py`](../src/entragate/cli.py) | User & automation CLI | `start`, `stop`, `restart`, `serve`, `login`, `logout`, `status`, `env`, `rotate-secret`, `config-path`, `clear-env`, `install-autostart`, `uninstall-autostart`; `status` (including `--json`) never prints the URL or secret and locates the proxy via the instance proof; `stop` and `rotate-secret` talk only to an instance that passed that proof (twice: once to find it, once immediately before the command). `stop` waits for the proxy process itself to exit (handle opened before asking it to stop; up to 40 s after the listener closes) and reports failure if it is still there; if the running proxy is an older version than the command line, `stop`/`rotate-secret` print a hint naming both versions. `rotate-secret` fails closed: if a port is occupied by something that cannot prove it is this user's proxy (and is not known to belong to another user) it prints that the secret was NOT changed and exits 1; `--force` overrides. `serve` exits 1 on `PortUnavailableError` (fixed port not available). `config-path` exits 0 (found) or 3 (none). |

---

## 4. Trust Boundaries & Threat Model

**In scope:** other non-administrative users on the same Windows host, web pages open in the user's own browser, and other devices on the network. **Out of scope:** administrators and SYSTEM on the host, and software running as the user (both can read the user's memory, registry and files regardless of this design).

| Threat | Attack Vector | Mitigation Implemented |
|---|---|---|
| **Cross-user token riding on Terminal Server** | User B connects to User A's loopback port and sends LLM requests | **Primary:** every request must carry User A's 256-bit URL secret (constant-time compare; DPAPI at rest; only in User A's `HKCU\Environment` and `runtime.json`; never logged; never forwarded upstream). **Defence in depth:** `WindowsPeerVerifier` (`GetExtendedTcpTable` → owning PID → `TokenUser` SID) refuses connections it cannot attribute to User A with **403**, before the token provider is invoked. |
| **Hijacked shared configuration** | A standard user creates `C:\ProgramData\entragate\config.toml` (any user may create folders under `C:\ProgramData`) to redirect everyone's tokens | The machine-wide file is used only if file and folder are owned by SYSTEM / Administrators and nobody else can write, delete or re-permission them, and the file has a single hard link (`win_acl.py`); otherwise it is ignored with a warning in `status` and `proxy.log`. The current directory is never searched. Upstreams must be `https://`. |
| **Browser-based attacks** | A web page calls `http://127.0.0.1:<port>` (directly or via DNS rebinding) | `Host` must be `127.0.0.1:<port>` / `localhost:<port>`; requests with an `http(s)` or `null` `Origin`, or the `Origin` of a browser extension (`chrome-extension`, `moz-extension`, `safari-web-extension`, `ms-browser-extension`, `extension`), are rejected unless the exact origin is allow-listed; and the page does not know the URL secret. Other non-web schemes (desktop webviews such as `vscode-webview://`) pass the origin gate and still need the secret. For an allow-listed origin the proxy answers CORS pre-flight locally and grants only that origin. |
| **Loopback port hijacking** | User B shadow-binds User A's port using `SO_REUSEADDR` | Socket created with `SO_EXCLUSIVEADDRUSE = 1` on Windows (`bind_exclusive_loopback_socket`), verified by automated test. |
| **Port squatting** | User B listens on User A's usual port before User A's proxy starts | User A's proxy binds first; if it cannot, it asks the holder for the HMAC proof (the secret is not sent). Its own proxy: no second copy is started. Anything else: it moves to another port and logs why (unbindable / own-process / foreign). Only when the holder is not proven to be the same user (foreign) is the **URL secret replaced**. The new port is remembered. With a fixed `server.port` it does not move: `PortUnavailableError`, `serve` exits 1 (the secret is still replaced in the foreign case). **Residual risk:** a harness that still has the old URL saved sends its API key and prompt to that listener. Nothing authenticates the proxy to the harness. |
| **CLI fooled by a listener that cannot prove itself** | Something occupies the port and answers nothing, or a hung proxy of the user's own does | "Cannot prove" is treated as *occupied, unproven*, not as *absent*. `rotate-secret` therefore refuses (secret not changed, exit 1) unless the holder is known to belong to another user or `--force` is given, so a running proxy cannot be left accepting the old URL unnoticed. |
| **Unreadable or corrupt secret file** | `url_secret.bin` damaged or from another account | `UrlSecretError` for `status`, `env`, `start` and other ordinary commands, so they cannot silently invalidate a running proxy's secret; only `serve` repairs it (with a logged warning). |
| **Control command intercepted or replayed** | A listener on the port captures the request a `stop` / `rotate-secret` command sends, or something replays it later | The command carries no URL secret. It carries a MAC over the action, the port and a one-time challenge (30 s lifetime, single use; issuing challenges stores nothing, so requesting many cannot cancel one that is about to be used). A listener that cannot prove it holds the secret gets no command; a captured request is useless for a second use or for the other action. |
| **Oversized or WebSocket requests** | A very large body, or an `Upgrade: websocket` request, sent through the proxy | Bodies over `server.max_request_body_mb` get `413 request_too_large` (before a token is fetched when the length is declared; a streamed body is cut off at the limit). WebSocket upgrades get `501 websocket_not_supported` before any token is fetched. |
| **Request-path confusion** | Encoded `%2F` / `%3F` / `%23`, `..` segments (also with several layers of encoding, backslashes or `;params`), or `/_proxy/...` and `/_entragate/...` paths | The raw request target is forwarded without decoding; dot segments are rejected with 400; the reserved first segments `_proxy` and `_entragate` (any spelling) are handled locally and never forwarded upstream. |
| **Token-refresh abuse** | Requests that always yield an upstream `401` (for example a wrong API key) | A refresh is forced only when the gateway's `401` is about the bearer token, and at most once per 30 seconds (inside the cooldown a request is replayed once only if a newer token already exists); other `401`s are returned as-is without replaying the request. |
| **Upstream error disclosure and truncation** | Upstream failure text names internal hosts; a broken stream looks like a complete response | Before headers: `502` naming only the exception type, detail in `proxy.log`. After headers: the connection is aborted so the client sees a truncated stream. |
| **Remote network exposure** | Misconfiguration binds `0.0.0.0` | `config.py` and `proxy.py` both refuse any `host != "127.0.0.1"`. |
| **Token cache theft on disk** | Another user or backup reader reads `token_cache.bin` | Cache is stored inside `%LOCALAPPDATA%\entragate\` AND encrypted with Windows DPAPI (`CryptProtectData`) under the user's Windows credentials + `(tenant_id, client_id)` entropy. |
| **Secret leakage in logs / health endpoints** | JWTs, API keys or the URL secret printed to log files or `/_proxy/health` | Logs record only method, path *after* the secret was stripped, HTTP status, latency, peer PID, and API key *header name* (never values); blocked requests are logged without their path. `logsafe.py` additionally replaces the URL secret with `<url-secret>` in every log handler and filters aiohttp's "bad request" line, which would contain the raw request line. `/_proxy/health` sits behind all four gates and omits tokens. Covered by automated tests. |
| **Login popup storm / frozen proxy** | Harness fires 10 parallel requests when token is missing | `EntraTokenProvider._lock` enforces singleflight: first request runs login; the others wait and reuse the new JWT. Status and health reads never take that lock. |
| **Installer kills the wrong process** | A stale `runtime.json` PID that Windows has reused | Install/uninstall stop only `entragate*.exe` processes whose image path is inside the user's own `%LOCALAPPDATA%\entragate\bin\`; a PID from `runtime.json` is never used. Setup uses `entragate start` and exits 1 (pointing to `proxy.log`) if the proxy did not start; it never overwrites an existing user config (decided with `entragate config-path`: exit 0 found, 3 none); `PATH` is edited through the raw registry value so `%VAR%` entries survive; an existing entry written with surrounding quotes, `%VAR%` references or a trailing backslash is recognised (no duplicate on install, removed on uninstall) and other entries are written back unchanged. |
| **Enterprise SSL inspection breakage** | Corporate proxy (Zscaler/Netskope) re-signs TLS | Bundles `truststore` to natively trust Windows Certificate Store roots, plus optional `ssl_ca_bundle` and `trust_env_proxy = true`. |

### Known gaps

- **Executables are not code-signed** by `build-package.ps1`, and `Setup.cmd` runs PowerShell with `-ExecutionPolicy Bypass`. Sign the binaries and scripts before a production roll-out. See also [EDGE_CASES.md](EDGE_CASES.md).
- **WebSocket is not supported.** `Upgrade: websocket` requests are refused explicitly with `501 websocket_not_supported`; streaming over HTTP (SSE) works. Harnesses that need a WebSocket transport cannot use EntraGate.
- **Dependencies of the packaged executables are hash-pinned** in `requirements/build.lock` (installed by `scripts/build-package.ps1` with `pip --require-hashes`; CI audits the lock with `pip-audit` and checks that it installs on Python 3.11-3.13). The project's own `pyproject.toml` ranges are not pinned, so a plain `pip install` outside the build script is not reproducible.
- **Same-user programs are trusted**, administrators and SYSTEM are out of scope, and plaintext copies of the URL exist in `runtime.json`, `published_env.json` and the user environment.
- **While the proxy is stopped**, another local user's listener on the port can receive a harness's first request (API key and URL secret, never an Entra token); a listener that has left by the next start is not detected. Port occupation can also slow or move the proxy.
- **A malformed request line** is echoed to its own sender in the `400` answer (the web library's stock answer); nothing crosses a user boundary.
- **`ssl_verify = false`** is allowed, with a logged warning.
- **Not tested against real services.** The automated tests do not use a real Microsoft Entra tenant, a real Azure AI Gateway, or a real multi-user Remote Desktop server; they use fakes, local test servers and the real Win32 calls on the test machine. The behaviour described in this document for those environments has not been verified there; neither have two real users on one session host. A built package is installed and uninstalled in CI without sign-in ([EDGE_CASES.md](EDGE_CASES.md), section 1.9).

---

## 5. Key Architecture Decisions (ADRs)

1. **Per-User Process (vs. SYSTEM Windows Service):**
   - Chosen to satisfy **zero-admin deployment** on locked-down Terminal Servers and to keep privileged code off the host entirely. Interactive Microsoft browser login and DPAPI decryption naturally run inside the user's own Windows session without cross-session IPC complexity.
2. **URL Secret as the Boundary, Peer-SID Check as Defence in Depth:**
   - The TCP owner-PID lookup cannot prove who is using a connection (it reports the socket's creator, and PIDs are reused), so it cannot be the only gate. A per-user secret in the URL path works with every harness (they all accept a base URL), needs no harness changes, and leaves the API-key header untouched. The peer check stays because it is cheap and stops casual cross-user probing before anything else runs.
3. **SID-Hashed Default Port, Remembered After First Use, + `HKCU\Environment`:**
   - Hashing the user's SID into `41000–49151` gives each user a predictable default without coordination; remembering the port that was actually used keeps GUI harnesses (Cline/Roo Code) stable even for the occasional pair of users whose hashes collide. The range ends below 49152 so it never competes with the Windows dynamic port range. An explicitly configured `server.port` is treated as a requirement: if it cannot be bound the proxy exits with an error rather than moving.
4. **`auto_decompress=False` on Upstream `aiohttp.ClientSession`:**
   - Prevents double-decompression bugs and preserves upstream `Content-Encoding` / `Content-Length` headers and raw SSE frames with minimal CPU overhead.
5. **Pure `ctypes` Win32 Bindings (Zero `pywin32`):**
   - Eliminates heavy native `pywin32` binary/COM packaging issues in PyInstaller single-file builds while directly exposing `iphlpapi.dll`, `advapi32.dll`, `kernel32.dll`, and `crypt32.dll` (including the security-descriptor calls used by `win_acl.py`).
6. **Dual PyInstaller Binaries (`entragate.exe` + `entragate-bg.exe`):**
   - Provides a normal console CLI (`entragate.exe`) for interactive `login`/`status`/`env`, alongside a Windows GUI-subsystem (`--noconsole`) executable (`entragate-bg.exe`) registered in `HKCU\...\Run` so background logon startup never flashes a black terminal window.

---

## 6. Code Quality & Security Scan Summary

Run these from a virtual environment with `pip install -e ".[dev,scan]"`; CI (`.github/workflows/ci.yml`) runs all of them on `windows-latest` with Python 3.11, 3.12 and 3.13 for every push and pull request, and also parse-checks the PowerShell scripts under Windows PowerShell 5.1. Results below are for version 0.3.0:

| Tool | Scope | Result |
|---|---|---|
| **Bandit** (SAST) | `src/` (all severities; 3 annotated `#nosec`: importing `subprocess`, relaunching the tool's own executable, and comparing against `0.0.0.0` when reading the listener table) | **0 issues** |
| **Ruff** (Lint + Security `S` + Bugbear `B` + Upgrade `UP`) | `src/` and `tests/` | **All checks passed** |
| **Mypy** (Static Typing) | `src/` (13 source files) | **0 errors** |
| **Pytest** (Unit + Real Windows Integration) | Config trust and NTFS ACL check, URL secret / Host / Origin gates, encoded-path forwarding, 401 handling, log hygiene and secret redaction, instance proof, single-instance guard, bind-first start-up and port-state handling, secret rotation and its refusal, CLI behaviour, DPAPI, Win32 `GetExtendedTcpTable`, SSE proxy | **191 collected: 190 passed, 1 skipped when not elevated** |
| **pip-audit** (Dependency CVEs) | Installed dependency tree | **0 known vulnerabilities** at the time of writing |

Not covered by automated tests: the interactive Microsoft sign-in paths in `auth.py` (browser, WAM broker, device code). The HKCU registry writes and the PowerShell installer scripts are not covered by the unit tests; the CI job `package-setup-e2e` runs them from a built package on a hosted runner (install without sign-in, a second install, uninstall; see [EDGE_CASES.md](EDGE_CASES.md), section 1.9). The sign-in paths need a manual pass before roll-out, and so does everything that depends on a real Entra tenant, a real Azure AI Gateway and a real multi-session Remote Desktop host: none of those were used in testing.
