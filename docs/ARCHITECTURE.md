# Software Architecture Document — `entragate` (Windows Terminal Server Edition)

**Version:** 0.1.0  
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
1. **True Per-User Isolation on Shared Windows Hosts:** Guarantee at the OS kernel level that User B can never obtain or ride User A's Entra ID token.
2. **Universal AI Harness Compatibility:** Work unmodified with any harness (Claude Code, Codex, Cline, Roo Code, OpenCode, Aider, Cursor, OpenAI/Anthropic/Azure/Gemini SDKs) by transparently remapping whichever API key header the harness sends alongside the user's Entra ID JWT.
3. **Zero-Admin User Experience:** No Windows Service installation, no admin privileges, no Python install required for end users (shipped as standalone Windows `.exe` binaries + one-click `Setup.cmd`).
4. **Enterprise Ready:** Automatic Windows Certificate Store trust (`truststore`), corporate `HTTPS_PROXY` support, DPAPI-encrypted per-user token storage, and zero secret logging.

---

## 2. Multi-User Terminal Server Deployment Architecture

Each logged-in Terminal Server user runs an isolated copy of `entragate` inside their own Windows session on a deterministic, exclusively bound loopback port. Every incoming TCP connection is verified against the Windows kernel TCP table before any request or token operation occurs.

```mermaid
flowchart TB
    subgraph TS["Windows Terminal Server (RDSH / AVD Multi-Session)"]
        subgraph SessionA["User Session A (Alice - SID ...-1001)"]
            HarnessA1["Claude Code / Cline / Codex"]
            ProxyA["Alice's entragate.exe\n127.0.0.1:43821 (SO_EXCLUSIVEADDRUSE)"]
            CacheA["DPAPI Token Cache\n%LOCALAPPDATA% (Alice-only key)"]
            EnvA["HKCU\\Environment\nENTRAGATE_URL=:43821"]
            HarnessA1 -->|"HTTP + API Key"| ProxyA
            ProxyA <-->|"CryptProtect/Unprotect"| CacheA
            ProxyA -.->|"Publishes URL"| EnvA
        end

        subgraph SessionB["User Session B (Bob - SID ...-1002)"]
            HarnessB1["OpenCode / Aider / Python SDK"]
            ProxyB["Bob's entragate.exe\n127.0.0.1:47109 (SO_EXCLUSIVEADDRUSE)"]
            CacheB["DPAPI Token Cache\n%LOCALAPPDATA% (Bob-only key)"]
            EnvB["HKCU\\Environment\nENTRAGATE_URL=:47109"]
            HarnessB1 -->|"HTTP + API Key"| ProxyB
            ProxyB <-->|"CryptProtect/Unprotect"| CacheB
            ProxyB -.->|"Publishes URL"| EnvB
        end

        Kernel["Windows Kernel TCP Table & Token Store\nGetExtendedTcpTable + OpenProcessToken"]
        Config["Shared Read-Only config.toml\nC:\\ProgramData\\entragate\\ (Zero Secrets)"]

        ProxyA <-->|"Verify Caller PID -> SID == Alice"| Kernel
        ProxyB <-->|"Verify Caller PID -> SID == Bob"| Kernel
        Config -.-> ProxyA
        Config -.-> ProxyB

        HarnessB1 -.->|"Cross-User Attempt to :43821\nBLOCKED: 403 peer_sid_mismatch"| ProxyA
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

The codebase is organized into small, single-responsibility Python modules under `src/entragate/` with only **three** runtime third-party dependencies (`aiohttp`, `msal`, `truststore`) and pure `ctypes` Win32 bindings (zero C compiler or `pywin32` dependency).

```mermaid
flowchart LR
    CLI["cli.py\nserve / login / logout /\nstatus / env / autostart"]
    CFG["config.py\nTOML loader, schema validation,\nhost=127.0.0.1 enforcement"]
    ENV["win_env.py\nSID->Port hashing, runtime.json,\nHKCU env & Run autostart"]
    PROXY["proxy.py\naiohttp streaming reverse proxy,\nSO_EXCLUSIVEADDRUSE, 401 retry"]
    PEER["win_peer_auth.py\nGetExtendedTcpTable -> PID ->\nOpenProcessToken -> SID check"]
    HDR["headers.py\nHarness key extraction,\nAPIM/JWT remapping, routing"]
    AUTH["auth.py\nMSAL PublicClientApplication,\nsingleflight lock, silent refresh"]
    DPAPI["dpapi.py\nWin32 CryptProtectData /\nCryptUnprotectData (ctypes)"]

    CLI --> CFG
    CLI --> ENV
    CLI --> AUTH
    CLI --> PEER
    CLI --> PROXY

    PROXY --> PEER
    PROXY --> HDR
    PROXY --> AUTH
    PROXY --> ENV
    AUTH --> DPAPI
```

### Module Responsibilities

| Module | Purpose | Key Security / Engineering Properties |
|---|---|---|
| [`win_peer_auth.py`](../src/entragate/win_peer_auth.py) | Kernel TCP peer-to-SID verification | Fail-closed; checks `127.0.0.1`, active TCP states (`ESTAB`, `FIN_WAIT1/2`, `CLOSE_WAIT`), exact `TokenUser` SID match, optional `strict_session_id`, zero handle leaks (`CloseHandle` / `LocalFree` in `finally`). |
| [`proxy.py`](../src/entragate/proxy.py) | Async streaming HTTP reverse proxy | `SO_EXCLUSIVEADDRUSE` loopback socket; per-transport `WeakKeyDictionary` peer-auth cache; `auto_decompress=False` to preserve compression/SSE verbatim; hybrid body buffering (≤16 MiB for clean `Content-Length` & single 401 JWT retry) + streaming for larger/chunked uploads. |
| [`auth.py`](../src/entragate/auth.py) | Microsoft Entra ID token manager | Lazy MSAL initialization (offline-safe startup & `status`); `threading.Lock` singleflight prevents parallel browser popups; supports browser PKCE, Windows WAM broker, and Device Code fallback. |
| [`dpapi.py`](../src/entragate/dpapi.py) | Per-user OS encryption | Direct `crypt32.dll` `CryptProtectData`/`CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN` and tenant+client entropy; atomic `.tmp` replace writes. |
| [`headers.py`](../src/entragate/headers.py) | Universal harness credential remapper | Extracts API key from `Ocp-Apim-Subscription-Key`, `api-key`, `x-api-key`, `x-goog-api-key`, `Authorization`, or query params; strips hop-by-hop + conflicting auth headers; longest segment-boundary route matching. |
| [`win_env.py`](../src/entragate/win_env.py) | Per-user port & Windows integration | `SHA-256(SID)` deterministic port in `41000–49999`; writes `HKCU\Environment` + broadcasts `WM_SETTINGCHANGE`; registers silent `HKCU\...\Run` autostart (`entragate-bg.exe` when frozen). |
| [`config.py`](../src/entragate/config.py) | Config discovery & validation | Precedence: `--config` → `ENTRAGATE_CONFIG` → `%LOCALAPPDATA%` → `C:\ProgramData` → `<exe-dir>` → `./config.toml`. Hard-rejects any `server.host != "127.0.0.1"`. |
| [`cli.py`](../src/entragate/cli.py) | User & automation CLI | `serve`, `login`, `logout`, `status`, `env`, `install-autostart`, `uninstall-autostart`; health probe restricted strictly to `http.client.HTTPConnection("127.0.0.1", port)`. |

---

## 4. Trust Boundaries & Threat Model

| Threat | Attack Vector | Mitigation Implemented |
|---|---|---|
| **Cross-user token theft on Terminal Server** | User B port-scans `127.0.0.1` and sends LLM requests to User A's proxy port | `WindowsPeerVerifier` inspects `GetExtendedTcpTable` → caller PID → `OpenProcessToken(TokenUser)`. Cross-user `OpenProcess` returns `ERROR_ACCESS_DENIED` (or mismatched SID for admins) → **403 Forbidden**, connection forcibly closed, token provider never invoked. |
| **Loopback port hijacking** | User B shadow-binds User A's port using `SO_REUSEADDR` | Socket created with `SO_EXCLUSIVEADDRUSE = 1` on Windows (`bind_exclusive_loopback_socket`), verified by automated test. |
| **Remote network exposure** | Misconfiguration binds `0.0.0.0` | `config.py` and `proxy.py` both refuse any `host != "127.0.0.1"`. |
| **Token cache theft on disk** | Another user or backup reader reads `token_cache.bin` | Cache is stored inside `%LOCALAPPDATA%\entragate\` AND encrypted with Windows DPAPI (`CryptProtectData`) under the user's Windows credentials + `(tenant_id, client_id)` entropy. |
| **Secret leakage in logs / health endpoints** | JWTs or API keys printed to log files or `/_proxy/health` | Logs record only method, path, HTTP status, latency, peer PID, and API key *header name* (never values). `/_proxy/health` is also peer-SID gated and omits tokens. |
| **Login popup storm** | Harness fires 10 parallel requests when token is missing | `EntraTokenProvider._lock` enforces singleflight: first request runs login; the other 9 wait and immediately reuse the newly cached JWT. |
| **Local health-check SSRF / scheme abuse** | Tampered `runtime.json` supplies `file://` URL | `cli.py` uses `http.client.HTTPConnection("127.0.0.1", port)` strictly — `urllib.request.urlopen` is never used. |
| **Enterprise SSL inspection breakage** | Corporate proxy (Zscaler/Netskope) re-signs TLS | Bundles `truststore` to natively trust Windows Certificate Store roots, plus optional `ssl_ca_bundle` and `trust_env_proxy = true`. |

---

## 5. Key Architecture Decisions (ADRs)

1. **Per-User Process + Kernel TCP Peer-SID Check (vs. SYSTEM Windows Service):**
   - Chosen to satisfy **zero-admin deployment** on locked-down Terminal Servers while keeping the exact same kernel-enforced SID isolation guarantee. Interactive Microsoft browser login and DPAPI decryption naturally run inside the user's own Windows session without cross-session IPC complexity.
2. **Deterministic SID-Hashed Port + `HKCU\Environment`:**
   - Hashing the user's SID into `41000–49999` gives each user a stable port across logins (preventing GUI harnesses like Cline/Roo Code from needing re-configuration on every reboot), while automatic linear fallback handles rare collisions cleanly.
3. **`auto_decompress=False` on Upstream `aiohttp.ClientSession`:**
   - Prevents double-decompression bugs and preserves upstream `Content-Encoding` / `Content-Length` headers and raw SSE frames with minimal CPU overhead.
4. **Pure `ctypes` Win32 Bindings (Zero `pywin32`):**
   - Eliminates heavy native `pywin32` binary/COM packaging issues in PyInstaller single-file builds while directly exposing `iphlpapi.dll`, `advapi32.dll`, `kernel32.dll`, and `crypt32.dll`.
5. **Dual PyInstaller Binaries (`entragate.exe` + `entragate-bg.exe`):**
   - Provides a normal console CLI (`entragate.exe`) for interactive `login`/`status`/`env`, alongside a Windows GUI-subsystem (`--noconsole`) executable (`entragate-bg.exe`) registered in `HKCU\...\Run` so background logon startup never flashes a black terminal window.

---

## 6. Code Quality & Security Scan Summary

All automated scanners and tests were executed against `entragate`:

| Tool | Scope | Result |
|---|---|---|
| **Bandit** (SAST) | `src/` (1,940 LOC, all severities Low/Med/High, 0 `#nosec`) | **0 issues** (0 High, 0 Medium, 0 Low) |
| **Ruff** (Lint + Security `S` + Bugbear `B` + Upgrade `UP`) | `src/` and `tests/` | **All checks passed (0 issues)** |
| **Mypy** (Static Typing) | `src/` (10 modules) | **0 errors** |
| **pip-audit** (Dependency CVEs) | Full `.venv` dependency tree | **0 known vulnerabilities** |
| **Pytest** (Unit + Real Windows Integration) | DPAPI, Win32 `GetExtendedTcpTable`, SSE proxy, 401 retry, 403 cross-user block | **25/25 passed (0 warnings)** |
