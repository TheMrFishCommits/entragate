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
   - **OS-enforced boundary:** Every incoming loopback TCP socket is verified against the Windows kernel TCP table (`GetExtendedTcpTable` → caller PID → `OpenProcessToken` → Windows SID), so cross-user connections fail closed with `403 Forbidden`.
   - **Native session security:** Interactive Microsoft login / WAM SSO happens naturally inside the user's own desktop session, and MSAL tokens are encrypted at rest with **Windows DPAPI** under that user's own Windows credentials.
   - **Stable & frictionless for users:** Hashing each user's Windows SID into a deterministic port (`41000–49999`) keeps GUI harness URLs stable across logins, `HKCU\Environment` publishes `ENTRAGATE_URL` without admin rights, `truststore` automatically trusts corporate Windows root CAs, and standalone `.exe` packaging + `Setup.cmd` eliminates any Python/pip setup.

---

## How Terminal Server Multi-User Isolation Works

On a Windows Terminal Server, `127.0.0.1` is shared across all logged-in user sessions. This proxy prevents cross-user token leakage with **four layers of OS-enforced isolation**:

1. **Kernel TCP Peer-SID Verification (`win_peer_auth.py`):** On every newly accepted local TCP connection, the proxy calls Win32 `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_CONNECTIONS)` → looks up the connecting socket's owning PID → opens its process token (`OpenProcessToken` + `GetTokenInformation(TokenUser)`) and verifies the caller's **Windows User SID** matches the proxy's own SID.
   - If another user on the Terminal Server tries to connect to your port, `OpenProcess` returns `ACCESS_DENIED` (or a different SID) and the proxy **fails closed with `403 Forbidden`** and closes the connection.
   - Optional `strict_session_id = true` also pins connections to the exact same RDS Session ID.
2. **Exclusive Loopback Binding (`SO_EXCLUSIVEADDRUSE`):** Binds strictly to `127.0.0.1` with `SO_EXCLUSIVEADDRUSE`, preventing another user from shadow-binding/hijacking your port on Windows.
3. **Deterministic Per-User Ports + `HKCU\Environment`:** Each user gets a stable preferred port hashed from their Windows SID (default range `41000–49999`, with automatic collision fallback) and automatically publishes `ENTRAGATE_URL` (plus any configured harness vars) to `HKCU\Environment` (per-user registry, no admin needed).
4. **Windows DPAPI Encrypted Token Cache (`dpapi.py`):** Each user's MSAL refresh/access token cache is encrypted via `CryptProtectData` under their own Windows user credentials in `%LOCALAPPDATA%\entragate\token_cache.bin`.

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

Full **SSE streaming** (`text/event-stream`) is forwarded chunk-by-chunk with zero buffering. If Azure AI Gateway returns `401` due to an expired/revoked JWT, the proxy transparently forces a silent Entra ID token refresh and retries once.

---

## Setup

### Option A: Super-Simple End-User Setup (No Python, No Admin Required)

1. Unzip `dist/entragate-windows-x64.zip`.
2. Double-click **`Setup.cmd`** and sign in to your Microsoft account when your browser opens.
3. Point your AI harness's base URL at `$env:ENTRAGATE_URL` and use your normal Azure AI Gateway API key.

See [docs/USER_SETUP_GUIDE.md](docs/USER_SETUP_GUIDE.md) for the complete end-user & IT admin guide.

### Documentation & Diagrams

- **[User & IT Setup Guide](docs/USER_SETUP_GUIDE.md)** — 2-click end-user install, harness table, and 5-minute IT prep.
- **[Software Architecture Document](docs/ARCHITECTURE.md)** — Terminal Server deployment diagram, component architecture, threat model, ADRs, and scan results.
- **[Flows & How It Works](docs/FLOWS_AND_HOW_IT_WORKS.md)** — Sequence & state diagrams for login, SSE streaming, cross-user 403 blocking, header remapping, and token refresh.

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

# Build standalone Windows EXEs + ready-to-share ZIP bundle
powershell -ExecutionPolicy Bypass -File .\scripts\build-package.ps1
```

### 3. Configure

Copy `config.example.toml` to either:
- **Shared for all Terminal Server users (recommended):** `C:\ProgramData\entragate\config.toml` (contains only public tenant/client/gateway URLs — zero secrets!)
- **Per-user override:** `%LOCALAPPDATA%\entragate\config.toml`

Edit `tenant_id`, `client_id`, `scopes`, and `upstream_base_url`.

### 4. Sign In & Start (Per User, No Admin Needed)

```powershell
# Interactive Microsoft login (opens your browser once, caches refresh token encrypted with DPAPI)
entragate login

# Start the proxy (picks your stable per-user port and sets HKCU env vars)
entragate serve

# Or start automatically on every Windows logon (registers HKCU\...\Run with pythonw.exe):
entragate install-autostart
```

To inspect your current port and sign-in status:

```powershell
entragate status
```

To load your per-user proxy URL into an already-open PowerShell terminal:

```powershell
. .\scripts\use-proxy.ps1
```

---

## Pointing Any Harness at the Proxy

Once running, every user has their own `ENTRAGATE_URL` (e.g. `http://127.0.0.1:43821`). Point your harness's base URL at it and configure your normal Azure AI Gateway API key:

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
| `entragate serve` | Run the per-user proxy on `127.0.0.1:<sid-port>` |
| `entragate login [--force]` | Run Microsoft Entra ID sign-in and store DPAPI-encrypted token cache |
| `entragate logout` | Clear cached accounts and delete DPAPI token cache |
| `entragate status [--json]` | Show Windows SID, RDS Session ID, port, health, and signed-in account |
| `entragate env [--shell powershell\|cmd\|sh]` | Print shell export commands for this user's proxy URL |
| `entragate install-autostart` | Register per-user background startup in `HKCU\...\Run` |
| `entragate uninstall-autostart` | Remove per-user startup entry |
