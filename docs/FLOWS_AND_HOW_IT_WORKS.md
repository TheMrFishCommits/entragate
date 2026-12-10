# Operational Flows & How It Works — `entragate`

This document walks step-by-step through every runtime flow in `entragate`, explaining how Windows Terminal Server isolation, Microsoft Entra ID login, universal AI harness header remapping, and SSE streaming work together.

---

## 1. First-Time User Setup & Logon Flow

End users never touch Python, `pip`, or Windows admin tools. Double-clicking **`Setup.cmd`** performs a complete per-user installation under `%LOCALAPPDATA%\entragate\`:

```mermaid
sequenceDiagram
    actor User as Terminal Server User (Alice)
    participant Setup as Setup.cmd / install-user.ps1
    participant CLI as entragate.exe
    participant Browser as User's Default Browser
    participant Entra as Microsoft Entra ID
    participant DPAPI as Windows DPAPI (crypt32)
    participant Reg as HKCU Registry
    participant BG as entragate-bg.exe

    User->>Setup: Double-click Setup.cmd
    Setup->>Setup: Copy EXEs + scripts to %LOCALAPPDATA%\entragate\bin\
    Setup->>CLI: Run `entragate.exe login`
    CLI->>Browser: Open OAuth 2.0 Auth Code + PKCE login (http://localhost:<ephemeral>)
    User->>Browser: Sign in + MFA (or Windows SSO)
    Browser->>Entra: Authenticate user
    Entra-->>Browser: Redirect with auth code
    Browser-->>CLI: Callback to local MSAL listener
    CLI->>Entra: Exchange code + PKCE verifier for JWT + Refresh Token
    Entra-->>CLI: Access Token (JWT) + Refresh Token
    CLI->>DPAPI: CryptProtectData(token_cache, entropy=tenant+client)
    DPAPI-->>CLI: Encrypted bytes (Alice-only)
    CLI->>CLI: Atomic write %LOCALAPPDATA%\entragate\token_cache.bin
    Setup->>CLI: Run `entragate.exe install-autostart`
    CLI->>Reg: Write HKCU\...\Run\EntraGate = "entragate-bg.exe" serve
    Setup->>BG: Launch `entragate-bg.exe serve` (hidden, no console)
    BG->>BG: Bind 127.0.0.1:<SHA256(Alice SID) port> (SO_EXCLUSIVEADDRUSE)
    BG->>Reg: Set HKCU\Environment\ENTRAGATE_URL + broadcast WM_SETTINGCHANGE
    Setup->>CLI: Run `entragate.exe status`
    CLI-->>User: Show Proxy Running (YES), URL, and Signed-in Account
```

---

## 2. Normal AI Harness Request & Live SSE Streaming Flow

When Alice uses **any** AI harness (Claude Code, Codex, Cline, Roo Code, OpenCode, Aider, etc.), the harness only knows about its own normal API key and points its base URL at Alice's local proxy URL:

```mermaid
sequenceDiagram
    participant Harness as Alice's AI Harness (PID 18420)
    participant Proxy as Alice's Proxy (127.0.0.1:43821)
    participant Kernel as Windows Kernel (iphlpapi + advapi32)
    participant Auth as EntraTokenProvider (MSAL + DPAPI)
    participant APIM as Azure AI Gateway (AI Gateway resource / APIM)

    Harness->>Proxy: POST /openai/v1/chat/completions\nAuthorization: Bearer <APIM-API-Key>\n{"stream": true, ...}

    Note over Proxy,Kernel: Step 1 — Kernel Peer-SID Gate (cached per live TCP socket)
    Proxy->>Kernel: GetExtendedTcpTable(AF_INET, OWNER_PID_CONNECTIONS)
    Kernel-->>Proxy: Client socket 127.0.0.1:54321 -> :43821 owned by PID 18420
    Proxy->>Kernel: OpenProcess(18420) -> OpenProcessToken -> TokenUser SID
    Kernel-->>Proxy: SID == S-1-5-21-...-1001 (Matches Alice!)

    Note over Proxy: Step 2 — Fail-fast API key check (before triggering any login)
    Proxy->>Proxy: Extract key "<APIM-API-Key>" from Authorization header

    Note over Proxy,Auth: Step 3 — Acquire Alice's Entra ID JWT (singleflight lock)
    Proxy->>Auth: get_access_token()
    Auth-->>Proxy: Valid Entra ID JWT (silent cache or refresh token)

    Note over Proxy: Step 4 — Rewrite headers & resolve route
    Proxy->>APIM: POST https://corp-apim.azure-api.net/openai/v1/chat/completions\nAuthorization: Bearer <Alice-Entra-JWT>\nOcp-Apim-Subscription-Key: <APIM-API-Key>\napi-key: <APIM-API-Key>

    Note over Proxy,APIM: Step 5 — Zero-buffer SSE streaming back to harness
    APIM-->>Proxy: HTTP 200 text/event-stream
    loop Each SSE Token Chunk
        APIM-->>Proxy: data: {"choices":[{"delta":{"content":"Hello"}}]}
        Proxy-->>Harness: Immediate chunk flush (no buffering)
    end
    APIM-->>Proxy: data: [DONE]
    Proxy-->>Harness: data: [DONE] + EOF
```

---

## 3. Cross-User Isolation Flow (How Another Terminal Server User Is Blocked)

Suppose Bob is logged into the **same Windows Terminal Server** in Session 3 and discovers (or port-scans) Alice's proxy port `127.0.0.1:43821`. Here is what happens when Bob's harness tries to connect:

```mermaid
sequenceDiagram
    participant BobApp as Bob's Process (Session 3, PID 22910)
    participant Proxy as Alice's Proxy (Session 2, 127.0.0.1:43821)
    participant Kernel as Windows Kernel
    participant Auth as Alice's EntraTokenProvider
    participant APIM as Azure AI Gateway

    BobApp->>Proxy: POST /openai/v1/chat/completions\nAuthorization: Bearer <any-key>
    Proxy->>Kernel: GetExtendedTcpTable() for peer 127.0.0.1:59001 -> :43821
    Kernel-->>Proxy: Owning PID = 22910

    Proxy->>Kernel: OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, PID 22910)
    alt Standard User (Normal Terminal Server User)
        Kernel-->>Proxy: NULL (WinError 5: ERROR_ACCESS_DENIED)
        Note over Proxy: Fail-closed: cannot verify token -> DENY
    else Elevated / Admin User (Alice is Admin)
        Kernel-->>Proxy: Process Handle -> OpenProcessToken -> SID ...-1002 (Bob)
        Note over Proxy: SID ...-1002 != Alice's SID ...-1001 -> DENY
    end

    Proxy->>Proxy: Log WARNING audit event (peer IP/port/PID/reason)
    Proxy-->>BobApp: HTTP 403 Forbidden {"error": {"type": "peer_sid_mismatch"}}\nConnection: close

    Note over Auth,APIM: Alice's token cache & Azure AI Gateway are NEVER contacted
```

---

## 4. Universal Harness Header Remapping

Different AI harnesses place API keys in different HTTP headers (or even query parameters). `headers.py` normalizes **all** of them into the dual-credential format expected by Azure AI Gateway:

```mermaid
flowchart LR
    subgraph Incoming["Any AI Harness Request"]
        H1["OpenAI / Codex / Cline / Roo / Aider\nAuthorization: Bearer <KEY>"]
        H2["Claude Code / Anthropic SDK\nx-api-key: <KEY>"]
        H3["Azure OpenAI SDK\napi-key: <KEY>"]
        H4["Native APIM Client\nOcp-Apim-Subscription-Key: <KEY>"]
        H5["Gemini / Google SDK\nx-goog-api-key: <KEY> or ?key=<KEY>"]
    end

    subgraph Remap["headers.py Pipeline"]
        E["1. Priority Extraction\nStrip 'Bearer ' / 'ApiKey ' prefix;\nstrip ?key= from query string"]
        S["2. Header Hygiene\nDrop Host, hop-by-hop headers,\nand all incoming auth/key headers"]
        I["3. Dual-Auth Injection\nSet Entra JWT + remapped API key\n+ longest-prefix route resolution"]
        E --> S --> I
    end

    subgraph Outgoing["Azure AI Gateway (APIM) Request"]
        O1["Authorization: Bearer <User Entra ID JWT>\nOcp-Apim-Subscription-Key: <KEY>\napi-key: <KEY>\n(+ all non-auth harness headers preserved)"]
    end

    H1 --> E
    H2 --> E
    H3 --> E
    H4 --> E
    H5 --> E
    I --> O1
```

---

## 5. Token Lifecycle, Singleflight Locking & 401 Auto-Refresh

`EntraTokenProvider` guarantees tokens refresh smoothly in long-running Terminal Server sessions without spawning duplicate browser windows when a harness sends concurrent tool/completion calls:

```mermaid
stateDiagram-v2
    [*] --> Unauthenticated: Fresh user / after logout

    Unauthenticated --> AcquiringInteractive: First request (auto_interactive_login=true)\nor `entragate login`
    note right of AcquiringInteractive
        Singleflight threading.Lock held:
        concurrent harness requests wait
        instead of opening extra browsers
    end note

    AcquiringInteractive --> CachedValid: Browser PKCE / WAM / Device Code succeeds\n(Encrypted via DPAPI to token_cache.bin)
    AcquiringInteractive --> AuthError401: Login canceled or timed out

    CachedValid --> CachedValid: Request arrives & JWT valid\n(MSAL silent cache hit)
    CachedValid --> SilentRefresh: JWT near expiry (<5m skew)\nor Upstream returned HTTP 401

    SilentRefresh --> CachedValid: Refresh token succeeds\n(Save updated DPAPI cache; retry 401 once)
    SilentRefresh --> AcquiringInteractive: Refresh token expired / MFA revoked\n(auto_interactive_login=true)
    SilentRefresh --> AuthError401: Refresh failed & auto_interactive_login=false

    AuthError401 --> AcquiringInteractive: User runs `Sign-In.cmd` or next request retries
    CachedValid --> Unauthenticated: User runs `logout` / `Uninstall.cmd`
```

---

## 6. Deterministic Per-User Port Allocation & Environment Discovery

To avoid manual port conflicts across dozens of concurrent Terminal Server users while keeping each user's URL stable across reboots:

```mermaid
flowchart TD
    Start["Proxy starts in User Session"] --> GetSID["Query current Windows User SID\n(OpenProcessToken -> TokenUser)"]
    GetSID --> CheckFixed{"config server.port != 0?"}
    CheckFixed -->|"Yes"| BindFixed["Bind 127.0.0.1:<port>\nwith SO_EXCLUSIVEADDRUSE"]
    CheckFixed -->|"No (default)"| HashSID["preferred = 41000 + (SHA256(SID) % 9000)"]
    HashSID --> TryBind["Try bind 127.0.0.1:preferred\nwith SO_EXCLUSIVEADDRUSE"]
    TryBind -->|"Port free"| Bound["Listening on 127.0.0.1:<actual_port>"]
    TryBind -->|"Port busy"| Scan["Scan next port in 41000..49999\n(fallback to OS ephemeral port)"] --> Bound
    BindFixed --> Bound

    Bound --> WriteRT["Atomic write %LOCALAPPDATA%\\entragate\\runtime.json\n(url, port, pid, user_sid, routes)"]
    WriteRT --> PublishEnv{"publish_hkcu_env = true?"}
    PublishEnv -->|"Yes"| HKCU["Write HKCU\\Environment\\ENTRAGATE_URL\n(+ any configured env_exports)\nBroadcast WM_SETTINGCHANGE"]
    PublishEnv -->|"No"| Ready["Ready for harness traffic"]
    HKCU --> Ready
```

### How Harnesses Find the Right Port Automatically
1. **New terminals / VS Code / GUI apps:** Automatically inherit `ENTRAGATE_URL` (and any optional `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` configured in `[server.env_exports]`) from `HKCU\Environment`.
2. **Static GUI settings (e.g., Cline / Roo Code):** Because the port is deterministically hashed from the user's Windows SID, Alice gets the exact same port (`http://127.0.0.1:<her-port>`) every time she logs in.
3. **Already-open PowerShell sessions:** Users can dot-source `scripts\use-proxy.ps1` or run `entragate env --shell powershell | Invoke-Expression`.
