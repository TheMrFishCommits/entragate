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
    Setup->>CLI: Run `entragate.exe config-path` (exit 0 = config found, 3 = none)
    Setup->>Setup: Copy the bundled config only if none is found and the user has none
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
    Setup->>CLI: Run `entragate.exe start`
    CLI->>BG: Launch `entragate-bg.exe serve` (hidden, no console)
    BG->>DPAPI: Load or create Alice's private URL secret (url_secret.bin)
    BG->>BG: Bind 127.0.0.1:<Alice's port> first (SO_EXCLUSIVEADDRUSE)
    BG->>Reg: Set HKCU\Environment\ENTRAGATE_URL = http://127.0.0.1:<port>/<secret>\n+ broadcast WM_SETTINGCHANGE
    CLI->>BG: Instance proof: nonce -> HMAC(secret, port + nonce)  (secret is not sent)
    CLI-->>Setup: Started (exit 0), or "did not start within 30 seconds" (exit 1)
    Setup->>CLI: Run `entragate.exe status`
    CLI-->>User: Show Proxy Running (YES), address, and Signed-in Account
```

If `entragate start` fails, Setup still prints the status, then exits with code 1 and a pointer to `%LOCALAPPDATA%\entragate\proxy.log`. Setup never overwrites a config file the user already has, and it edits the user `PATH` through the raw registry value so `%VAR%` entries are kept. An existing entry written with surrounding quotes, `%VAR%` references or a trailing backslash counts as the same entry (no duplicate on install, removed on uninstall); other entries are written back unchanged. `Uninstall.cmd` removes only the entry Setup added. Both scripts stop leftover processes by install-folder path and never by a PID taken from `runtime.json`; `Uninstall.cmd` calls `stop`, `uninstall-autostart`, `logout` and `clear-env`.

---

## 2. Normal AI Harness Request & Live SSE Streaming Flow

When Alice uses **any** AI harness (Claude Code, Codex, Cline, Roo Code, OpenCode, Aider, etc.), the harness only knows about its own normal API key and points its base URL at Alice's local proxy URL, which includes her private URL secret:

```mermaid
sequenceDiagram
    participant Harness as Alice's AI Harness (PID 18420)
    participant Proxy as Alice's Proxy (127.0.0.1:43821)
    participant Kernel as Windows Kernel (iphlpapi + advapi32)
    participant Auth as EntraTokenProvider (MSAL + DPAPI)
    participant APIM as Azure AI Gateway (AI Gateway resource / APIM)

    Harness->>Proxy: POST /<Alice-secret>/openai/v1/chat/completions\nAuthorization: Bearer <APIM-API-Key>\n{"stream": true, ...}

    Note over Proxy,Kernel: Step 1a — Gate 1: peer-SID check (cached per live TCP socket)
    Proxy->>Kernel: GetExtendedTcpTable(AF_INET, OWNER_PID_CONNECTIONS)
    Kernel-->>Proxy: Client socket 127.0.0.1:54321 -> :43821 owned by PID 18420
    Proxy->>Kernel: OpenProcess(18420) -> OpenProcessToken -> TokenUser SID
    Kernel-->>Proxy: SID == S-1-5-21-...-1001 (Matches Alice!)

    Note over Proxy: Step 1b — Gates 2-4: Host is 127.0.0.1:43821, no web Origin,\nfirst path segment equals Alice's URL secret (constant-time)
    Proxy->>Proxy: Strip the secret -> local path /openai/v1/chat/completions\n(raw, still percent-encoded; '.'/'..' segments rejected;\n/_proxy and /_entragate are handled locally, never forwarded)

    Note over Proxy: Step 2 — Fail-fast API key check (before triggering any login)
    Proxy->>Proxy: Extract key "<APIM-API-Key>" from Authorization header

    Note over Proxy,Auth: Step 3 — Acquire Alice's Entra ID JWT (singleflight lock)
    Proxy->>Auth: get_access_token()
    Auth-->>Proxy: Valid Entra ID JWT (silent cache or refresh token)

    Note over Proxy: Step 4 — Rewrite headers & resolve route (URL secret is not forwarded)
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

### Refusals before a token is fetched

Besides the four gates, two checks run before any token is fetched or anything is sent upstream:

- **WebSocket:** a request with `Upgrade: websocket` is answered `501 websocket_not_supported`. The proxy relays plain HTTP, including streaming responses (SSE), not WebSocket.
- **Body size:** a request whose declared `Content-Length` is over `server.max_request_body_mb` (default 512 MiB; 0 = no limit) is answered `413 request_too_large` without reading the body. A streamed body with no declared length is forwarded until it passes the limit and is then cut off with the same `413`.

### Browsers and CORS

A request carrying an `Origin` header is refused (`403 origin_not_allowed`) when the origin is a web page (`http`, `https`, `null`) or a browser extension (`chrome-extension`, `moz-extension`, `safari-web-extension`, `ms-browser-extension`, `extension`), unless that exact origin is in `server.allowed_origins`. Other non-web schemes such as `vscode-webview://` pass this gate but still need the URL secret. For a request whose `Origin` passed all four gates, a CORS pre-flight (`OPTIONS` with `Access-Control-Request-Method`) is answered locally with `204` and never forwarded; the response carries `Access-Control-Allow-Origin` set to that origin (never `*`) and `Vary: Origin`, and replaces any CORS headers from the upstream. Callers without an `Origin` header, and refused origins, get no CORS headers.

### When the upstream fails

- **Before any response headers were sent** (for example the gateway cannot be reached): the harness receives a `502` whose message names only the exception type. The detail, which can name internal hosts, is written to `proxy.log` only.
- **After response headers were sent** (the stream breaks part-way): a `502` body would corrupt the stream, so the proxy aborts the connection. The harness sees a truncated or failed response, never a clean end.
- **Upstream `401` about the bearer token:** the proxy forces one Entra ID token refresh and replays the request once. Forced refreshes are limited to one per 30 seconds; inside that cooldown the request is still replayed once if a newer token is already available (for example fetched by a parallel request). A `401` that is about the API key is returned unchanged.

---

## 3. Cross-User Isolation Flow (How Another Terminal Server User Is Blocked)

Suppose Bob is logged into the **same Windows Terminal Server** in Session 3 and discovers (or port-scans) Alice's proxy port `127.0.0.1:43821`. Bob does not have Alice's URL secret, and his connection does not belong to Alice's Windows account. Here is what happens when Bob's harness tries to connect:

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

The peer-SID check runs first because it is cheap, but it is **not** what the design relies on: the TCP table reports the process that created a socket, and process IDs are reused. A request that somehow got past it would still be rejected with `403 url_secret_required`, because Bob does not hold Alice's 256-bit URL secret. Requests from web pages and browser extensions are rejected separately (`403 invalid_host` / `403 origin_not_allowed`).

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
    CachedValid --> SilentRefresh: JWT near expiry (<5m skew)\nor upstream 401 about the bearer token\n(max one forced refresh per 30 s; inside the cooldown\nreplay once if a newer token already exists)

    SilentRefresh --> CachedValid: Refresh token succeeds\n(Save updated DPAPI cache; retry 401 once)
    SilentRefresh --> AcquiringInteractive: Refresh token expired / MFA revoked\n(auto_interactive_login=true)
    SilentRefresh --> AuthError401: Refresh failed & auto_interactive_login=false

    AuthError401 --> AcquiringInteractive: User runs `Sign-In.cmd` or next request retries
    CachedValid --> Unauthenticated: User runs `logout` / `Uninstall.cmd`
```

---

## 6. Per-User Port Allocation, URL Secret & Environment Discovery

To avoid manual port conflicts across dozens of concurrent Terminal Server users while keeping each user's URL stable across reboots:

```mermaid
flowchart TD
    Start["Proxy starts in User Session"] --> Secret["Load (or create) the private URL secret\n%LOCALAPPDATA%\\entragate\\url_secret.bin (DPAPI)\nserve is the only command that repairs an unreadable file"]
    Secret --> CheckFixed{"config server.port != 0?"}
    CheckFixed -->|"Yes"| First["first choice = configured port"]
    CheckFixed -->|"No (default)"| Pick["first choice = port used last time,\nelse 41000 + (SHA256(SID) % 8152)"]
    First --> Prev["runtime.json names a different port?\nAsk it for an instance proof"]
    Pick --> Prev
    Prev -->|"Proven own proxy"| Exit["Exit: already running"]
    Prev -->|"No proof / same port"| TryBind["Bind 127.0.0.1:first choice\nwith SO_EXCLUSIVEADDRUSE"]
    TryBind -->|"Bound"| Bound["Listening on 127.0.0.1:<actual_port>"]
    TryBind -->|"Cannot bind"| Probe["Probe the holder (up to 3 attempts,\nsecret not sent): free / proven / unproven"]
    Probe -->|"Proven own proxy"| Exit
    Probe -->|"Nothing listening"| R1["reason: unbindable\n(secret kept)"]
    Probe -->|"Another of my own programs"| R2["reason: own-process\n(secret kept)"]
    Probe -->|"Other user, or cannot be identified"| R3["reason: foreign\nREPLACE the URL secret"]
    R1 --> Fixed{"Fixed port configured?"}
    R2 --> Fixed
    R3 --> Fixed
    Fixed -->|"Yes"| Fail["PortUnavailableError:\nprint the error, exit 1"]
    Fixed -->|"No"| Scan["Bind another port in 41000..49151\nand log a warning that says why"] --> Bound

    Bound --> Remember["Remember the port for next time"]
    Remember --> WriteRT["Atomic write %LOCALAPPDATA%\\entragate\\runtime.json\n(url incl. secret, port, pid, user_sid, routes)"]
    WriteRT --> PublishEnv{"publish_hkcu_env = true?"}
    PublishEnv -->|"Yes"| HKCU["Write HKCU\\Environment\\ENTRAGATE_URL\n(+ any configured env_exports)\nBroadcast WM_SETTINGCHANGE"]
    PublishEnv -->|"No"| Ready["Ready for harness traffic"]
    HKCU --> Ready
```

The proxy binds first and investigates only if the bind fails, so there is no gap between "checked that the port is free" and "took it" in which a second copy could start. If the configured fixed port cannot be used, startup fails with an error (`entragate serve` exits with code 1) instead of moving. In the "foreign" case the URL secret is replaced even then, because the process holding the port may have received requests meant for EntraGate.

### How Harnesses Find the Right Port Automatically
1. **New terminals / VS Code / GUI apps:** Automatically inherit `ENTRAGATE_URL` (and any optional `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` configured in `[server.env_exports]`) from `HKCU\Environment`.
2. **Static GUI settings (e.g., Cline / Roo Code):** The port and the URL secret are both stable across logins, so Alice pastes her URL (`http://127.0.0.1:<her-port>/<her-secret>`, shown by `entragate env`) once. The secret changes only if she runs `entragate rotate-secret` or if the proxy found her usual port held by a process not proven to be hers (the "foreign" case above); in that case the port changes too. If the port is merely unbindable or held by another of her own programs, only the port changes and the secret is kept, but the saved URL still needs the new port from `entragate env`.
3. **Already-open PowerShell sessions:** Users can dot-source `scripts\use-proxy.ps1` or run `entragate env --shell powershell | Invoke-Expression`.

`entragate status` deliberately does not print the URL (its `--json` output has no `url` field either); `entragate env` is the one command that prints it, and `Status.cmd` runs both.

---

## 7. Recognising Your Own Proxy, Rotating the Secret, and Keeping It Out of Logs

### Three port states

The CLI and a second `serve` never send the URL secret to "whatever is listening". They send a random nonce to `/_entragate/proof` and check the answer, `HMAC-SHA256(url_secret, port + nonce)`. Only a process that holds the secret can answer, and an answer relayed from a proxy on another port does not verify. The answer also carries a one-time challenge, used by the control commands described below. A port is always in exactly one of these states:

| State | Meaning |
|---|---|
| Free | Nothing is listening. |
| Proven own instance | The listener answered with a valid proof: it is this user's running proxy. |
| Occupied, unproven | Something is listening but gave no valid proof. It may be another user's process, a program of the user's own, or the user's own proxy that is hung or still starting. |

"No proof" is never treated as "nothing there". What a caller does with an unproven port depends on the command, as the start-up flow above (bind first, then investigate) and the rotation flow below show.

### `entragate rotate-secret` fails closed

```mermaid
flowchart TD
    R["entragate rotate-secret"] --> Survey["Check the port in runtime.json and the usual port\n(instance proof, up to 3 attempts each)"]
    Survey --> Live{"Proven own proxy found?"}
    Live -->|"Yes"| Ask["Ask that proxy to rotate\n(proof repeated first; authorised with a MAC over action + port + challenge;\nthe URL secret is not sent)"]
    Ask -->|"Confirmed"| Done["Rotated: the running proxy accepts only the new URL"]
    Ask -->|"Not confirmed"| Unsure["Exit 1: not certain which URL it accepts.\nRun entragate restart, then retry"]
    Live -->|"No"| Unproven{"A port is occupied but unproven,\nand not known to belong to another user?"}
    Unproven -->|"No"| Replace["Replace the stored secret.\nThe new URL is used the next time the proxy starts"]
    Unproven -->|"Yes, no --force"| Refuse["Exit 1: the secret was NOT changed.\nStop that process (or run entragate stop) and retry"]
    Unproven -->|"Yes, with --force"| Replace
```

The refusal exists because a proxy of the user's own that could not answer in time would otherwise keep accepting the old URL while the stored secret changed underneath it. A listener that is known to belong to another Windows user does not block the rotation. If the stored secret file itself cannot be read, nothing can be proven, so the command refuses in the same way unless `--force` is given, and `--force` then replaces the file.

### Control commands: `stop`, `restart`, `rotate-secret`

These commands never put the URL secret in a request. The proxy hands out a one-time challenge together with its instance proof; the command line then proves the action with a MAC:

```mermaid
sequenceDiagram
    participant CLI as entragate stop / rotate-secret
    participant L as Listener on the port

    CLI->>L: GET /_entragate/proof (random nonce)
    L-->>CLI: HMAC(secret, port + nonce) + one-time challenge
    Note over CLI: Proof invalid or no challenge:\nstop here. Nothing else is sent, the secret never leaves the process.
    CLI->>CLI: mac = HMAC-SHA256(secret, action + port + challenge)
    CLI->>L: POST /_entragate/shutdown or /_entragate/rotate-secret (challenge, mac)
    L->>L: Challenge checked (issued by this process, 30 s lifetime, not used before).\nMAC compared in constant time.
    L-->>CLI: 200 (stopping / rotated), or 403 control_proof_required
```

Because the MAC covers the action, the port and a challenge that is consumed on first use, a request captured by anything on the way cannot be replayed or used for the other action. The old `/<secret>/_proxy/rotate-secret` and `/<secret>/_proxy/shutdown` endpoints no longer exist (they answer 404).

`entragate stop` opens a handle to the proxy process **before** asking it to stop. After the listener closes, the proxy gives in-flight responses up to 30 seconds to finish and exits; `stop` waits up to 40 seconds for that process to end and reports failure if it is still there. If the running proxy is an older version than the command line, `stop` and `rotate-secret` print a hint that names both versions.

### Secret file handling

The secret file is created atomically, so two processes starting at once end up with the same secret. If the file exists but cannot be read (damaged, or written under another account), ordinary commands such as `status`, `env` and `start` stop with an error rather than silently replace it; only `serve` repairs it, and logs a warning that the old URL no longer works.

### Log protection

Every log handler replaces the URL secret (current and retired values) with `<url-secret>`, including inside tracebacks. aiohttp rejects some malformed requests before EntraGate's own code runs and would log the raw request line; that record is reduced to one line that names only the error type. `proxy.log` should therefore never contain the secret. Blocked requests are logged without their path, and normal request lines show the path after the secret was removed, without the query string.
