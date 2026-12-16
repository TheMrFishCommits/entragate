# User & IT Setup Guide — EntraGate (Windows Terminal Server)

This guide covers the **2-click end-user setup** (no admin rights, no Python install required) and the **one-time IT admin preparation**.

---

## For End Users (2 Minutes, No Admin Needed)

### Step 1: Extract & Run `Setup.cmd`
1. Unzip `entragate-windows-x64.zip` to a folder (for example, `Downloads\entragate`).
2. Double-click **`Setup.cmd`**.
3. Your browser will open to the **Microsoft sign-in screen** — sign in with your work Microsoft account (and approve MFA if prompted).
4. Wait for **`Done!`** in the window, then press any key to close it. If you see a yellow warning that EntraGate did not start instead, see *If Setup says EntraGate did not start* below.

That's it! Behind the scenes, `Setup.cmd` automatically:
- Installs your private copy into `%LOCALAPPDATA%\entragate\bin\`
- Encrypts your Microsoft refresh token with Windows DPAPI (only your Windows account can decrypt it)
- Registers silent background startup on Windows logon (`HKCU\...\Run` — no console window popups)
- Assigns your dedicated local port, creates your **private URL secret**, and sets your per-user `ENTRAGATE_URL` environment variable (`http://127.0.0.1:<port>/<secret>`)
- Starts your proxy immediately and checks that it answers
- Keeps any config file you already have (it only copies a bundled one if none is found)

> [!TIP]
> **Already had a terminal or VS Code open?** Close and reopen it once so it picks up your new `ENTRAGATE_URL` environment variable — or double-click **`Status.cmd`** to copy your URL immediately.

> [!IMPORTANT]
> **Your `ENTRAGATE_URL` is private.** The long random part after the port is a secret that stops other people on the same server from using your sign-in. Treat it like a password: do not share it or paste it into tickets, chats or screenshots. The log file never contains it, and `entragate status` does not print it; only `entragate env` (and `Status.cmd`) show it. If it may have leaked, replace it (see *Replacing your secret* below).

---

### If Setup says EntraGate did not start

Setup prints a warning and closes with an error instead of `Done!` when your proxy did not start. Nothing is broken permanently:

1. Open `%LOCALAPPDATA%\entragate\proxy.log` (paste that path into File Explorer). The last lines usually say why, for example that a fixed port set in `config.toml` is already in use. (A mistake in `config.toml` itself is reported in the Setup window, not in the log.)
2. Fix the cause (ask IT if it is the config), then run **`Setup.cmd`** again. It is safe to repeat.

### Where is the log?

`%LOCALAPPDATA%\entragate\proxy.log` (older copies are kept next to it). It is designed not to contain your private URL secret, but do not paste a whole log into a public place anyway.

### Replacing your secret

Open a terminal and run:

```powershell
& "$env:LOCALAPPDATA\entragate\bin\entragate.exe" rotate-secret
```

If it prints that the secret was rotated, open a new terminal and update any harness where you pasted the old URL (**`Status.cmd`** shows the new one).

If it prints that something is listening on your EntraGate port **but did not confirm that it is your proxy**, and that the secret was **NOT changed**, it has refused on purpose: your own proxy might still be running and would keep accepting the old URL. Run `entragate stop`, then try again. If you are sure nothing of yours is running, add `--force` to replace the stored secret anyway.

---

### Step 2: Point Your AI Harness at Your Proxy

Use your **normal Azure AI Gateway API key** in your harness's API key setting, and set the harness's base URL to your `ENTRAGATE_URL` (shown by `Status.cmd`):

| AI Harness | Base URL Setting | API Key Setting |
|---|---|---|
| **Codex CLI / OpenAI SDK** | `OPENAI_BASE_URL = "$env:ENTRAGATE_URL/openai/v1"` | `OPENAI_API_KEY = "<your-apim-key>"` |
| **Claude Code / Anthropic SDK** | `ANTHROPIC_BASE_URL = "$env:ENTRAGATE_URL/anthropic"` | `ANTHROPIC_API_KEY = "<your-apim-key>"` |
| **Cline / Roo Code / Continue** | OpenAI Compatible Base URL: your full `ENTRAGATE_URL` from `Status.cmd` followed by `/openai/v1` (`http://127.0.0.1:<port>/<secret>/openai/v1`) | API Key: `<your-apim-key>` |
| **OpenCode / Aider** | `OPENAI_BASE_URL = "$env:ENTRAGATE_URL/openai/v1"` | `OPENAI_API_KEY = "<your-apim-key>"` |
| **Azure OpenAI SDK** | `AZURE_OPENAI_ENDPOINT = "$env:ENTRAGATE_URL"` | `AZURE_OPENAI_API_KEY = "<your-apim-key>"` |

*(Exact path suffix like `/openai/v1` or `/anthropic` depends on the model routes configured in your Azure AI Gateway — whether using the dedicated [Azure AI Gateway](https://ai.gateway.azure.com/) resource or Azure API Management.)*

---

### Everyday Helper Shortcuts

After setup, these helper scripts live in `%LOCALAPPDATA%\entragate\bin\` (and in the unzipped folder):

- **`Status.cmd`** — Check if *your* proxy is running, see your exact private URL (`http://127.0.0.1:<port>/<secret>`) under "Environment variables", and check which Microsoft account is signed in.
- **`Sign-In.cmd`** — Re-authenticate or switch Microsoft accounts if your Conditional Access policy requires fresh MFA.
- **`entragate restart`** (in a terminal) — Restart your proxy, for example after IT changes `config.toml`. `entragate stop` and `entragate start` do what they say. `stop` returns once the proxy has shut down: responses that are still streaming get up to 30 seconds to finish, and `stop` waits up to 40 seconds after the proxy stops accepting requests. Your private URL secret is never sent when you run `stop`, `restart` or `rotate-secret`.
- **`entragate rotate-secret`** (in a terminal) — Replace your private URL secret (see above).
- **`Uninstall.cmd`** — Stop your proxy, remove logon autostart, sign out & delete your encrypted token cache, remove the environment variables and PATH entry Setup added, and remove `%LOCALAPPDATA%\entragate\` with everything in it (including your config and the log). Close terminals that are open in that folder first; if the folder cannot be removed completely, Uninstall says so.

---

## For IT / Platform Admins (One-Time 5-Minute Prep)

### 1. Entra ID App Registration
Create a **Public Client** App Registration in Microsoft Entra ID:
- **Authentication → Platform:** Mobile and desktop applications → Redirect URI: `http://localhost`
- **API Permissions:** Add delegated permission for the audience/scope validated by your Azure AI Gateway APIM `validate-azure-ad-token` policy (e.g., `api://<gateway-app-id>/.default` or `api://<gateway-app-id>/ai.invoke`). Grant admin consent if desired so users don't see a consent prompt.

### 2. Provide One Shared `config.toml` (Zero Secrets!)
Fill out `config.example.toml` with your organization's `tenant_id`, `client_id`, `scopes`, and `upstream_base_url` (and optional `[gateway.routes]` and `[server.env_exports]`).

Deploy it in **either** of two ways:
- **Option A (Recommended for Terminal Servers / GPO):** Place `config.toml` at `C:\ProgramData\entragate\config.toml`. Every user on the Terminal Server picks it up with zero editing.
- **Option B (Pre-configured ZIP):** Drop your `config.toml` right inside `entragate-windows-x64.zip` alongside `Setup.cmd`. `Setup.cmd` copies it for each user (unless an administrator-controlled machine-wide config is already in place).

> [!IMPORTANT]
> **The machine-wide file must be administrator-controlled, and EntraGate checks this.** By default any signed-in user can create folders under `C:\ProgramData`, so a config found there is used only when the file *and* the `entragate` folder are owned by SYSTEM / Administrators and ordinary users cannot write, delete or re-permission them, and the file has only one hard link. Otherwise it is ignored and `entragate status` shows a warning with the reason.
>
> Create it from an **elevated** PowerShell (or deploy as SYSTEM via GPO / Intune):
>
> ```powershell
> New-Item -ItemType Directory -Force "$env:ProgramData\entragate" | Out-Null
> Copy-Item .\config.toml "$env:ProgramData\entragate\config.toml" -Force
> icacls "$env:ProgramData\entragate" /setowner "*S-1-5-32-544" /T
> icacls "$env:ProgramData\entragate" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX"
> ```
>
> Verify as a normal user with `entragate config-path` (prints the file that will be used) and `entragate status`. If the file is still reported as ignored, the message names the account that can still modify it (for example a leftover explicit entry for a personal admin account); remove that entry with `icacls ... /remove`.

> [!NOTE]
> `config.toml` contains **zero secrets** — no client secrets, no user tokens, and no API keys — but it decides where each user's Entra ID token is sent, which is why it has to be tamper-proof and why the gateway URL must be a valid `https://` URL (an invalid value is reported as a configuration error naming the setting). Every user's Entra ID token is encrypted individually under their own Windows account with DPAPI (`%LOCALAPPDATA%\entragate\token_cache.bin`). Each user's proxy only answers requests that carry that user's private URL secret, refuses requests that come from web pages or browser extensions, and additionally checks every local TCP connection against the caller's Windows User SID (`GetExtendedTcpTable`).

### 3. Corporate Root CAs & Egress Proxies
- The standalone `.exe` bundles `truststore`, so it **automatically trusts root certificates installed in the Windows Certificate Store** (Zscaler, Netskope, internal enterprise PKIs, etc.) without needing custom PEM bundles.
- Standard `HTTPS_PROXY` / `NO_PROXY` environment variables are respected automatically (`trust_env_proxy = true`).

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Harness gets `401 missing_api_key` | Configure your Azure AI Gateway / APIM API key in the harness's API Key field. |
| Harness gets `401 entra_auth_error` | Double-click **`Sign-In.cmd`** to refresh your Microsoft sign-in. |
| Harness gets `503 entra_unreachable` | Microsoft Entra ID could not be contacted. Check the network connection (VPN, proxy) and try again. |
| Harness gets `403 peer_sid_mismatch` | You are pointing at **another user's** port on the Terminal Server! Run **`Status.cmd`** to get *your own* URL. |
| Harness gets `403 url_secret_required` | The base URL is missing your private secret or has an old one (for example after `rotate-secret`, or after your port changed). Copy the current URL from **`Status.cmd`**. |
| Harness gets `403 origin_not_allowed` / `403 invalid_host` | The request came from a web page or a browser extension, or used an unexpected host name. Use the `http://127.0.0.1:<port>/...` URL from a desktop tool; a trusted local web app or extension can be allow-listed with its exact origin in `server.allowed_origins` (EntraGate then also answers its CORS pre-flight requests). |
| Harness gets `413 request_too_large` | The request body is larger than `server.max_request_body_mb` (default 512 MiB). Send less data, or ask IT to raise the limit (0 = no limit) in `config.toml`. |
| Harness gets `501 websocket_not_supported` | The tool tried to open a WebSocket connection, which EntraGate does not relay. Configure the tool to use plain HTTP; streaming responses over HTTP are supported. |
| `Status.cmd` warns that a machine-wide config is **ignored** | `C:\ProgramData\entragate\config.toml` is not administrator-controlled. Ask IT to recreate it as described under *For IT / Platform Admins*. |
| Your URL changed by itself | Your usual port was in use when EntraGate started, so it moved to another port; `proxy.log` says why. If the other program was not one of yours, EntraGate also replaced your secret. Either way, get the new URL from **`Status.cmd`** and update harnesses that have the old one saved; tell IT if it keeps happening. |
| Setup ends with a warning that EntraGate did not start | See `%LOCALAPPDATA%\entragate\proxy.log`, fix the cause (for example a fixed `server.port` in `config.toml` that is already taken; a mistake in the config itself is shown in the Setup window), then run **`Setup.cmd`** again. |
| `rotate-secret` says the secret was **NOT changed** | Something is on your EntraGate port and did not confirm it is your proxy. Run `entragate stop` and try again, or use `--force` if you are sure none of your programs is running. |
| `stop` or `rotate-secret` prints that the running proxy is a different version | The proxy that is running is older than the command you ran. End that process in Task Manager (or sign out and in), then run `entragate start`. |
| `stop` says the proxy no longer accepts requests but has not exited | A response was still streaming. Wait a moment and run `entragate status`; see `proxy.log` if it persists. |
| A command says your stored private URL secret cannot be read | The secret file is damaged. Run `entragate rotate-secret` (add `--force` if it refuses), then restart your harnesses. Starting the proxy (`serve`) also repairs it, with a warning in `proxy.log`. |
| Harness can't connect (`Connection refused`) | Run **`Status.cmd`** — if `Proxy Running: NO`, run `entragate start` (or re-run **`Setup.cmd`**) and check `%LOCALAPPDATA%\entragate\proxy.log`. |
| Harness gets `502 upstream_connection_error` | The proxy could not reach the Azure AI Gateway (network, VPN or certificate problem). The message names only the error type; `proxy.log` has the detail. |
| A response stops part-way or the connection is reset | The gateway connection broke while the answer was streaming, and EntraGate aborts the connection on purpose so the tool sees a failure instead of a short answer. Retry; check `proxy.log` if it repeats. |
| New PowerShell doesn't have `$env:ENTRAGATE_URL` | Close and reopen PowerShell after running `Setup.cmd` (Windows only reloads `HKCU\Environment` for newly launched processes). |
