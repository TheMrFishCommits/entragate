# User & IT Setup Guide — EntraGate (Windows Terminal Server)

This guide covers the **2-click end-user setup** (no admin rights, no Python install required) and the **one-time IT admin preparation**.

---

## For End Users (2 Minutes, No Admin Needed)

### Step 1: Extract & Run `Setup.cmd`
1. Unzip `entragate-windows-x64.zip` to a folder (for example, `Downloads\entragate`).
2. Double-click **`Setup.cmd`**.
3. Your browser will open to the **Microsoft sign-in screen** — sign in with your work Microsoft account (and approve MFA if prompted).
4. Wait for **`Done!`** in the window, then press any key to close it.

That's it! Behind the scenes, `Setup.cmd` automatically:
- Installs your private copy into `%LOCALAPPDATA%\entragate\bin\`
- Encrypts your Microsoft refresh token with Windows DPAPI (only your Windows account can decrypt it)
- Registers silent background startup on Windows logon (`HKCU\...\Run` — no console window popups)
- Assigns your dedicated local port and sets your per-user `ENTRAGATE_URL` environment variable
- Starts your proxy immediately

> [!TIP]
> **Already had a terminal or VS Code open?** Close and reopen it once so it picks up your new `ENTRAGATE_URL` environment variable — or double-click **`Status.cmd`** to copy your URL immediately.

---

### Step 2: Point Your AI Harness at Your Proxy

Use your **normal Azure AI Gateway API key** in your harness's API key setting, and set the harness's base URL to your `ENTRAGATE_URL` (shown by `Status.cmd`):

| AI Harness | Base URL Setting | API Key Setting |
|---|---|---|
| **Codex CLI / OpenAI SDK** | `OPENAI_BASE_URL = "$env:ENTRAGATE_URL/openai/v1"` | `OPENAI_API_KEY = "<your-apim-key>"` |
| **Claude Code / Anthropic SDK** | `ANTHROPIC_BASE_URL = "$env:ENTRAGATE_URL/anthropic"` | `ANTHROPIC_API_KEY = "<your-apim-key>"` |
| **Cline / Roo Code / Continue** | OpenAI Compatible Base URL: `http://127.0.0.1:<your-port>/openai/v1` | API Key: `<your-apim-key>` |
| **OpenCode / Aider** | `OPENAI_BASE_URL = "$env:ENTRAGATE_URL/openai/v1"` | `OPENAI_API_KEY = "<your-apim-key>"` |
| **Azure OpenAI SDK** | `AZURE_OPENAI_ENDPOINT = "$env:ENTRAGATE_URL"` | `AZURE_OPENAI_API_KEY = "<your-apim-key>"` |

*(Exact path suffix like `/openai/v1` or `/anthropic` depends on the model routes configured in your Azure AI Gateway — whether using the dedicated [Azure AI Gateway](https://ai.gateway.azure.com/) resource or Azure API Management.)*

---

### Everyday Helper Shortcuts

After setup, these helper scripts live in `%LOCALAPPDATA%\entragate\bin\` (and in the unzipped folder):

- **`Status.cmd`** — Check if your proxy is running, see your exact `http://127.0.0.1:<port>` URL, and check which Microsoft account is signed in.
- **`Sign-In.cmd`** — Re-authenticate or switch Microsoft accounts if your Conditional Access policy requires fresh MFA.
- **`Uninstall.cmd`** — Stop your proxy, remove logon autostart, sign out & delete your encrypted token cache, and remove `%LOCALAPPDATA%\entragate\`.

---

## For IT / Platform Admins (One-Time 5-Minute Prep)

### 1. Entra ID App Registration
Create a **Public Client** App Registration in Microsoft Entra ID:
- **Authentication → Platform:** Mobile and desktop applications → Redirect URI: `http://localhost`
- **API Permissions:** Add delegated permission for the audience/scope validated by your Azure AI Gateway APIM `validate-azure-ad-token` policy (e.g., `api://<gateway-app-id>/.default` or `api://<gateway-app-id>/ai.invoke`). Grant admin consent if desired so users don't see a consent prompt.

### 2. Provide One Shared `config.toml` (Zero Secrets!)
Fill out `config.example.toml` with your organization's `tenant_id`, `client_id`, `scopes`, and `upstream_base_url` (and optional `[gateway.routes]` and `[server.env_exports]`).

Deploy it in **either** of two zero-friction ways:
- **Option A (Recommended for Terminal Servers / GPO):** Place `config.toml` at `C:\ProgramData\entragate\config.toml` (read-only for users). Every user on the Terminal Server automatically picks it up with zero editing.
- **Option B (Pre-configured ZIP):** Drop your `config.toml` right inside `entragate-windows-x64.zip` alongside `Setup.cmd`. `Setup.cmd` automatically copies it for each user.

> [!NOTE]
> `config.toml` contains **zero secrets** — no client secrets, no user tokens, and no API keys. Every user's Entra ID token is encrypted individually under their own Windows account with DPAPI (`%LOCALAPPDATA%\entragate\token_cache.bin`), and every local TCP connection is verified against the caller's Windows User SID via the Windows kernel TCP table (`GetExtendedTcpTable`).

### 3. Corporate Root CAs & Egress Proxies
- The standalone `.exe` bundles `truststore`, so it **automatically trusts root certificates installed in the Windows Certificate Store** (Zscaler, Netskope, internal enterprise PKIs, etc.) without needing custom PEM bundles.
- Standard `HTTPS_PROXY` / `NO_PROXY` environment variables are respected automatically (`trust_env_proxy = true`).

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Harness gets `401 missing_api_key` | Configure your Azure AI Gateway / APIM API key in the harness's API Key field. |
| Harness gets `401 entra_auth_error` | Double-click **`Sign-In.cmd`** to refresh your Microsoft sign-in. |
| Harness gets `403 peer_sid_mismatch` | You are pointing at **another user's** port on the Terminal Server! Run **`Status.cmd`** to get *your own* `http://127.0.0.1:<port>` URL. |
| Harness can't connect (`Connection refused`) | Run **`Status.cmd`** — if `Proxy Running: NO`, re-run **`Setup.cmd`** or check `%LOCALAPPDATA%\entragate\proxy.log`. |
| New PowerShell doesn't have `$env:ENTRAGATE_URL` | Close and reopen PowerShell after running `Setup.cmd` (Windows only reloads `HKCU\Environment` for newly launched processes). |
