# Security Controls

This document lists the security controls built into two designs for giving AI coding
harnesses on a shared Windows server (Remote Desktop Session Host / Terminal Server) a
Microsoft Entra ID token for Azure AI Gateway:

- **Part 1 — EntraGate** (this repository): one unprivileged proxy per user.
- **Part 2 — azure-ai-gatekeeper** (the alternative design): one LocalSystem service for the
  whole machine, plus a small agent in each user's session.

For every control it says what threat the control addresses, where it lives in the code, how
it is tested, and what it does **not** cover. Part 3 compares the two side by side.

**Status of each part.** EntraGate is described as it stands in this repository after the
hardening review. azure-ai-gatekeeper is described as it was found at commit `e2592ea`; it was
reviewed, not changed, so its open gaps are listed as gaps.

**How to read the "Verified by" column.** A test name means an automated test in `tests/`
fails if the control is removed. "Code review" means the control was confirmed by reading the
code but has no dedicated test. Nothing in this document was verified against a real Entra
tenant, a real Azure AI Gateway, or a real multi-user Remote Desktop server; see
[What has not been verified](#what-has-not-been-verified).

---

## Shared threat model

Both designs protect the same things on the same kind of machine.

| | |
|---|---|
| **Assets** | A user's Entra access and refresh tokens; the user's gateway API key (sent by the harness on every request); the content of prompts and responses. |
| **Main adversary** | Another standard (non-administrator) user signed in to the same server, who can run any program, open local TCP connections, listen on unprivileged ports, and write to folders that standard users may write to. |
| **Second adversary** | A web page open in the victim's own browser, which can make the browser send requests to `127.0.0.1`. |
| **Out of scope for both** | Administrators and SYSTEM (they can read any process's memory); malware already running *as the victim* (it has the victim's tokens by definition); the gateway and Entra ID themselves. |

One consequence applies to both designs and is worth stating plainly: **a program running as
you can use your token.** Neither design tries to tell your harness apart from another program
you ran. The boundary both defend is *between users*.

---

## Part 1 — EntraGate (per-user proxy, no privileges)

### Design summary

Each user runs their own `entragate` process, started at logon from their own `HKCU` Run key,
listening on a port on `127.0.0.1` that is derived from their SID. Harnesses reach it at
`http://127.0.0.1:<port>/<secret>/...`. The process holds only that user's tokens, runs with
only that user's rights, and needs no administrator to install.

Because nothing runs as SYSTEM, a bug in EntraGate can at worst expose the tokens of the user
who is running it. That is the main structural control, and the rest of this part is about
keeping *other* users and web pages out of that one process.

### 1.1 Who may talk to the proxy — four gates, in order

Every request passes these checks in `EntraGateApp._gate_middleware` (`src/entragate/proxy.py`)
before any token is fetched or anything is sent upstream.

| # | Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|---|
| 1 | **Caller must be the same Windows user** | Another user connecting to your port | The kernel's TCP table (`GetExtendedTcpTable`) gives the process that owns the client end of the connection; the proxy reads that process's token user SID and compares it with its own. Any failure (no table row, process cannot be opened, non-loopback address) is a refusal. The connection is then closed. | `win_peer_auth.py` `WindowsPeerVerifier.verify_peer`; `proxy.py` `_verify_request_peer` | `test_blocks_different_user_sid`, `test_blocks_when_open_process_denied`, `test_blocks_missing_tcp_table_row`, `test_blocks_non_loopback_ip`, `test_real_windows_kernel_peer_sid_attribution_for_child_process`, `test_other_terminal_server_user_is_blocked_with_403` | The lookup is "port → process → user" in two steps, so in principle a process could exit and its ID be reused between them. Gate 4 exists so that this check is not the only thing standing between users. The cross-user case is tested with a simulated SID, not a second real account. |
| 1a | Optional: same RDS session only | The same user's other sessions | With `server.strict_session_id = true` the caller must also be in the proxy's session. | `win_peer_auth.py`; `config.py` `ServerConfig.strict_session_id` | `test_strict_session_id_blocks_same_user_different_rds_session`, `test_same_user_in_another_session_gets_the_proof_but_nothing_else` | Off by default. It separates sessions, not users. |
| 2 | **Host header must be loopback** | A web page using DNS tricks to reach the proxy under its own domain name | Only `127.0.0.1:<port>` and `localhost:<port>` are accepted. | `proxy.py` `_host_allowed` | `test_dns_rebinding_host_header_is_rejected` | — |
| 3 | **Browser origins refused** | A web page in your browser calling the proxy | A request whose `Origin` header is a web origin (`http://` or `https://`) is refused unless that origin is listed in `server.allowed_origins` (empty by default). A malformed `Origin` is a refusal, not an error. | `proxy.py` `_origin_allowed` | `test_browser_origins_are_rejected_unless_allow_listed`, `test_unparseable_origin_is_refused_with_403_not_a_server_error` | An origin you add to `allowed_origins` is fully trusted. Origins with other schemes (for example browser extensions and desktop web-view apps) are not refused by this gate; they still need the URL secret. |
| 4 | **Private URL secret** | Anything that got past gates 1–3; a second factor independent of process lookups | The first path segment must equal a 256-bit random value unique to the user, compared in constant time. Without it the answer is 403 and nothing else is processed. | `proxy.py` `split_local_target`; `win_env.py` `load_or_create_url_secret` | `test_requests_without_the_url_secret_are_rejected`, `test_split_local_target_strips_only_an_exact_secret_segment`, `test_short_url_secret_is_refused` | The secret is in the user's `ENTRAGATE_URL` environment variable, so every program the user runs can read it. It is a between-users control, not a within-user one. |

### 1.2 The URL secret: storage, rotation, and keeping it out of logs

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Encrypted at rest | Another user or a backup reading the secret file | The master copy is stored in `%LOCALAPPDATA%\entragate\url_secret.bin`, encrypted with user-scope DPAPI. | `win_env.py`; `dpapi.py` | `test_secret_is_not_stored_in_plaintext`, `test_dpapi_round_trip`, `test_dpapi_wrong_entropy_fails` | DPAPI protects against other users and offline copies, not against the user's own programs. While a proxy is published, the full URL (with the secret) is also held in plain text in places only the user can read: `runtime.json`, `published_env.json` and the user's `HKCU` environment. A copy of the user profile therefore contains it; rotate the secret if a profile backup is exposed. |
| Atomic create, never overwritten by accident | Two commands starting at once and each inventing a different secret | The file is written under a unique temporary name and put in place only if no file exists yet. | `win_env.py` `_new_secret_file`, `load_or_create_url_secret` | `test_secret_is_created_once_and_stays_stable`, `test_creating_the_secret_leaves_no_temp_files_and_never_overwrites` | — |
| A damaged secret is an error, not a silent reset | A status or env command quietly changing the secret under a running proxy | Only `serve` may repair a damaged file; every other command reports `UrlSecretError`. A file that merely cannot be opened at that moment (locked, access denied) is never replaced, not even by `serve`. | `win_env.py` `load_or_create_url_secret(repair=...)`, `_read_url_secret` | `test_corrupt_secret_file_is_replaced_only_by_serve`, `test_secret_file_that_cannot_be_opened_is_never_replaced_not_even_by_serve` | — |
| Rotation | A secret that may have leaked (pasted into a ticket, screen-shared) | `entragate rotate-secret` asks the running proxy to switch, or replaces the stored secret if none is running. The old URL stops working at once. | `cli.py` (rotate-secret); `proxy.py` `_handle_rotate_secret`; `win_env.py` `replace_url_secret` | `test_rotation_takes_effect_immediately_on_the_running_proxy`, `test_rotate_secret_without_a_running_proxy_replaces_the_stored_secret`, `test_rotation_succeeds_even_if_publishing_the_new_url_fails` | Programs already running keep the old URL until restarted. |
| Rotation fails closed | Rotating "offline" while your real proxy is in fact running and simply did not answer — which would leave proxy and stored secret out of step | If a port is in use by something that could not prove it is your proxy, and it is not known to belong to another user, the command refuses and says the secret was **not** changed. `--force` overrides. | `cli.py`; `instance.py` `survey_ports` | `test_rotate_secret_refuses_while_an_unproven_listener_may_be_my_proxy`, `test_rotate_secret_with_force_replaces_the_secret_despite_an_unproven_listener`, `test_rotate_secret_replaces_the_secret_when_another_user_holds_the_port` | — |
| Never written to the log | Secret leaking through `proxy.log`, support bundles | Every log handler passes through a filter that replaces the registered secret with `<url-secret>` in the message, its arguments and any traceback. The web server's own "bad request" message, which would quote the raw request line, is reduced to one harmless line. The gate code never logs the request path. | `logsafe.py` `SecretRedactingFilter`, `MalformedRequestFilter`, `install_log_protection` | `test_url_secret_and_credentials_never_reach_the_log`, `test_malformed_request_lines_never_put_the_url_secret_in_the_log`, and the other tests in `test_logsafe.py` | Redaction covers EntraGate's own logging. It cannot cover what a harness chooses to log about its own base URL. |
| Not shown by `status` | Secret leaking through screenshots or pasted diagnostics | `entragate status` (text and `--json`) never prints the URL. Only `entragate env` does. | `cli.py` | `test_status_never_shows_the_private_url_or_secret`, `test_env_prints_a_url_that_contains_the_private_secret` | — |

### 1.3 The port: making sure you are talking to your own proxy

Ports on `127.0.0.1` are shared by everyone on the server. These controls deal with another
user's program sitting on the port your harness expects.

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Exclusive bind | Another process binding the same port alongside a running proxy | The listening socket is opened with `SO_EXCLUSIVEADDRUSE` on `127.0.0.1` only. | `proxy.py` `bind_exclusive_loopback_socket` | `test_exclusive_loopback_socket_blocks_port_hijack`, `test_rejects_non_loopback_bind_host` | Protects a *running* proxy. See the last row for the stopped case. |
| Instance proof | The CLI mistaking someone else's listener for your proxy, and sending it your secret | Before trusting a listener, the CLI sends a random nonce and expects back an HMAC-SHA256 of that nonce and the port, keyed with the URL secret. The secret itself is never sent. A listener that cannot answer correctly is "occupied, unproven". | `instance.py` `compute_instance_proof`, `probe_own_instance`, `inspect_port`; `proxy.py` `_instance_proof_response` | `test_proof_is_bound_to_the_secret_and_the_nonce`, `test_running_proxy_proves_itself_without_being_sent_the_secret`, `test_impostor_listener_fails_the_instance_proof_and_never_sees_the_secret`, `test_another_user_or_an_unidentified_peer_does_not_get_the_proof`, `test_probe_never_talks_to_non_loopback_hosts`, `test_probe_gives_up_on_a_listener_that_trickles_bytes_forever` | — |
| "Unproven" is never treated as "absent" | A slow or busy proxy being taken for no proxy at all, leading to a second instance or an out-of-step secret | Port checks have three outcomes — free, proven mine, occupied-unproven — and read the operating system's listener table rather than test-binding the port. | `instance.py` `PortState`, `survey_ports`; `win_peer_auth.py` `loopback_listener_owner` | `test_inspect_port_tells_free_proven_and_unproven_ports_apart`, `test_port_checks_read_the_listener_table_and_never_bind_the_port`, `test_second_start_is_refused_while_the_first_is_running`, `test_second_start_is_refused_when_the_running_proxy_only_answers_the_proof` | — |
| Bind first; move and retire the secret if a stranger holds the port | Another user occupying your usual port while your proxy was stopped | On start the proxy tries its port. If it cannot have it, it works out who does. Your own proxy: do not start a second one. Your own other program: move to another port, keep the secret. Anyone else or unknown: move to another port **and replace the URL secret**, because harnesses may already have sent the old one to that listener. Each case logs a warning saying why. | `proxy.py` `run_proxy_server` | `test_usual_port_held_by_another_program_moves_the_proxy_and_retires_the_secret`, `test_usual_port_held_by_my_own_other_program_moves_the_proxy_and_keeps_the_secret`, `test_all_address_listener_of_another_user_moves_the_proxy_and_retires_the_secret`, `test_wildcard_listener_owner_reports_another_users_all_address_listener` | Detection relies on the operating system's listener tables; if they cannot be read, only the failed-bind case is detected. See the next row. |
| Fixed port fails loudly | A configured fixed port silently changing | With `server.port` set, an unavailable port is an error (`PortUnavailableError`, `serve` exits 1). | `proxy.py` `run_proxy_server`; `cli.py` | `test_fixed_port_in_use_fails_instead_of_moving`, `test_fixed_port_held_by_my_own_other_program_fails_and_keeps_the_secret` | — |
| **Residual risk: the port while the proxy is stopped** | — | A harness does not authenticate the proxy. If your proxy is not running and another user's program is listening on your usual port, a harness started in that window sends that program its request, including the gateway API key and the URL secret. If that program is still listening when EntraGate next starts — on your port, or on all addresses at the same port number — EntraGate moves to a new port, replaces the secret and logs a warning. It cannot prevent the first request, and it cannot detect a program that has already gone away again. **No Entra token is exposed this way** — tokens are added by the proxy, never by the harness. | — | — | Mitigations: keep autostart enabled so the proxy is up before harnesses start; treat the "port was held by another program" warning as a reason to rotate the gateway API key; on high-assurance hosts, an administrator can reserve per-user ports. |

### 1.4 What is forwarded, and where

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Destination is fixed by config | A request steering the proxy to a different server with your token attached | The upstream host comes only from the config file (base URL and named routes). The client's path is appended; it cannot change the host. | `headers.py` `resolve_upstream_url` | `test_route_matching_respects_segment_boundaries`, `test_encoded_path_and_query_reach_upstream_unchanged` | — |
| HTTPS required upstream | Token sent in clear text | Upstream URLs must be `https://` with a valid host and port; plain `http://` is accepted only for loopback (local testing). Unparseable values are a clear configuration error. | `config.py` `_validate_upstream_url` | `test_rejects_insecure_or_malformed_upstream`, `test_rejects_plain_http_route_target`, `test_plain_http_is_allowed_for_loopback_upstreams_only`, `test_unparseable_upstream_is_a_config_error_not_a_raw_value_error` | `gateway.ssl_verify = false` exists for broken corporate TLS setups; it logs a warning on every start. It should not be used in production. |
| Path traversal refused | A path that the gateway would resolve to a different API than the one the proxy thinks it is forwarding to | Paths containing `.` or `..` segments are rejected with 400 — including encoded, double-encoded, backslash and `;parameter` forms — before any token is fetched. | `proxy.py` `has_dot_segment` | `test_dot_segments_are_rejected_before_touching_tokens_or_upstream`, `test_has_dot_segment_sees_through_disguised_traversal`, `test_has_dot_segment_allows_ordinary_dotted_names` | — |
| Management paths never forwarded | The proxy's own control endpoints being confused with gateway paths | Paths whose first segment is `_proxy` or `_entragate` (any case, any encoding) are handled locally or answered 404. | `proxy.py` `RESERVED_FIRST_SEGMENTS`, `_handle_entry` | `test_management_namespace_is_never_forwarded_upstream`, `test_management_namespace_look_alikes_are_404_and_never_forwarded` | — |
| Header rewrite | The harness's own credentials or hop-by-hop headers leaking upstream in the wrong place | The client's `Authorization` and API-key headers are removed, the API key is re-added under the gateway's header name, `Authorization: Bearer <Entra token>` is set, `Host` is set to the upstream. Key query parameters are stripped from the URL. | `headers.py` `build_upstream_request`, `strip_query_params_raw` | all of `test_headers.py` | — |
| Errors do not leak internals | Upstream addresses or exception text reaching the client | A failure before the response starts is a 502 naming only the kind of failure; detail goes to the log. A failure after the response has started aborts the connection, so a cut-off stream is never mistaken for a complete one. | `proxy.py` `_handle_proxy` | `test_unreachable_upstream_gives_502_without_revealing_its_address`, `test_upstream_read_timeout_gives_502_that_names_the_timeout`, `test_upstream_failure_mid_stream_is_not_reported_as_a_complete_response` | — |

### 1.5 Tokens

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Tokens exist only in the user's own process | One compromise exposing every user's tokens | There is no shared component. Each proxy signs in as its own user through MSAL. | `auth.py` `EntraTokenProvider` | Code review | MSAL's sign-in flows are not exercised by the automated tests (a fake token provider is used). |
| Token cache encrypted for the user | Cache file read by another user or from a backup | User-scope DPAPI, with the tenant and client IDs mixed in so caches from different app registrations cannot be confused. | `auth.py` `DPAPITokenCacheStore`; `dpapi.py` | `test_dpapi_round_trip`, `test_dpapi_wrong_entropy_fails`, `test_dpapi_corrupted_ciphertext_fails` | Same as any DPAPI data: the user's own programs can decrypt it. |
| Controlled refresh on 401 | A harness loop turning one bad token into a storm of sign-in calls; a bad API key causing needless refreshes | Only a 401 that looks token-related triggers a forced refresh, at most once every 30 seconds per proxy; concurrent requests share it, and a request inside the cool-down is replayed once if a newer token is already available. | `proxy.py` `_is_token_related_401`, `_claim_forced_refresh` | `test_end_to_end_openai_anthropic_sse_and_401_retry`, `test_401_for_a_bad_subscription_key_does_not_force_a_token_refresh`, `test_forced_token_refresh_is_rate_limited`, `test_concurrent_401s_share_one_forced_refresh_and_all_succeed` | — |
| Status never blocks or prompts | A status check triggering a sign-in window or hanging | Status reads cached state only. | `auth.py` `get_status` | `test_status_reports_signed_out_without_touching_the_network`, `test_status_does_not_block_while_an_interactive_login_holds_the_lock` | — |
| Credentials kept out of the log | Tokens or API keys in `proxy.log` | No access log of headers or query strings; see also 1.2. | `proxy.py`; `logsafe.py` | `test_url_secret_and_credentials_never_reach_the_log` | — |

### 1.6 Configuration trust

The config file decides where tokens are sent, so who can write it matters.

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Fixed search order; current folder never searched | A config file planted in a project folder you happen to `cd` into | Order: explicit `--config`, `ENTRAGATE_CONFIG`, the user's own `%LOCALAPPDATA%\entragate\config.toml`, then the machine-wide file. | `config.py` `discover_config_path` | `test_current_directory_is_never_searched`, `test_user_config_wins_over_machine_config`, `test_explicit_and_env_config_paths_still_work` | — |
| Machine-wide config must be administrator-controlled | Another standard user creating `C:\ProgramData\entragate\config.toml` first and redirecting everyone's tokens to their own server | The file and its folder are used only if owned by Administrators, SYSTEM or TrustedInstaller, no one else has any write, delete or permission-changing right, neither is a link or junction, and the file has exactly one hard link. Otherwise it is ignored and `status` says why. | `win_acl.py` `admin_control_problem`; `config.py` `untrusted_machine_config` | `test_untrusted_machine_config_is_ignored`, `test_admin_controlled_machine_config_is_used`, `test_machine_config_created_by_a_standard_user_fails_the_real_acl_check`, all of `test_win_acl.py` | Windows lets standard users create *new* entries under `C:\ProgramData` by default. The check above is what makes that harmless, but administrators should still create and lock down the folder at deployment (see the setup guide). |
| Strict parsing | A typo silently weakening a setting | Loopback-only bind host, required scopes, validated URLs, normalised origins; errors name the setting. | `config.py` `parse_config_dict` | `test_config_and_port.py` | — |

### 1.7 Install, uninstall and the build

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| No administrator, no service, no machine-wide changes | Installer as a route to elevated code | Everything goes under `%LOCALAPPDATA%\entragate` and `HKCU`. | `packaging/install-user.ps1` | Code review; scripts parse cleanly under Windows PowerShell 5.1 (checked in CI) | The installer has not been run end-to-end from a built package in this review. |
| Never overwrites the user's config | Re-running Setup resetting a working configuration | Setup asks `entragate config-path` what would be used and copies the bundled config only if nothing resolves and no user file exists. | `install-user.ps1`; `cli.py` (config-path) | `test_config_path_exits_3_and_prints_nothing_when_no_config`, `test_config_path_prints_the_resolved_file`; script logic exercised against a scratch registry key | — |
| Stops only its own processes | Killing an unrelated program whose process ID matches a stale record | Processes are selected by executable path inside the user's install folder, never by a stored process ID. | `install-user.ps1`, `uninstall-user.ps1` `Stop-EntraGateProcess` | Code review | — |
| PATH edited without damage | Corrupting the user's PATH (expanding `%VAR%` entries, changing its type) | The raw registry value is edited; only EntraGate's own entry is added or removed. | `Add-UserPathEntry`, `Remove-UserPathEntry` | Exercised against a scratch registry key (22 checks) | Quoted PATH entries are compared as written. |
| Clean uninstall | Leftover tokens, autostart entries or environment variables | Uninstall stops the proxy, removes autostart, signs out (deletes the token cache), and removes the environment variables EntraGate recorded that it set, plus `ENTRAGATE_URL`. | `uninstall-user.ps1`; `win_env.py` `remove_published_hkcu_env_vars` | `test_published_env_names_are_recorded_for_uninstall` | — |
| Static checks in CI | Regressions and known-vulnerable dependencies | `ruff`, `mypy`, `bandit`, `pytest`, `pip-audit`, and a Windows PowerShell 5.1 parse of every script. | `.github/workflows/ci.yml` | CI | The executables are not code-signed, and dependencies are version-pinned but not hash-pinned. Both are recommended before wide deployment. |

### 1.8 Known limits of EntraGate

- **Same-user programs are trusted.** Anything you run can read `ENTRAGATE_URL` and use your
  proxy. This is by design; see the shared threat model.
- **The port while the proxy is stopped** (section 1.3, last row): the gateway API key and URL
  secret can be exposed to another user's listener; Entra tokens cannot.
- **Denial of service by another user** is possible (occupying ports). The proxy moves and
  says so; it cannot stop the attempt.
- **No request size limit.** Large multimodal requests are allowed. Only the user themself can
  reach the proxy, and it runs within their own memory and CPU quota.
- **`allowed_origins`** only stops the refusal at gate 3. EntraGate does not answer CORS
  pre-flight requests itself, so a browser page that needs one will not work through it.
  List only origins you fully trust.
- **A malformed request line** is echoed back to the client that sent it in the 400 response
  (standard web-server behaviour). It is not written to the log.
- **`stop`** returns when the proxy has stopped accepting requests; streams already in flight
  may take a moment longer to end.

---

## Part 2 — azure-ai-gatekeeper (LocalSystem service + per-user agent)

*Reviewed at commit `e2592ea`. Not modified. "Gap" marks a weakness that is open in that
commit. Items marked "inferred" depend on Windows or third-party behaviour that was reasoned
about but not tested live.*

### Design summary

One Windows service, running as **LocalSystem**, listens on a single well-known loopback port
for every user. For each request it works out which user's process is calling, asks that
user's session agent for a token over a per-user named pipe, and forwards the request. Tokens
are acquired and cached only inside each user's agent.

The service must be installed by an administrator. It parses HTTP from every local user while
running with the highest local privilege, so its own robustness is part of the security model
in a way that does not apply to EntraGate.

### 2.1 Identifying the caller

| Control | Threat addressed | How it works | Where | Verified by | Limits and gaps |
|---|---|---|---|---|---|
| Caller process → user SID | User B obtaining user A's token | On accept, the service looks up the client socket's owning process (`GetExtendedTcpTable`) and reads its token user. The identity is fixed for the connection; a failed lookup is a 403. | `win_security.py` `lookup_tcp_client_pid`, `resolve_socket_peer_identity`; `proxy_service.py` `_dispatch` | Same-user tests only | **Gap:** this is the *only* control between users — there is no second factor like a per-user secret. **Gap:** the process creation time is captured "to protect against PID reuse" but never compared. No test covers a cross-user refusal. |
| Loopback callers only | Remote callers | The lookup refuses non-loopback endpoints. | `win_security.py` | `test_non_loopback_rejected` | `/_proxy/health` is answered before the identity check and returns the upstream URL and version to any local user. |
| Service accounts refused | SYSTEM/LocalService/NetworkService borrowing user tokens | `reject_system_callers` (default on) returns 403 for those SIDs. | `proxy_service.py` | Not tested | Configurable off. |
| Host / Origin checks | Web pages in the user's browser | **None.** | — | — | **Gap:** any Host header is accepted and browser-originated requests are not distinguished. A page in the user's own browser that knows a valid gateway key could have requests carry the user's token (inferred). |

### 2.2 Service ↔ agent channel (named pipe)

| Control | Threat addressed | How it works | Where | Verified by | Limits and gaps |
|---|---|---|---|---|---|
| Per-user pipe with a protected access list | Other users opening a user's token pipe | Access is limited to SYSTEM and the user's SID; remote clients are rejected. | `win_security.py` `build_pipe_sddl`; `pipe_ipc.py` `_create_instance` | String-building test only | The access list is loosened when tests run at low integrity. |
| Service checks who owns the pipe | Another user creating the pipe name first and feeding the service a token | The service resolves the pipe server's process and SID and aborts on mismatch before sending anything. | `pipe_ipc.py` `call_user_agent_pipe` | Not tested | **Gap:** pre-creating the name still denies service to the real user; the docs describe this as prevented. |
| Service connects without lending its identity | An agent impersonating SYSTEM through the pipe | Opened with anonymous impersonation level. | `pipe_ipc.py` | Not tested | — |
| Agent checks its caller | Other processes asking the agent for tokens | Only SYSTEM or the agent's own user are served. | `pipe_ipc.py` `_handle_client` | No negative test | **Gap:** when the caller's process cannot be opened and it is in session 0, it is *assumed* to be SYSTEM. The user's own processes can request raw tokens and choose scopes and interactive sign-in. |
| Message size cap | Oversized messages | Length-prefixed frames, 512 KiB cap, JSON objects only. | `pipe_ipc.py` | Round-trip test | **Gap:** pipe reads have no timeout and `token_request_timeout_seconds` is defined but unused, so a SYSTEM worker can wait on an interactive sign-in for minutes. |

### 2.3 Tokens

| Control | Threat addressed | How it works | Where | Verified by | Limits and gaps |
|---|---|---|---|---|---|
| Tokens live in the user's agent, not in the service | The SYSTEM process becoming a store of everyone's tokens | The service fetches a token per request and does not cache it. | `proxy_service.py` `_fetch_user_jwt`; `msal_auth.py` | End-to-end tests with a fake provider | Every user's token still *passes through* the SYSTEM process's memory on each request. MSAL is not exercised by tests or CI. |
| Token cache encrypted for the user | Cache read from disk | User-scope DPAPI with tenant/client entropy; atomic replace. | `dpapi.py`; `msal_auth.py` `DpapiTokenCache` | `test_dpapi_roundtrip_and_entropy` | Same DPAPI limits as EntraGate. Sign-out deletes the file only. |
| One sign-in at a time | Sign-in prompt storms | A single lock serialises acquisition. | `msal_auth.py` | Not tested | With `auto_interactive_login=true`, any same-user request can raise a sign-in prompt. |

### 2.4 Listener and request handling (runs as SYSTEM)

| Area | State at `e2592ea` |
|---|---|
| Bind address | `127.0.0.1` and `::1`. `listen_host` can be changed in config; the loopback caller check still applies. |
| Port exclusivity | **Gap:** `SO_REUSEADDR` is set and `SO_EXCLUSIVEADDRUSE` is not. Whether another non-admin user can share the live port was not tested (inferred risk). |
| The port while the service is stopped or restarting | **Gap:** harnesses do not authenticate the service, and every user uses the same well-known port, so a listener that takes the port in that window receives *every* user's gateway key. (EntraGate has the same class of risk, but one user at a time, on a per-user port, with detection and secret retirement afterwards.) |
| Concurrency | Capped at 256 — but the slot is taken before the request body is read. |
| Request body size | **Gap:** no limit; bodies are read fully into the SYSTEM process's memory. |
| Client timeouts | **Gap:** none. Any local user can hold connections open indefinitely. Combined with the two rows above, one standard user can exhaust the shared service for everyone. |
| Header rewrite | Hop-by-hop and client auth headers stripped, Host pinned to upstream, API key moved to the gateway header, token added. Tested. |
| Path handling | **Gap:** the client path is appended without normalisation (`..` passes through). The destination host cannot be changed. |
| Upstream TLS | **Gap:** `http://` upstreams are accepted, and `verify_tls=false` disables certificate and hostname checks. |
| What SYSTEM parses | HTTP from every local user (Python standard-library server), the TOML config, agent messages, upstream responses. |

### 2.5 Configuration, logging, install

| Area | State at `e2592ea` |
|---|---|
| Config location | `C:\ProgramData\...\config.toml`, read by SYSTEM. |
| Config folder permissions | **Gap:** the installer resets inheritance and grants rights but never sets the owner and does not clear existing explicit entries, so a folder (or config file) created beforehand by a standard user can keep that user's access. Failures of the permission commands are not checked. An existing config is kept by default. The service does not check the file's permissions before trusting it. |
| Config discovery (pywin32 service variant) | **Gap:** searches an environment variable, then the current working directory, then ProgramData. |
| Config written by the installer | **Gap (functional):** under Windows PowerShell 5.1 — which `Install-Windows.cmd` uses — the config is written with a byte-order mark that Python's TOML parser rejects, so a fresh install does not start. |
| Logging | Access log has user, SID, method, path without query, status, time. **Gap:** no redaction; at `DEBUG` the full request line, including an API key passed as `?key=`, is logged. |
| Installer trust | Requires an administrator. **Gap:** takes the first `python.exe` and `nssm.exe` on PATH; installs the agent's third-party packages unpinned into the same interpreter the SYSTEM service runs; the service starts Python with its working directory on the import path. Each of these puts something outside the product into SYSTEM's trust boundary. |
| Uninstall | Removes the service and logon task. Leaves config, logs, per-user caches, installed packages and running agents. |
| CI | Runs tests from source. **Gap:** never installs the built package, never runs an installer, never installs MSAL, and parses scripts with PowerShell 7 (which hides the 5.1 defect above). |
| Published scan report | **Gap:** several claims ("PowerShell unsafe construct checks", "hardcoded secret scan", "0 skipped") have no script or CI step behind them. |

---

## Part 3 — Side by side

| Question | EntraGate | azure-ai-gatekeeper (`e2592ea`) |
|---|---|---|
| Highest privilege any component runs with | The user's own | LocalSystem |
| Needs an administrator to install | No | Yes |
| What one bug in the proxy can expose | The tokens of the user running it | Potentially every signed-in user's tokens, or code running as SYSTEM |
| Controls between users | Kernel caller-SID check **and** a per-user 256-bit URL secret | Kernel caller-SID check only |
| Defence against web pages in the user's browser | Host check, Origin refusal | None |
| Listener exclusivity | `SO_EXCLUSIVEADDRUSE` | `SO_REUSEADDR` |
| Port taken while the proxy is down | One user affected; detected on next start if the other listener is still there; port moved, secret retired | All users affected; not detected |
| Where tokens are in memory | The user's own process | The user's agent, and in transit through the SYSTEM service |
| Machine-wide config trusted only if admin-controlled | Checked at every load (owner, permissions, links) | Relies on installer-set permissions; not checked at load |
| Upstream must be HTTPS | Yes (loopback excepted) | No |
| Secrets kept out of logs | Redaction filter, tested | No redaction; `DEBUG` logs query strings |
| Resource limits against other users | Other users can open a connection but are refused at the first gate, before any request body is read; the cost falls on that one user's proxy | Needed, and missing (no body limit, no client timeout) |
| Automated tests | 154, including tests that each fail if their control is removed | About 20; no cross-user, log-content or installer tests |
| Central control point for administrators | Optional machine-wide config; no central process to monitor | One service to monitor, restart and log from |

**Reading of the comparison.** The service design's real advantage is operational: one
process, one log, one place to manage. Its cost is that a privileged process handles untrusted
input from every user, which raises the bar its code has to meet — and at the reviewed commit
it does not yet meet that bar. The per-user design gives up the central process and in return
removes the privileged component altogether, so the worst case of any defect is bounded to one
user.

---

## What has not been verified

For either design, in this review:

- Sign-in against a real Entra ID tenant (interactive, broker/WAM, or device code).
- Requests through a real Azure AI Gateway or API Management instance.
- Behaviour on a real multi-user Remote Desktop Session Host with two real accounts. The
  cross-user checks are tested with the real Windows APIs for the current user and with
  simulated identities for the "other user".
- The packaged executables and a full run of `Setup.cmd` from a built ZIP.
- Code signing, and hash-pinned dependencies.
- WebSocket traffic.

A short pilot on a real session host — two accounts, one real tenant, one real gateway —
would close most of this list and is recommended before a wider roll-out.
