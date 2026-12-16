# Security Controls

This document lists the security controls built into two designs for giving AI coding
harnesses on a shared Windows server (Remote Desktop Session Host / Terminal Server) a
Microsoft Entra ID token for Azure AI Gateway:

- **Part 1 — EntraGate** (this repository): one unprivileged proxy per user.
- **Part 2 — azure-ai-gatekeeper** (the alternative design): one LocalSystem service for the
  whole machine, plus a small agent in each user's session.

For every control it says what threat the control addresses, where it lives in the code, how
it is tested, and what it does **not** cover. Part 3 compares the two side by side.

**Status of each part.** EntraGate is described as it stands in this repository (release
0.3.0). azure-ai-gatekeeper is described as release 0.2.0; the limits that remain open in
that release are listed in section 2.9.

**How to read the "Verified by" column.** A test name means an automated test in `tests/`
fails if the control is removed (for azure-ai-gatekeeper, a test in its `tests/` folder;
"helper self-test" means its PowerShell self-test of the installer helpers). "Code inspection"
means the control was confirmed by reading the code but has no dedicated test. Nothing in this document was verified against a real Entra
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
| 3 | **Browser origins refused** | A web page or browser extension in your browser calling the proxy | A request whose `Origin` header is a web origin (`http://`, `https://`, `null`) or a browser-extension origin (`chrome-extension`, `moz-extension`, `safari-web-extension`, `ms-browser-extension`, `extension` schemes) is refused unless that exact origin is listed in `server.allowed_origins` (empty by default). A malformed `Origin` is a refusal, not an error. | `proxy.py` `_origin_allowed`, `BROWSER_EXTENSION_SCHEMES` | `test_browser_origins_are_rejected_unless_allow_listed`, `test_browser_extension_origins_are_refused_unless_allow_listed`, `test_unparseable_origin_is_refused_with_403_not_a_server_error` | An origin you add to `allowed_origins` is fully trusted. Other non-web schemes (for example desktop web-view apps such as `vscode-webview://`) are not refused by this gate; they still need the URL secret. |
| 3a | CORS only for origins that passed every gate | A listed origin needing a pre-flight answer, without ever opening the proxy to other pages | For a request whose `Origin` passed gates 1-4, a pre-flight (`OPTIONS` with `Access-Control-Request-Method`) is answered locally with `204`, and responses get `Access-Control-Allow-Origin` (that origin, never `*`) and `Vary: Origin`; CORS headers from the upstream are replaced. Callers without `Origin`, and refused origins, get no CORS headers. | `proxy.py` `_on_response_prepare`, `_gate_middleware` | `test_cors_is_answered_only_for_origins_that_pass_every_gate` | Only meaningful for origins you listed; those are fully trusted. |
| 4 | **Private URL secret** | Anything that got past gates 1–3; a second factor independent of process lookups | The first path segment must equal a 256-bit random value unique to the user, compared in constant time. Without it the answer is 403 and nothing else is processed. | `proxy.py` `split_local_target`; `win_env.py` `load_or_create_url_secret` | `test_requests_without_the_url_secret_are_rejected`, `test_split_local_target_strips_only_an_exact_secret_segment`, `test_short_url_secret_is_refused` | The secret is in the user's `ENTRAGATE_URL` environment variable, so every program the user runs can read it. It is a between-users control, not a within-user one. |

### 1.2 The URL secret: storage, rotation, and keeping it out of logs

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Encrypted at rest | Another user or a backup reading the secret file | The master copy is stored in `%LOCALAPPDATA%\entragate\url_secret.bin`, encrypted with user-scope DPAPI. | `win_env.py`; `dpapi.py` | `test_secret_is_not_stored_in_plaintext`, `test_dpapi_round_trip`, `test_dpapi_wrong_entropy_fails` | DPAPI protects against other users and offline copies, not against the user's own programs. While a proxy is published, the full URL (with the secret) is also held in plain text in places only the user can read: `runtime.json`, `published_env.json` and the user's `HKCU` environment. A copy of the user profile therefore contains it; rotate the secret if a profile backup is exposed. |
| Atomic create, never overwritten by accident | Two commands starting at once and each inventing a different secret | The file is written under a unique temporary name and put in place only if no file exists yet. | `win_env.py` `_new_secret_file`, `load_or_create_url_secret` | `test_secret_is_created_once_and_stays_stable`, `test_creating_the_secret_leaves_no_temp_files_and_never_overwrites` | — |
| A damaged secret is an error, not a silent reset | A status or env command quietly changing the secret under a running proxy | Only `serve` may repair a damaged file; every other command reports `UrlSecretError`. A file that merely cannot be opened at that moment (locked, access denied) is never replaced, not even by `serve`. | `win_env.py` `load_or_create_url_secret(repair=...)`, `_read_url_secret` | `test_corrupt_secret_file_is_replaced_only_by_serve`, `test_secret_file_that_cannot_be_opened_is_never_replaced_not_even_by_serve` | — |
| Rotation | A secret that may have leaked (pasted into a ticket, screen-shared) | `entragate rotate-secret` asks the running proxy to switch (authorised by a MAC over a one-time challenge; the secret is not sent, see 1.3), or replaces the stored secret if none is running. The old URL stops working at once. | `cli.py` (rotate-secret); `proxy.py` `_handle_control`, `_handle_rotate_secret`; `win_env.py` `replace_url_secret` | `test_rotation_takes_effect_immediately_on_the_running_proxy`, `test_rotate_secret_without_a_running_proxy_replaces_the_stored_secret`, `test_rotation_succeeds_even_if_publishing_the_new_url_fails` | Programs already running keep the old URL until restarted. |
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
| Control commands never send the secret | A listener that is not your proxy (or something capturing the request) obtaining the URL secret or a reusable command when you run `stop`, `restart` or `rotate-secret` | The proof answer also carries a one-time challenge (30 s lifetime, single use; it carries its own expiry and a tag only this process can make, so issuing one stores nothing and requesting many cannot cancel one that is about to be used). The command line repeats the proof immediately before the command and authorises it with HMAC-SHA256 over action + port + challenge, POSTed to `/_entragate/rotate-secret` or `/_entragate/shutdown`. A listener that fails the proof gets no command; a captured request cannot be replayed or used for the other action. The former `/<secret>/_proxy/rotate-secret` and `/<secret>/_proxy/shutdown` endpoints are removed (404). | `instance.py` `compute_control_mac`, `_control`; `proxy.py` `_issue_challenge`, `_handle_control` | `test_control_commands_need_a_fresh_challenge_and_the_right_mac`, `test_challenges_expire_and_asking_for_more_does_not_cancel_one`, `test_control_commands_are_refused_for_a_caller_the_peer_gate_refuses`, `test_rotation_takes_effect_immediately_on_the_running_proxy`, `test_shutdown_request_stops_the_proxy_cleanly` | A program running as you can read the secret anyway (shared threat model). |
| `stop` waits for the process itself | `stop` reporting success while the proxy is still finishing responses, or waiting on a reused process ID | The command opens a handle to the proxy process before asking it to stop, waits for the listener to close, then for that process to exit (the proxy gives in-flight responses up to 30 s; `stop` waits up to 40 s after the listener closes) and reports failure if it is still there. If the running proxy is an older version than the command line, `stop` and `rotate-secret` print a hint naming both versions. | `cli.py` `STOP_EXIT_WAIT_SECONDS`, `_version_hint`; `instance.py` `ProcessExitWaiter`; `proxy.py` `SHUTDOWN_DRAIN_SECONDS` | `test_shutdown_request_stops_the_proxy_cleanly`, `test_exit_waiter_follows_the_process_it_was_opened_for` for the parts; the `stop` command as a whole (listener wait, exit wait, messages) by code inspection and a real-process run, not by a unit test | In a single-file packaged build the proxy runs as a child of a small launcher process, and `stop` waits for the proxy itself; the launcher ends a moment later. Waiting is by process handle, so it relies on the operating system; if the handle cannot be opened, `stop` falls back to the listener check only. |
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
| Request body limit | One request exhausting the memory or bandwidth of the user's own proxy | Bodies over `server.max_request_body_mb` (default 512 MiB, 0 = no limit) get `413 request_too_large`. With a declared `Content-Length` the refusal comes before a token is fetched and before the body is read; a streamed body is cut off when it passes the limit. | `config.py` `max_request_body_mb`; `proxy.py` `_handle_proxy` | `test_request_bodies_over_the_limit_are_refused` | Only the user themself can reach the proxy, so this protects against mistakes more than attacks. The default is generous for large multimodal requests. |
| WebSocket refused | A protocol the proxy cannot relay safely being half-supported | An `Upgrade: websocket` request gets `501 websocket_not_supported` before any token is fetched; streaming over HTTP (SSE) is supported. | `proxy.py` `_handle_proxy` | `test_websocket_upgrade_is_refused_with_a_clear_error` | Tools that need a WebSocket transport cannot use EntraGate. |
| Header rewrite | The harness's own credentials or hop-by-hop headers leaking upstream in the wrong place | The client's `Authorization` and API-key headers are removed, the API key is re-added under the gateway's header name, `Authorization: Bearer <Entra token>` is set, `Host` is set to the upstream. Key query parameters are stripped from the URL. | `headers.py` `build_upstream_request`, `strip_query_params_raw` | all of `test_headers.py` | — |
| Errors do not leak internals | Upstream addresses or exception text reaching the client | A failure before the response starts is a 502 naming only the kind of failure; detail goes to the log. A failure after the response has started aborts the connection, so a cut-off stream is never mistaken for a complete one. | `proxy.py` `_handle_proxy` | `test_unreachable_upstream_gives_502_without_revealing_its_address`, `test_upstream_read_timeout_gives_502_that_names_the_timeout`, `test_upstream_failure_mid_stream_is_not_reported_as_a_complete_response` | — |

### 1.5 Tokens

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Tokens exist only in the user's own process | One compromise exposing every user's tokens | There is no shared component. Each proxy signs in as its own user through MSAL. | `auth.py` `EntraTokenProvider` | Code inspection; `tests/test_device_code_sign_in.py` and CI job `package-setup-e2e` (device-code sign-in through MSAL against a stand-in identity provider; the token reaches only the upstream) | Most tests use a fake token provider. MSAL's browser and broker flows, and Microsoft's own sign-in service, are not exercised. |
| Token cache encrypted for the user | Cache file read by another user or from a backup | User-scope DPAPI, with the tenant and client IDs mixed in so caches from different app registrations cannot be confused. | `auth.py` `DPAPITokenCacheStore`; `dpapi.py` | `test_dpapi_round_trip`, `test_dpapi_wrong_entropy_fails`, `test_dpapi_corrupted_ciphertext_fails` | Same as any DPAPI data: the user's own programs can decrypt it. |
| Controlled refresh on 401 | A harness loop turning one bad token into a storm of sign-in calls; a bad API key causing needless refreshes | Only a 401 that looks token-related triggers a forced refresh, at most once every 30 seconds per proxy; concurrent requests share it, and a request inside the cool-down is replayed once if a newer token is already available. | `proxy.py` `_is_token_related_401`, `_claim_forced_refresh` | `test_end_to_end_openai_anthropic_sse_and_401_retry`, `test_401_for_a_bad_subscription_key_does_not_force_a_token_refresh`, `test_forced_token_refresh_is_rate_limited`, `test_concurrent_401s_share_one_forced_refresh_and_all_succeed`, `test_signed_in_requests_streams_and_401_replay_through_the_proxy`; CI job `package-setup-e2e` (one refresh grant and one replay through the installed proxy) | — |
| Status never blocks or prompts | A status check triggering a sign-in window or hanging | Status reads cached state only. | `auth.py` `get_status` | `test_status_reports_signed_out_without_touching_the_network`, `test_status_does_not_block_while_an_interactive_login_holds_the_lock` | — |
| Credentials kept out of the log | Tokens or API keys in `proxy.log` | No access log of headers or query strings; see also 1.2. | `proxy.py`; `logsafe.py` | `test_url_secret_and_credentials_never_reach_the_log` | — |

### 1.6 Configuration trust

The config file decides where tokens are sent, so who can write it matters.

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Fixed search order; current folder never searched | A config file planted in a project folder you happen to `cd` into | Order: explicit `--config`, `ENTRAGATE_CONFIG`, the user's own `%LOCALAPPDATA%\entragate\config.toml`, then the machine-wide file. | `config.py` `discover_config_path` | `test_current_directory_is_never_searched`, `test_user_config_wins_over_machine_config`, `test_explicit_and_env_config_paths_still_work` | — |
| Machine-wide config must be administrator-controlled | Another standard user creating `C:\ProgramData\entragate\config.toml` first and redirecting everyone's tokens to their own server | The file and its folder are used only if owned by Administrators, SYSTEM or TrustedInstaller, no one else has any write, delete or permission-changing right, neither is a link or junction, and the file has exactly one hard link. Otherwise it is ignored and `status` says why. | `win_acl.py` `admin_control_problem`; `config.py` `untrusted_machine_config` | `test_untrusted_machine_config_is_ignored`, `test_admin_controlled_machine_config_is_used`, `test_machine_config_created_by_a_standard_user_fails_the_real_acl_check`, all of `test_win_acl.py` (including `test_file_in_a_user_owned_folder_is_not_admin_controlled`, which asserts whether or not the tests run elevated, and the owner/DACL pair `test_file_created_by_a_standard_user_is_rejected_by_the_owner_check` / `test_file_dacl_decides_when_owner_is_trusted`, each skipped in the context where it cannot apply) | Windows lets standard users create *new* entries under `C:\ProgramData` by default. The check above is what makes that harmless, but administrators should still create and lock down the folder at deployment (see the setup guide). |
| Strict parsing | A typo silently weakening a setting | Loopback-only bind host, required scopes, validated URLs, normalised origins; errors name the setting. | `config.py` `parse_config_dict` | `test_config_and_port.py` | — |

### 1.7 Install, uninstall and the build

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| No administrator, no service, no machine-wide changes | Installer as a route to elevated code | Everything goes under `%LOCALAPPDATA%\entragate` and `HKCU`. | `packaging/install-user.ps1` | CI job `package-setup-e2e` runs the installer, a second install and the uninstaller from a built package and checks what they leave under `%LOCALAPPDATA%\entragate` and `HKCU`; CI job `package-standard-user-e2e` runs the installer and the uninstaller as a standard account (member of Users only) and checks the same in that account's profile and hive; scripts parse cleanly under Windows PowerShell 5.1 (checked in CI) | The standard account runs in a Task Scheduler batch logon, not an interactive session. `Setup.cmd` itself (which always attempts sign-in) is not run; the installer is started the way `Setup.cmd` starts it, with `-SkipLogin`. |
| Never overwrites the user's config | Re-running Setup resetting a working configuration | Setup asks `entragate config-path` what would be used and copies the bundled config only if nothing resolves and no user file exists. | `install-user.ps1`; `cli.py` (config-path) | `test_config_path_exits_3_and_prints_nothing_when_no_config`, `test_config_path_prints_the_resolved_file`; CI job `package-setup-e2e` (a second Setup keeps an edited config) | — |
| Stops only its own processes | Killing an unrelated program whose process ID matches a stale record | Processes are selected by executable path inside the user's install folder, never by a stored process ID. | `install-user.ps1`, `uninstall-user.ps1` `Stop-EntraGateProcess` | Code inspection; CI job `package-setup-e2e` (a second Setup and Uninstall stop the running proxy; no unrelated process is involved in that run) | — |
| PATH edited without damage | Corrupting the user's PATH (expanding `%VAR%` entries, changing its type) | The raw registry value is edited; only EntraGate's own entry is added or removed. When comparing, an existing entry written with surrounding quotes, `%VAR%` references or a trailing backslash is recognised as the same entry (no duplicate on install, removed on uninstall); the normalised form is used only for comparison, and other entries are written back unchanged. | `Add-UserPathEntry`, `Remove-UserPathEntry` | CI job `package-setup-e2e`: the runner's user `Path` is seeded with a quoted entry, a `%VAR%` entry and the bin folder with a trailing backslash (`REG_EXPAND_SZ`), then rewritten without the bin folder as `REG_SZ`; install adds nothing in the first case and one entry in the second, uninstall removes it, and the other entries and the value type are compared before and after | Only the entry shapes listed are exercised. |
| Clean uninstall | Leftover tokens, autostart entries or environment variables | Uninstall stops the proxy, removes autostart, signs out (deletes the token cache), and removes the environment variables EntraGate recorded that it set, plus `ENTRAGATE_URL`. | `uninstall-user.ps1`; `win_env.py` `remove_published_hkcu_env_vars` | `test_published_env_names_are_recorded_for_uninstall`; CI job `package-setup-e2e` (process, autostart entry, variables, `PATH` entry and the whole `%LOCALAPPDATA%\entragate` folder, including the token cache of a stand-in sign-in, are gone afterwards); also as a standard account (`package-standard-user-e2e`) | A terminal that is open in the install folder keeps that folder from being removed; Uninstall then says so and exits with an error. |
| Static checks in CI | Regressions and known-vulnerable dependencies | `ruff`, `mypy`, `bandit`, `pytest`, `pip-audit`, and a Windows PowerShell 5.1 parse of every script. CI also audits `requirements/build.lock` with `pip-audit` and installs it with `--require-hashes` in a clean environment on Python 3.11-3.13. | `.github/workflows/ci.yml` | CI | The executables are not code-signed; signing is recommended before wide deployment. |
| Hash-pinned build dependencies | A tampered or substituted third-party package ending up in the shipped executables | `scripts/build-package.ps1` installs third-party packages only from `requirements/build.lock` with `pip --require-hashes` (a package that is not listed, or whose hash does not match, fails the build) and installs the project itself with `--no-deps`. | `scripts/build-package.ps1`; `requirements/build.lock`; `.github/workflows/ci.yml` | CI (audit and clean-environment install of the lock) | The lock must be regenerated and checked when dependencies change; a plain `pip install` outside the build script is not hash-pinned. |

### 1.8 Known limits of EntraGate

- **Same-user programs are trusted.** Anything you run can read `ENTRAGATE_URL` and use your
  proxy. This is by design; see the shared threat model.
- **The port while the proxy is stopped** (section 1.3, last row): the gateway API key and URL
  secret can be exposed to another user's listener; Entra tokens cannot.
- **Denial of service by another user** is possible (occupying ports). The proxy moves and
  says so; it cannot stop the attempt.
- **Plaintext copies of the URL.** While a proxy is published the full URL, including the
  secret, is also held in `runtime.json`, `published_env.json` and the user environment;
  rotate the secret if a profile backup is exposed.
- **Port occupation** by another user can slow the proxy or make it move to another port. It
  cannot be prevented.
- **Administrators and SYSTEM** are out of scope: they can read any user's memory and files.
- **`allowed_origins`** grants full trust to the origins you list: the proxy answers their CORS
  pre-flight requests and lets them call it with your URL secret. List only origins you fully
  trust. Other non-web schemes (desktop web-views) pass the origin gate and rely on the URL
  secret alone.
- **A malformed request line** is echoed back to the client that sent it in the 400 response
  (the web library's stock answer). It is not written to the log, and nothing crosses a user
  boundary.
- **`gateway.ssl_verify = false`** is allowed for broken TLS setups; it logs a warning on every
  start.
- **Executables are not code-signed.**
- **WebSocket is not supported** and is refused explicitly (`501`); see section 1.4.

Further situations and how EntraGate behaves in them are described in
[EDGE_CASES.md](EDGE_CASES.md).

---

## Part 2 — azure-ai-gatekeeper (LocalSystem service + per-user agent)

*Described as release 0.2.0. Items marked "inferred" depend on Windows or third-party
behaviour that was reasoned about but not tested live. Section 2.9 lists what remains open.*

### Design summary

One Windows service, running as **LocalSystem**, listens on a single well-known loopback port
for every user. For each request it works out which user's process is calling, asks that
user's session agent for a token over a per-user named pipe, and forwards the request. Tokens
are acquired and cached only inside each user's agent. The service stores no tokens.

The service must be installed by an administrator. It parses HTTP from every local user while
running with the highest local privilege, so its own robustness is part of the security model
in a way that does not apply to EntraGate. Release 0.2.0 therefore concentrates on three
things: refusing anything it cannot attribute to a user, bounding what one user can make the
shared service do, and keeping everything the SYSTEM process loads (configuration, programs,
packages) under administrator control.

### 2.1 Identifying the caller

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Caller process → user SID | User B obtaining user A's token | On accept, the service looks up the client socket's owning process in the kernel TCP table (`GetExtendedTcpTable`, IPv4 and IPv6) and reads that process's token user. The identity is fixed for the connection; a failed lookup is a 403. | `win_security.py` `resolve_socket_peer_identity`; `proxy_service.py` `_dispatch` | `test_ipv4_loopback_socket_owner_resolution`, `test_ipv6_loopback_socket_owner_resolution`, `test_token_is_requested_only_for_the_connections_own_user`, `test_unverified_caller_is_refused` | This is the only control between users. There is no second factor such as a per-user secret, so the check is as strong as the operating system's attribution of the socket to a process. |
| Process-ID reuse check | A process that opened a connection exits and its ID is reused by a different user's process before the lookup | The connection's creation time (from the TCP table) is compared with the owning process's creation time. A process younger than its own connection cannot be the one that opened it. A missing timestamp on either side, or a different process ID, is a refusal. | `win_security.py` `verify_connection_owner` | `test_owner_younger_than_connection_is_refused`, `test_missing_process_creation_time_is_refused`, `test_missing_connection_creation_time_is_refused`, `test_pid_mismatch_is_refused` | Relies on the timestamps the operating system reports; the checks are unit-tested with supplied values, not with a real race. |
| Loopback callers only | Remote callers | The lookup refuses non-loopback endpoints. The configured listen address must be `127.0.0.1` (or `localhost`), which is also what the `Host` gate accepts; the IPv6 loopback listener is switched with `proxy.listen_ipv6` (default on). | `win_security.py`; `config.py` `normalize_listen_host` | `test_non_loopback_rejected`, `test_listen_host_must_be_ipv4_loopback`, `test_other_loopback_addresses_are_refused` | — |
| Service accounts refused | SYSTEM / LocalService / NetworkService borrowing user tokens | `proxy.reject_system_callers` (default on) returns 403 for those SIDs. | `proxy_service.py` `_dispatch` | `test_service_account_caller_is_refused` | Can be switched off in the configuration. |
| Same-user programs | — | A request from any program running as the same user is served with that user's identity. | — | — | By design: programs of the same user are inside the trust boundary (see the shared threat model). A harness still needs a valid gateway API key. |

### 2.2 Gates before any token is used: Host, Origin, fetch metadata

These run on every request, including the local endpoints, before identity is used for
anything beyond refusing the request.

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Host header must be loopback | A web page reaching the port under its own DNS name | `Host` must appear exactly once and be `127.0.0.1`, `localhost` or `[::1]` with the listening port. | `proxy_service.py` `_host_allowed` | `test_unexpected_host_header_is_refused`, `test_missing_host_header_is_refused`, `test_host_gate_also_covers_local_endpoints` | — |
| Browser origins refused | A web page or browser extension in a user's browser calling the port (the browser is that user, so the identity check alone would admit it) | An `Origin` with a web scheme (`http`, `https`, `file`), `null`, an empty value or a browser-extension scheme gets 403; so does a CORS pre-flight. There is no allow list. | `proxy_service.py` `_browser_origin_problem`, `origin_allowed` | `test_web_origins_are_refused`, `test_cors_preflight_from_a_web_origin_is_refused` | Origins using other schemes pass this gate (see next row). |
| Fetch metadata | A browser request that carries no `Origin` header | A request with `Sec-Fetch-Site: cross-site` or `same-site` is refused. | `proxy_service.py` `_browser_origin_problem` | `test_browser_request_without_origin_is_refused_by_fetch_metadata` | Relies on the browser sending the header; a client that sends neither header is indistinguishable from a native tool. |
| Desktop web views accepted | Over-blocking local desktop tools | An `Origin` with a custom (non-web) scheme is accepted and the request is identified as its user like any other. | `proxy_service.py` `origin_allowed` | `test_desktop_webview_schemes_are_accepted`, `test_non_web_origin_is_accepted` | These callers rely on the identity check and the gateway API key alone. |
| Health endpoint | Information exposure | `/_proxy/health` never returns tokens. It is answered before the identity check, because the installer and monitoring use it, but behind the Host and Origin gates. | `proxy_service.py` `_dispatch` | `test_health_and_whoami_never_leak_tokens` | Reports the version and the upstream address to any local caller. |

### 2.3 Service ↔ agent channel (named pipe)

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Per-user pipe with a protected access list | Other users opening a user's token pipe | Access is limited to SYSTEM and the user's SID; remote clients are rejected (`PIPE_REJECT_REMOTE_CLIENTS`). | `win_security.py` `build_pipe_sddl`; `pipe_ipc.py` `_create_instance` | `test_sddl_builder` | The access list is replaced by a test-supplied one when the tests run at low integrity; that is a test-only parameter. |
| Agent must be the first instance of its pipe | Another process creating the pipe name first | The agent creates its pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE`; if the name is already taken, the agent fails to start, so the situation is noticed. | `pipe_ipc.py` `_create_instance` | `test_duplicate_first_instance_blocked` | Pre-creating the name still denies service to the real user until the squatting process is gone (denial of service, not impersonation). |
| Service checks who owns the pipe | A pipe served by the wrong process feeding the service a token | Before sending anything the service resolves the pipe server's process and SID and aborts on mismatch. A reply must also be token-shaped (see 2.4). | `pipe_ipc.py` `call_user_agent_pipe` | Code inspection | No dedicated test. |
| Service connects without lending its identity | An agent acting as SYSTEM through the pipe | The service opens the pipe at the anonymous impersonation level. | `pipe_ipc.py` | Code inspection | No dedicated test. |
| Agent checks its caller | Other processes asking the agent for tokens | Only SYSTEM or the agent's own user are served; anyone else is dropped before a message is read. | `pipe_ipc.py` `_handle_client` | Code inspection | The agent's own user can still request raw tokens, choose scopes and trigger interactive sign-in (same-user trust). |
| SYSTEM client is inferred, fail-closed | The agent being unable to read the SYSTEM service's identity from an unprivileged process | An unopenable caller is treated as SYSTEM only when all of these hold: the pipe carries the built-in access list (so the kernel already admitted only SYSTEM and this user); opening the process failed with exactly "access denied"; and the client's session, read from the pipe connection itself (which needs no access to the client process), is session 0. Anything else is refused. | `pipe_ipc.py` `UserNamedPipeServer._infer_system_client`, `get_pipe_client_session_id` | `TestAgentClientInference` (8 tests, one against a real pipe connection of the same user) | An inference, not a proof: the conditions do not name the service. The exchange between a real SYSTEM service and a standard user's agent has not been exercised. |
| Message size, shape and deadlines | Oversized or malformed messages; a stalled agent holding a SYSTEM worker | Length-prefixed frames with a 512 KiB cap, JSON objects only. Reads and writes on the service side use overlapped I/O with a deadline set by `proxy.token_request_timeout_seconds`; on expiry the request gets 504 and nothing is forwarded. | `pipe_ipc.py` `_overlapped_transfer`, `recv_json_message` | `test_slow_agent_times_out_and_fast_agent_still_answers`, `test_agent_timeout_becomes_a_504_and_nothing_is_forwarded`, `test_roundtrip_and_large_jwt_payload` | The size cap is enforced in code but has no test that sends an oversized frame. |
| Agent reply validated | A broken or hostile agent reply reaching an upstream header | A reply that is not a token-shaped string, or a broken frame, gives 502 and the value is never placed in a header. A stopped agent gives 401 with a message that says so. | `proxy_service.py` `_fetch_user_jwt` | `test_token_that_is_not_token_shaped_is_never_forwarded`, `test_broken_agent_reply_becomes_a_502`, `test_agent_stopped_returns_clear_401` | — |

### 2.4 Tokens

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Tokens live in the user's agent, not in the service | The SYSTEM process becoming a store of everyone's tokens | The service fetches a token per request and does not cache it. | `proxy_service.py` `_fetch_user_jwt`; `msal_auth.py` | End-to-end tests with a fake provider | Every user's token still *passes through* the SYSTEM process's memory on each request. MSAL sign-in is not exercised by the tests or CI. |
| Token cache encrypted for the user | Cache read from disk | User-scope DPAPI with tenant/client entropy; atomic replace. | `dpapi.py`; `msal_auth.py` `DpapiTokenCache` | `test_dpapi_roundtrip_and_entropy` | Same DPAPI limits as EntraGate. Sign-out deletes the file only. |
| One sign-in at a time | Sign-in prompt storms | A single lock serialises acquisition. | `msal_auth.py` | Code inspection | With `auto_interactive_login = true` (the default), a same-user request can raise a sign-in prompt; the enforced agent timeout (2.3) bounds how long the service waits for it. |
| Claims challenge | Gateway-requested step-up | A 401 with a claims challenge causes one forced refresh with those claims and one retry. | `proxy_service.py` | `test_upstream_401_triggers_force_refresh_with_claims_and_retries` | — |

### 2.5 Listener and shared-service limits (runs as SYSTEM)

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Exclusive bind | Another process binding the same port alongside the running service | The listening socket is bound with `SO_EXCLUSIVEADDRUSE`; address reuse is off. On Windows the service refuses to start if it cannot set that option. | `proxy_service.py` `_ProxyHTTPServer.server_bind` | `test_port_cannot_be_bound_by_a_second_socket`, `test_listener_does_not_enable_address_reuse` | Protects a *running* service only; see the stopped case below. |
| IPv6 loopback conflict check | Clients resolving `localhost` to `::1` reaching a different process at the same port | If `[::1]` at the service port is held by another process, the service refuses to start rather than run half-bound. `proxy.listen_ipv6 = false` opts out. | `proxy_service.py` `MultiUserProxyServer.start` | `test_start_is_refused_when_the_ipv6_loopback_port_is_taken` | — |
| Request body cap | One user filling the SYSTEM process's memory | 413 above `proxy.max_request_body_mb` (default 64). With a declared length the body is not read at all; a chunked body is cut off at the limit. | `proxy_service.py` `_read_request_body` | `test_declared_length_over_the_cap_is_refused_before_reading`, `test_chunked_body_over_the_cap_is_refused` | Bodies up to the cap are held in memory. |
| Framing validation | Request smuggling and malformed bodies | Negative, non-numeric or conflicting lengths, a length together with chunked encoding, and bad chunk framing (size line, trailers) give 400. | `proxy_service.py` `_read_framed_body`, `_read_chunked_body` | `test_malformed_framing_is_refused` | — |
| Client deadlines | A client holding connections open indefinitely | A connection that sends nothing, or sends headers a few bytes at a time, is closed after `proxy.client_timeout_seconds` (the deadline covers the whole header phase). An unfinished body gets 408 after `proxy.client_body_timeout_seconds`. | `proxy_service.py` `_DeadlineSocketReader` | `test_silent_connection_is_closed`, `test_unfinished_request_head_is_dropped`, `test_head_deadline_covers_a_client_that_sends_a_little_at_a_time`, `test_incomplete_body_times_out_with_408` | Defaults are 60 s (head) and 300 s (body); they bound the load, they do not remove it. |
| Per-user connection cap | One user exhausting the shared service | 429 above `proxy.max_connections_per_user` (default 64), sent as soon as the connection's owner is known, without waiting for a request. The count is shared by the IPv4 and IPv6 listeners; one user's connections do not count against another's; slots are returned on every exit path. | `proxy_service.py` `_Limits`, `_refuse_connection_over_user_limit` | `test_connections_over_the_limit_are_refused_and_slots_are_returned`, `test_one_users_connections_do_not_count_against_another`, `test_silent_connections_over_the_limit_are_refused_without_waiting` | — |
| Total connection cap | Connections piling up before their owners are identified | Above `proxy.max_connections` (default 512) a new connection is closed as it is accepted: no response, no worker thread. | `proxy_service.py` `_ProxyHTTPServer.verify_request` | `test_connections_over_the_total_limit_are_closed_as_they_are_accepted`, `test_limit_is_shared_by_every_listener_of_the_service` | Connections under the cap are bounded by the header deadline. |
| Per-user in-flight request cap | One user holding most of the shared request slots while bodies are read or a sign-in is awaited | 429 `too_many_requests` above `proxy.max_requests_per_user` (default 16), taken before the global slot (256 by default); no token is requested. | `proxy_service.py` `_dispatch` | `test_one_user_cannot_exceed_the_in_flight_limit` | The global slot is still held while a body is read and a token is awaited; this cap bounds each user's share of it. |
| Unread bodies never become the next request | A body sent to an endpoint that does not read it being parsed as a second request on the same connection | Health, identity and overload answers close the connection when the request declared a body. | `proxy_service.py` `_answer_without_body` | `TestUnreadBodyClosesConnection` (4 tests) | — |
| Failure after the response has started | A truncated or failed upstream response looking complete to the client | Once response headers are out, an upstream failure or a body shorter than announced resets the client connection; no second response is written into the stream. | `proxy_service.py` `_abort_connection` | `test_no_second_response_head_and_the_connection_is_dropped`, `test_http_client_sees_a_failed_response` | — |
| Limits validated | A zero, negative or non-finite limit disabling a protection | Refused at start. | `config.py` `validate_service_config` | `test_limits_must_be_positive_and_finite` | — |
| **The port while the service is stopped** | — | Harnesses do not authenticate the service, and every user uses the same well-known port. A listener that takes the port while the service is stopped or restarting receives the gateway API key of any harness that connects. No Entra ID token is exposed, because tokens are added by the service. | — | — | **Limit.** All users are affected and there is no detection. Keep the service running and monitored. (EntraGate has the same class of risk, but for one user at a time, on a per-user port, with detection and secret retirement afterwards.) |

### 2.6 Forwarding

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Dot segments refused | A path the gateway resolves differently from the proxy | `.` and `..` segments, including encoded (three layers), encoded separators, backslash and `;parameter` forms, give 400 before a token is requested. | `proxy_service.py` `has_dot_segment` | `test_dot_segments_are_detected_in_every_spelling`, `test_paths_with_dot_segments_are_refused` | — |
| Origin-form targets only | A request target that names another host | An absolute-form target (`GET http://host/...`) gives 400. | `proxy_service.py` `_dispatch` | `test_non_origin_form_request_target_is_refused` | — |
| Destination fixed by config | A request steering the proxy to another server | The upstream host comes only from the configuration; the client's path is appended and cannot change the host. | `proxy_service.py` | Code inspection | — |
| Header rewrite | Client credentials leaking upstream in the wrong place | Hop-by-hop and client auth headers are stripped, Host is pinned to the upstream, the API key (bearer, `x-api-key`, `api-key` or query parameter) is moved to the gateway header and removed from the URL, the token is added. No API key where one is required gives 401 with no token requested. | header mapping in `proxy_service.py` | `TestHeaders` (4 tests), `test_missing_api_key_returns_401` | — |
| Invalid header values | A client value (possibly a key) echoed into logs or tracebacks | A header value that cannot be forwarded gives a generic 400 and is not echoed. | `proxy_service.py` | `test_debug_logs_never_contain_keys_or_tokens` | — |
| HTTPS upstream only | Token sent in clear text | The upstream URL must be `https://`, with no credentials, query or fragment. Otherwise the service refuses to start. | `config.py` `validate_upstream_url` | `test_plain_http_upstream_is_refused`, `test_malformed_upstream_urls_are_refused` | — |
| TLS verification cannot be disabled | A man-in-the-middle on the upstream path | `verify_tls = false` is refused at start, and the code path that skipped verification is removed. A private certificate authority is supported through the Windows trust store or `proxy.ca_bundle`. | `config.py` `validate_service_config` | `test_disabling_tls_verification_is_refused`, `test_tls_context_always_verifies` | — |
| What SYSTEM parses | — | HTTP from every local user (Python standard-library server), the TOML config, agent messages, upstream responses. | — | — | **Limit.** A defect in this code is a defect in a SYSTEM process. |

### 2.7 Configuration and logging

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Config trust check | A standard user replacing the configuration (and so the upstream and the token scope) of a SYSTEM service | The service, the agent and the command line refuse to use `config.toml` or a `proxy.ca_bundle` that a less privileged user could modify or replace, and say why. Owner and write access must be limited to SYSTEM, Administrators, TrustedInstaller or the account that is reading; links and files with several hard links are refused. This covers the file and its folder. The pywin32 service variant uses the same loader. | `win_acl.py` `admin_control_problem`; `config.py` `load_trusted_config` | `TestConfigTrust` (12 tests) | The check covers the configuration, not the program folder; that is protected at install time only. |
| Working directory never searched | A planted `config.toml` in a service account's working directory | Service accounts do not search the current directory. | `config.py` `find_config_path` | `test_service_accounts_never_search_the_working_directory` | — |
| Log redaction | Keys and tokens in the log | The query string is dropped from logged targets, and a filter on every handler masks key- and token-shaped values, including in message arguments and exception text. The access log records user, SID, method, path, status and time. | `logsafe.py` | `test_request_target_drops_query`, `test_redact_masks_keys_and_tokens`, `test_handler_filter_redacts_message_args_and_traceback`, `test_debug_logs_never_contain_keys_or_tokens` | Redaction is pattern-based. |

### 2.8 Install, uninstall and CI

The installer, uninstaller and logon-task scripts need administrator rights. Their helper
functions (`scripts/Gatekeeper.Common.ps1`) are exercised by
`scripts/tests/Test-InstallHelpers.ps1` against temporary folders only. The scripts as a
whole are parse-checked, not run, in CI.

| Control | Threat addressed | How it works | Where | Verified by | Limits |
|---|---|---|---|---|---|
| Config written without a byte-order mark | A fresh install that cannot start (Windows PowerShell 5.1 writes a BOM that the TOML parser rejects) | The file is written without one, checked, and loaded once with the installed package before the service is started. A kept config that has one is repaired. | `Write-GkUtf8NoBom`, `Remove-GkUtf8Bom` | Helper self-test | Not run end to end. |
| Protected data folder | A folder or file created beforehand by a standard user keeping its access | The owner is set to Administrators and the access list is replaced (not merged) on the folder and its contents; the result is read back and any difference aborts the install. Users can traverse the folder and read `config.toml`, nothing else. A folder or item that is a link aborts the install. An existing data folder whose owner is not trusted is not adopted: it is moved aside and a fresh folder is created. The data folder must be new, empty, or carry the marker file of an earlier install (the default location is also accepted for upgrades), and system locations, drive roots and top-level folders are refused, so a mistyped path cannot be re-permissioned. | `Get-GkDataDirectoryState`, `Set-GkProtectedAcl`, `Protect-GkDataDirectory`, `Move-GkDirectoryAside` | Helper self-test (the installer's call sites: parse-checked only) | Permissions are set at install time; later loosening is not detected for the program folder. |
| Trusted executable resolution | A `python.exe` or `nssm.exe` on `PATH` in a user-writable place being run as SYSTEM | A candidate must be on a local fixed drive, not reached through a link, owned by SYSTEM, Administrators or TrustedInstaller, and not writable by others, and the same must hold for every parent folder. Refused candidates are listed with the reason. | `Get-GkPathTrustProblems` | Helper self-test | The trusted base is larger than this repository (Python installation, NSSM, Windows). |
| Dedicated environments, hash-pinned lock, isolated mode | An unpinned third-party package, or the working directory, entering SYSTEM's code path | The service environment holds the project wheel and no third-party package (and no `pip`). The agent environment installs from `requirements/agent.txt` with `--require-hashes --only-binary :all:`. Both live in the protected program folder and run with Python's isolated mode (`-I`). | installer; `requirements/agent.txt` | CI lock and wheel steps | The lock must be regenerated when dependencies change. |
| NSSM hash pinning | A replaced service-wrapper binary | The SHA-256 is printed; `-NssmSha256` makes the installer refuse any other file, and the copy placed in the program folder is checked again. | installer | Parse-checked | Pinning is optional. |
| Inputs validated before anything is removed | An upgrade removing the old service and then failing on a configuration the new version refuses | New and kept configurations are checked with the packaged validator before the existing service or program folder is touched. | `Test-GkConfigWithPackage` | Helper self-test; installer flow parse-checked | — |
| Failing health check fails the install | Reporting success for a service that is not running | After starting the service the installer polls the health endpoint, on the port of the configuration in use, and fails if it does not answer. | installer | Parse-checked | — |
| Uninstall, with `-Purge` | Leftover components | Removes the logon task, running agents, the service and the program folder; keeps config, logs and token caches unless `-Purge` is given; prints what was removed and kept. `-Purge` deletes a data folder only if it carries the installer's marker file, has a trusted owner and is not a system location. A cache folder that is a link is skipped, never followed. | `scripts/uninstall.ps1`, `Remove-GkUserCache` | Helper self-test | Not removed: caches of profiles not on the machine or in a custom cache folder, Windows sign-in broker state, packages an earlier release installed into a machine-wide Python. |
| CI | Regressions; a package that works from source but not as built | `bandit`, `ruff`, `mypy` and `pip-audit` of the lock; builds the wheel; installs the lock with `--require-hashes` into an agent environment and the wheel alone into a service environment (checking nothing else is in it); runs the test suite against the installed wheel in both environments (`-I`, so the checkout cannot be imported); parses every script under Windows PowerShell 5.1 and PowerShell 7; runs the helper self-test under both shells. | `.github/workflows/ci.yml` | CI | CI does not run the installer, exercise MSAL sign-in or test with two users. Executables and scripts are not code-signed. |

### 2.9 Known limits of azure-ai-gatekeeper 0.2.0

- **No second factor between users.** The caller's identity from the operating system is the
  only control separating users; there is no per-user secret.
- **Clients do not authenticate the service.** While the service is stopped or restarting,
  another local process can take the well-known port and receive gateway API keys (not Entra
  ID tokens), for every user. There is no detection.
- **Pipe-name pre-creation** can deny service to a user (the agent will not start, or the
  service refuses the mismatched pipe) until the other process is gone.
- **The SYSTEM client is inferred, not proven**, by the agent (section 2.3).
- **The health endpoint** answers before the identity check and reports the version and
  upstream address to any local caller.
- **Same-user programs are trusted**: they can use that user's access, ask the agent for
  tokens directly, choose scopes and raise sign-in prompts.
- **A privileged process parses HTTP from every user.** Limits and deadlines bound the load
  but do not remove a user's ability to affect availability.
- **Tokens pass through the SYSTEM process** on each request (they are not stored there).
- **Installer, uninstaller and logon-task scripts** are parse-checked and their helpers are
  tested, but the scripts have never been run end to end.
- **The native pywin32 service wrapper** (the alternative to NSSM) has no automated test.
- **Not code-signed.**
- **Nothing has been tested** against a real Entra ID tenant, a real Azure AI Gateway, or a
  multi-user session host.

---

## Part 3 — Side by side

| Question | EntraGate | azure-ai-gatekeeper (0.2.0) |
|---|---|---|
| Highest privilege any component runs with | The user's own | LocalSystem |
| Needs an administrator to install | No | Yes |
| What one bug in the proxy can expose | The tokens of the user running it | Potentially every signed-in user's tokens, or code running as SYSTEM |
| Controls between users | Kernel caller-SID check **and** a per-user 256-bit URL secret | Kernel caller-SID check (with a process-ID reuse check by creation times); no second factor |
| Defence against web pages and extensions in the user's browser | Host check, Origin refusal (web pages and browser extensions), optional allow list | Host check, Origin refusal (web pages and browser extensions, no allow list), fetch-metadata check |
| Listener exclusivity | `SO_EXCLUSIVEADDRUSE` | `SO_EXCLUSIVEADDRUSE` (the service refuses to start without it), plus a start-up check that the IPv6 loopback port is free |
| Port taken while the proxy is down | One user affected; detected on next start if the other listener is still there; port moved, secret retired | All users affected (one well-known port); not detected |
| Where tokens are in memory | The user's own process | The user's agent, and in transit through the SYSTEM service |
| Machine-wide config trusted only if admin-controlled | Checked at every load (owner, permissions, links) | Checked at every load by the service, the agent and the command line (owner, permissions, links); the installer also sets and verifies the folder's permissions |
| Upstream must be HTTPS | Yes (loopback excepted); certificate verification can be disabled with a logged warning | Yes, without exception; certificate verification cannot be disabled |
| Secrets kept out of logs | Redaction filter, tested | Redaction filter and query-stripped log targets, tested |
| Resource limits against other users | Other users can open a connection but are refused at the first gate, before any request body is read; the cost falls on that one user's proxy | Body cap, framing validation, client header and body deadlines, enforced agent timeout, per-user connection cap and a global cap; load is bounded, not eliminated, because the service is shared |
| Automated tests | 190 (189 pass; 1 is skipped when not elevated), including tests that each fail if their control is removed; plus CI jobs that install and uninstall a built package (also as a standard account, and over 0.3.0) and sign in against a stand-in identity provider | 131 unittest tests, plus a 170-check PowerShell self-test of the installer helpers (137 without the optional Python- and wheel-based checks); no two-user test, and the installer scripts themselves are not run |
| Installer and build | No administrator; hash-pinned build dependencies | Administrator; trusted-executable checks, protected folders with read-back verification, hash-pinned agent lock, wheel-only service environment; not run end to end |
| Central control point for administrators | Optional machine-wide config; no central process to monitor | One service to monitor, restart and log from |

**Reading of the comparison.** The service design's real advantage is operational: one
process, one log, one place to manage. Its cost is that a privileged process handles untrusted
input from every user, which raises the bar its code has to meet. Release 0.2.0 closes the
gaps that were most directly exploitable (browser access, shared port binding, unbounded
requests, untrusted configuration and installer inputs, weak upstream TLS), but its remaining
limits (section 2.9) follow from the architecture: a single shared well-known port, no second
factor, and a SYSTEM process in the path of every token. The per-user design gives up the
central process and in return removes the privileged component altogether, so the worst case
of any defect is bounded to one user.

---

## What has not been verified

For either design:

- Sign-in against a real Entra ID tenant (interactive, broker/WAM, or device code).
- Requests through a real Azure AI Gateway or API Management instance.
- Behaviour on a real multi-user Remote Desktop Session Host with two real accounts. The
  cross-user checks are tested with the real Windows APIs for the current user and with
  simulated identities for the "other user".
- Code signing (the executables and scripts are not signed).

Specific to EntraGate:

- `Setup.cmd` itself, sign-in during Setup, a real Windows logon (the registered autostart
  command is run directly instead), and installation by a standard (non-administrator)
  account. The CI job `package-setup-e2e` builds the package from the lock file and runs the
  installer without sign-in, a second install over the running proxy, the control commands
  and `Uninstall.cmd` on a hosted runner whose account is an administrator.

Specific to azure-ai-gatekeeper 0.2.0:

- The installer, uninstaller and logon-task scripts have never been run end to end. They are
  parse-checked under Windows PowerShell 5.1 and PowerShell 7 in CI, and their helper
  functions are tested against temporary folders (170 checks).
- The native pywin32 service wrapper (the alternative to NSSM) has no automated test.
- MSAL sign-in is not exercised by its tests or CI; a fake token provider is used.
- Pipe-owner verification and the anonymous impersonation level are confirmed by code
  inspection, not by a dedicated test; the 512 KiB frame cap has no oversize test.

A short pilot on a real session host — two accounts, one real tenant, one real gateway —
would close most of this list and is recommended before a wider roll-out.
