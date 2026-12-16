# Edge cases and how they are handled

This document lists the unusual, hostile or simply awkward situations that the software
has to cope with, and states for each one what happens and where that behaviour lives in
the code. It complements [SECURITY_CONTROLS.md](SECURITY_CONTROLS.md), which is organised
by control; this one is organised by situation.

It covers two projects that solve the same problem in different ways:

- **Part 1: EntraGate** (this repository) - one unprivileged proxy per Windows user.
- **Part 2: azure-ai-gatekeeper** - one service running as LocalSystem, plus a small agent
  per user.

Both run on multi-user Windows hosts (Remote Desktop Session Hosts, Azure Virtual Desktop,
shared workstations) where `127.0.0.1` is shared by every signed-in user. The situations
below are therefore mostly about one question: *what can a different local user, a web
page, or a broken program do to a listener on loopback?*

Conventions used in the tables:

- **Handled** means the code has a specific behaviour for the situation and an automated
  test asserts it.
- **Limit** means the situation is known and is *not* fully handled; the row says what is
  left and why.
- Everything is described at design level. Test names refer to the `tests/` directory of
  the project the part belongs to.

---

## Part 1: EntraGate

Every request passes four gates, in this order, before a token is fetched: caller's Windows
identity, `Host` header, `Origin` header, per-user URL secret. A request that fails a gate
is answered locally and nothing is sent upstream.

### 1.1 Who is calling

| Situation | What happens | Code | Test |
|---|---|---|---|
| A different Windows user on the same host connects to the port | 403 `peer_sid_mismatch`, connection closed. The owner of the connecting socket is looked up in the kernel TCP table and compared with the proxy's own user. | `proxy._gate_middleware`, `win_peer_auth.WindowsPeerVerifier.verify_peer` | `test_other_terminal_server_user_is_blocked_with_403`, `test_blocks_different_user_sid` |
| The caller's process cannot be opened or identified (protected process, already exited, no table row) | Treated as "not this user": refused. Unknown never means allowed. | `win_peer_auth.verify_peer` | `test_blocks_when_open_process_denied`, `test_blocks_missing_tcp_table_row` |
| The connection does not come from a loopback address | Refused; the listener only ever binds `127.0.0.1`, and the configuration loader rejects any other bind host. | `win_peer_auth.verify_peer`, `config.parse_config_dict` | `test_blocks_non_loopback_ip`, `test_rejects_non_loopback_bind_host` |
| Same user, but from a different Remote Desktop session, with `strict_session_id` on | Refused like any other caller, with one exception: it may ask for the instance proof (which reveals nothing), so that a command line in the second session can tell the proxy is running instead of starting another one. | `proxy._gate_middleware` | `test_strict_session_id_blocks_same_user_different_rds_session`, `test_same_user_in_another_session_gets_the_proof_but_nothing_else` |
| The socket was created by one process and is used by another (inherited or duplicated handle) | The TCP table names the creating process, so the identity check alone is not a strong proof. This is why the URL secret, not the identity check, is the authorisation boundary. | `proxy` module docstring, gate 4 | `test_requests_without_the_url_secret_are_rejected` |
| A web page in the user's own browser calls the port (the browser *is* this user) | Refused by the `Origin` gate: `http`/`https` origins and `null` are rejected unless the exact origin is allow-listed. | `proxy._origin_allowed` | `test_browser_origins_are_rejected_unless_allow_listed` |
| A web page reaches the port under its own host name (DNS rebinding) | Refused by the `Host` gate: only `127.0.0.1:<port>` and `localhost:<port>` are accepted. | `proxy._host_allowed` | `test_dns_rebinding_host_header_is_rejected` |
| A browser extension calls the port | Refused like a web page (extension schemes are on a deny list) unless its exact origin is allow-listed. | `proxy.BROWSER_EXTENSION_SCHEMES` | `test_browser_extension_origins_are_refused_unless_allow_listed` |
| A desktop application's embedded web view calls the port (`vscode-webview://` and similar) | Passes the `Origin` gate, still needs the URL secret. | `proxy._origin_allowed` | `test_browser_origins_are_rejected_unless_allow_listed` |
| The `Origin` header is not a parseable origin | 403, not a server error. | `proxy._origin_allowed` | `test_unparseable_origin_is_refused_with_403_not_a_server_error` |
| An allowed origin sends a CORS pre-flight | Answered locally with 204 after all four gates; the grant names that one origin, never `*`. Refused origins and callers without the secret get no CORS headers, and CORS headers sent by the upstream are always removed. | `proxy._on_response_prepare` | `test_cors_is_answered_only_for_origins_that_pass_every_gate`, `test_upstream_cors_headers_never_reach_the_caller` |
| The caller passes the first three gates but has no secret, or a wrong one | 403 `url_secret_required`. The comparison is constant-time and done on the raw request target, not by the router. The path is not logged. | `proxy.split_local_target` | `test_requests_without_the_url_secret_are_rejected`, `test_split_local_target_strips_only_an_exact_secret_segment` |
| Another program running as the same user knows the URL | Allowed. Programs of the same user are inside the trust boundary by design. | - | **Limit** (by design) |

### 1.2 The URL secret

| Situation | What happens | Code | Test |
|---|---|---|---|
| First run, no secret yet | A 256-bit secret is created, encrypted with DPAPI for the current user and written atomically; an existing file is never overwritten by creation. | `win_env.load_or_create_url_secret`, `win_env._new_secret_file` | `test_secret_is_created_once_and_stays_stable`, `test_creating_the_secret_leaves_no_temp_files_and_never_overwrites`, `test_secret_is_not_stored_in_plaintext` |
| Two processes create the secret at the same moment | Exactly one file wins; the other process reads the winner's secret. | `win_env.load_or_create_url_secret` | `test_creating_the_secret_leaves_no_temp_files_and_never_overwrites` |
| The secret file is damaged or cannot be decrypted | Ordinary commands stop with an error. Only `serve` replaces it, because replacing it invalidates every URL already handed out. | `win_env._read_url_secret`, `UrlSecretError` | `test_corrupt_secret_file_is_replaced_only_by_serve` |
| The secret file exists but cannot be opened right now (locked, transient I/O error) | Never replaced, not even by `serve`: the stored secret may be perfectly good. | `win_env._read_url_secret` | `test_secret_file_that_cannot_be_opened_is_never_replaced_not_even_by_serve` |
| A secret shorter than 32 characters is supplied | The proxy refuses to start with it. | `proxy.EntraGateApp.__init__` | `test_short_url_secret_is_refused` |
| The user rotates the secret while the proxy runs | The running proxy switches immediately; the old URL stops working at once; the new URL is republished. | `proxy._handle_rotate_secret` | `test_rotation_takes_effect_immediately_on_the_running_proxy` |
| Rotation succeeds but the new URL cannot be published | Rotation is still reported as done (it is); the response says publishing failed. | `proxy._handle_rotate_secret` | `test_rotation_succeeds_even_if_publishing_the_new_url_fails` |
| Rotation is requested while something that did not prove itself is on the user's port | Refused without changing anything: an unproven listener might be the user's own busy proxy, which would keep accepting the old URL. `--force` overrides. A listener known to belong to another user does not block rotation. | `cli._cmd_rotate_secret` | `test_rotate_secret_refuses_while_an_unproven_listener_may_be_my_proxy`, `test_rotate_secret_with_force_replaces_the_secret_despite_an_unproven_listener`, `test_rotate_secret_replaces_the_secret_when_another_user_holds_the_port` |
| The secret would appear in a log line (request path, exception text, traceback, library message) | Replaced with `<url-secret>` by a filter on every log handler; blocked requests are logged without their path; the access log is off. | `logsafe` | `test_url_secret_and_credentials_never_reach_the_log`, `test_redacting_filter_removes_a_registered_secret_from_traceback_text` |
| `status` output is pasted into a ticket or chat | It contains the address but never the secret. Only `env` prints the full URL. | `cli._cmd_status` | `test_status_never_shows_the_private_url_or_secret` |
| The full URL has to be readable by harnesses | It is stored in plain text in `runtime.json`, `published_env.json` and the user's environment, all readable only by that user. | `win_env` | **Limit** (inherent: harnesses read it from the environment) |

### 1.3 The port and "is that my proxy?"

| Situation | What happens | Code | Test |
|---|---|---|---|
| Another program wants to share the proxy's port | Impossible: the socket is bound with exclusive address use. | `proxy.bind_exclusive_loopback_socket` | `test_exclusive_loopback_socket_blocks_port_hijack` |
| A second `serve` is started | The first proxy proves itself and the second exits; binding happens before any investigation, so two starts cannot both win. | `proxy.run_proxy_server` | `test_second_start_is_refused_while_the_first_is_running` |
| Something is listening on the user's port and the command line must decide whether it is the user's proxy | It sends a random nonce; only a process holding the secret can answer with the right HMAC. The secret itself is not sent. The answer is bound to the port, so an answer relayed from elsewhere does not verify. | `instance.probe_own_instance` | `test_running_proxy_proves_itself_without_being_sent_the_secret`, `test_proof_is_bound_to_the_secret_and_the_nonce` |
| The listener gives no proof | Three states are kept apart: free, proven, occupied-but-unproven. "No proof" is never treated as "nothing there". | `instance.inspect_port` | `test_inspect_port_tells_free_proven_and_unproven_ports_apart` |
| The listener answers very slowly, one byte at a time | The probe has one deadline for the whole exchange and gives up. | `instance._loopback_request` | `test_probe_gives_up_on_a_listener_that_trickles_bytes_forever` |
| Checking whether a port is in use | The listener table is read; the port is not test-bound (a test bind would itself briefly occupy it). | `instance.port_has_listener` | `test_port_checks_read_the_listener_table_and_never_bind_the_port` |
| At start, the usual port is held by another user's process (or one that cannot be identified) | The proxy moves to another port, **replaces the URL secret** (harnesses with the old URL would send it to that process), and logs a warning that says so. | `proxy.run_proxy_server` | `test_usual_port_held_by_another_program_moves_the_proxy_and_retires_the_secret` |
| At start, the usual port is held by one of the user's own programs | The proxy moves and keeps the secret (nobody else received anything). | `proxy.run_proxy_server` | `test_usual_port_held_by_my_own_other_program_moves_the_proxy_and_keeps_the_secret` |
| The usual port cannot be bound although nothing listens on it (reserved range) | The proxy moves and says why. | `proxy.run_proxy_server` | covered by the move logic above |
| A fixed `server.port` is configured and unavailable | The proxy fails with an explanation instead of moving; the secret is replaced only if the holder is not the user. | `proxy.PortUnavailableError` | `test_fixed_port_in_use_fails_instead_of_moving`, `test_fixed_port_held_by_my_own_other_program_fails_and_keeps_the_secret` |
| Another user's process listens on **all** addresses at the same port | A loopback bind does not conflict with it, so the bind succeeds; the proxy therefore checks the listener table after binding, and treats such a listener like a foreign holder of the port (move, replace the secret, or fail if the port is fixed). | `win_peer_auth.wildcard_listener_owner` | `test_all_address_listener_of_another_user_moves_the_proxy_and_retires_the_secret`, `test_fixed_port_with_another_users_all_address_listener_fails`, `test_all_address_listener_of_my_own_changes_nothing` |
| The proxy is **not running** and another user's process takes the port | A harness started in that window sends its first request (gateway API key and URL secret) to that process. An Entra ID token is never exposed this way, because tokens are added by the proxy and never leave it towards a client. If the process is still there at the next start, the case above applies. If it has gone, nothing can be detected. | - | **Limit** |
| `runtime.json` is left over from a crash or describes an old secret | It is trusted only if it matches the current secret; otherwise the URL is rebuilt. | `cli._cmd_env` | `test_env_ignores_a_stale_runtime_file` |
| The ephemeral port range overlaps the proxy's range | The default range stays below it. | `win_env` | `test_default_port_range_stays_below_windows_ephemeral_ports` |

### 1.4 Control commands (`stop`, `restart`, `rotate-secret`)

| Situation | What happens | Code | Test |
|---|---|---|---|
| The command line sends a command to something that is not the user's proxy | It cannot: each command repeats the proof first, and the command is authorised with an HMAC over the action, the port and a one-time challenge issued with that proof. The URL secret is not part of any request the command line makes. | `instance._control` | `test_impostor_listener_fails_the_instance_proof_and_never_sees_the_secret` |
| A control request is captured and sent again | Refused: a challenge is valid once, for 30 seconds. | `proxy._handle_control` | `test_an_accepted_control_request_cannot_be_sent_again`, `test_challenges_expire_and_asking_for_more_does_not_cancel_one` |
| A valid authorisation for one action is used for the other | Refused: the action is part of what is authenticated. | `instance.compute_control_mac` | same test |
| Someone requests proofs in a loop, to use up memory or to cancel the challenge a command is about to use | Neither works: a challenge carries its own expiry and a tag only the proxy can make, so issuing one stores nothing. Only challenges already used by a holder of the secret are remembered, until they expire. | `proxy._issue_challenge`, `proxy._challenge_expiry` | `test_challenges_expire_and_asking_for_more_does_not_cancel_one` |
| A caller the first gate refuses (same user, other session, `strict_session_id` on) presents a correctly authorised command | Refused at the first gate; being allowed to ask for the proof does not extend to commands. | `proxy._gate_middleware` | `test_control_commands_are_refused_for_a_caller_the_peer_gate_refuses` |
| The old form of the control endpoints (secret in the path) is called | 404; it no longer exists. | `proxy._handle_entry` | `test_rotation_succeeds_even_if_publishing_the_new_url_fails` |
| `stop` is run while responses are still streaming | The listener closes first; in-flight responses get up to 30 seconds; `stop` waits for the process itself to end and reports failure if it does not. The wait is tied to that process, not to its PID number. In a single-file packaged build the proxy is the child of a small launcher process, which ends a moment after it. | `cli._cmd_stop`, `instance.ProcessExitWaiter` | Parts: `test_shutdown_request_stops_the_proxy_cleanly`, `test_exit_waiter_follows_the_process_it_was_opened_for`. The command as a whole is exercised by a real-process run, not by a unit test. |
| The command line is newer than the running proxy | The command fails and names both versions. | `cli._version_hint` | - |

### 1.5 Forwarding requests

| Situation | What happens | Code | Test |
|---|---|---|---|
| The path contains `.` or `..` segments, including percent-encoded (several layers), backslash and `;parameter` forms | 400 before a token is fetched. The path is otherwise forwarded byte for byte, so nothing is left for the gateway to normalise into a traversal. | `proxy.has_dot_segment` | `test_dot_segments_are_rejected_before_touching_tokens_or_upstream`, `test_has_dot_segment_sees_through_disguised_traversal` |
| Ordinary names that contain dots (`model-1.5`, `file.json`) | Allowed. | `proxy.has_dot_segment` | `test_has_dot_segment_allows_ordinary_dotted_names` |
| Encoded slashes, question marks or other reserved characters in the path or query | Reach the upstream unchanged. | `proxy._handle_proxy` | `test_encoded_path_and_query_reach_upstream_unchanged` |
| A request names the proxy's own management paths, in any spelling | Never forwarded; exact spellings are served locally, look-alikes get 404. | `proxy._handle_entry` | `test_management_namespace_is_never_forwarded_upstream`, `test_management_namespace_look_alikes_are_404_and_never_forwarded` |
| The harness sends no API key although one is required | 401 before a token is fetched (so no sign-in window opens for a request that cannot succeed). | `headers.build_upstream_request` | `test_missing_api_key_raises_when_required` |
| The API key arrives in a query parameter | Moved to the configured header and removed from the URL. | `headers.strip_query_params_raw` | `test_gemini_query_param_key_extracted_and_stripped_from_url` |
| Hop-by-hop headers, or headers named by `Connection` | Not forwarded in either direction. | `headers` | `test_hop_by_hop_and_connection_nominated_headers_stripped` |
| A route prefix matches only part of a path segment (`/openai` vs `/openai-evil`) | No match. | `headers.resolve_upstream_url` | `test_route_matching_respects_segment_boundaries` |
| The request body is larger than `server.max_request_body_mb` | 413. With a declared length this happens before a token is fetched; a body without one is cut off when it passes the limit, and the upstream never receives more than the limit. (If the upstream has already answered by then, the harness receives that answer.) | `proxy._handle_proxy` | `test_request_bodies_over_the_limit_are_refused` |
| A WebSocket upgrade is requested | 501 with an explanation; WebSocket relaying is not implemented, and silently forwarding a plain request instead would confuse the client. | `proxy._handle_proxy` | `test_websocket_upgrade_is_refused_with_a_clear_error` |
| The upstream answers with a redirect | Passed back to the harness, not followed (a token is never sent to a redirect target). | `proxy._send_upstream` | - |
| The upstream cannot be reached, or times out | 502 that names only the kind of failure; host names and addresses go to the log only. | `proxy._handle_proxy` | `test_unreachable_upstream_gives_502_without_revealing_its_address`, `test_upstream_read_timeout_gives_502_that_names_the_timeout` |
| The upstream connection breaks in the middle of a streamed response | The connection to the harness is reset, so the harness sees a failed response rather than a short one that looks complete. | `proxy._handle_proxy` | `test_upstream_failure_mid_stream_is_not_reported_as_a_complete_response` |
| A request line is malformed | The HTTP library answers 400 and echoes the line to its sender; the log entry is reduced to one line without the raw request. | `logsafe.MalformedRequestFilter` | `test_malformed_request_lines_never_put_the_url_secret_in_the_log` |

### 1.6 Tokens

| Situation | What happens | Code | Test |
|---|---|---|---|
| Microsoft Entra ID cannot be reached when a token is needed (no network, a refusing proxy, DNS or TLS failure, or an HTTP 5xx answer from the sign-in service) | 503 `entra_unreachable` in JSON; nothing is forwarded. The answer and the log warning name only the kind of failure, not proxy addresses or URLs. | `auth.EntraTokenProvider.get_access_token_sync`, `proxy._handle_proxy` | `test_unreachable_entra_is_a_clear_error_without_the_network_detail`, `test_unreachable_entra_gives_503_json_and_nothing_is_forwarded` |
| Sign-in fails for a reason that is not the network (a tenant or authority the sign-in library rejects, a scope it does not allow, a token cache that cannot be written, a sign-in window that timed out) | 401 `entra_auth_error` that says what failed (one bounded line), so a configuration mistake is not presented as a network problem. A sign-in page or proxy that answers in place of Entra ID can look like a tenant error; the message says to check for one. | `auth._as_authentication_error` | `test_other_sign_in_failures_are_reported_as_what_they_are_not_as_a_network_problem` |
| Nobody is signed in and automatic sign-in is off | 401 `entra_auth_error`, decided from the local token cache alone; Entra ID is not contacted. | `auth.EntraTokenProvider._acquire_silent_locked` | `test_nobody_signed_in_is_answered_without_contacting_entra` |
| The user signs in (`entragate login`, `Sign-In.cmd`) or signs out (`entragate logout`) in another process while the proxy runs | The proxy takes it over at its next request or status check: it notices that the token cache file changed (time and size) and reads it again. No restart is needed. Two processes that both refresh at the same moment can still overwrite each other's cache file; the next sign-in or refresh repairs it. | `auth.EntraTokenProvider._reload_if_changed_locked` | `test_a_running_proxy_takes_over_a_sign_in_saved_by_another_process`, `test_a_running_proxy_takes_over_a_sign_out_or_account_switch_from_another_process`, `test_an_unchanged_cache_file_is_not_read_again`, `test_signed_in_requests_streams_and_401_replay_through_the_proxy`; CI job `package-setup-e2e` |
| The access token expires while the proxy runs | The sign-in library treats a token with less than 5 minutes left as expired; the next request gets a new one with the refresh token, without user interaction, and the upstream receives the new token. | `auth.EntraTokenProvider._acquire_silent_locked` | `test_token_expiry_refresh_refused_refresh_token_and_sign_in_again_through_the_proxy` (real sign-in library, stand-in identity provider); CI job `package-setup-e2e` |
| The identity provider refuses the refresh token (revoked, expired, password changed) and automatic sign-in is off | 401 `entra_auth_error` in JSON straight away, telling the user to run `entragate login`; nothing is forwarded and the proxy starts no sign-in. The sign-in library keeps the refused refresh token (it may still work for another scope) but remembers the identical refused request for 60 seconds, so the identity provider sees at most one attempt per minute from the proxy. `entragate login` or `Sign-In.cmd` in another process restores service without restarting the proxy. Until then, `status` and the health endpoint still report the account as signed in. | `auth.EntraTokenProvider.get_access_token_sync`, `proxy._handle_proxy` | same test; CI job `package-setup-e2e` |
| The upstream answers 401 because the token is stale | One forced refresh, then the request is replayed once. | `proxy._send_upstream` | `test_end_to_end_openai_anthropic_sse_and_401_retry`, `test_signed_in_requests_streams_and_401_replay_through_the_proxy` (real sign-in library, stand-in identity provider); CI job `package-setup-e2e` |
| A streamed response (Server-Sent Events) | Each piece is passed on as it arrives, not collected first. | `proxy._send_upstream` | `test_signed_in_requests_streams_and_401_replay_through_the_proxy`; CI job `package-setup-e2e` (the stand-in upstream sends the next event only after the previous one has come out of the proxy) |
| The upstream answers 401 because the **API key** is wrong | No refresh: a new token cannot fix it, and refreshing would hit the identity provider on every such request. | `proxy._is_token_related_401` | `test_401_for_a_bad_subscription_key_does_not_force_a_token_refresh` |
| Many requests get a 401 at once | They share one forced refresh; further forced refreshes wait 30 seconds; requests inside that window are replayed with the newest token instead of failing. | `proxy._claim_forced_refresh` | `test_forced_token_refresh_is_rate_limited`, `test_concurrent_401s_share_one_forced_refresh_and_all_succeed` |
| An interactive sign-in is open while `status` or the health endpoint is called | They answer immediately and report "busy"; they do not wait for the sign-in. | `auth.EntraTokenProvider.get_status` | `test_status_does_not_block_while_an_interactive_login_holds_the_lock` |
| `status` is run without network | Works from the local cache. | `auth` | `test_status_reports_signed_out_without_touching_the_network` |
| The token cache file is copied to another account or machine | Useless there: it is DPAPI-encrypted for the user with additional entropy. | `auth.DPAPITokenCacheStore`, `dpapi` | `test_dpapi_wrong_entropy_fails`, `test_dpapi_corrupted_ciphertext_fails` |
| A token would be returned to a client | Never: tokens are only added to upstream requests. The harness's own `Authorization` header is consumed as the API key. | `headers.build_upstream_request` | `test_openai_bearer_key_remapped_to_apim_and_jwt_injected` |

### 1.7 Configuration

| Situation | What happens | Code | Test |
|---|---|---|---|
| A `config.toml` lies in the current directory | Ignored; the current directory is never searched (it may belong to someone else's project). | `config.discover_config_path` | `test_current_directory_is_never_searched` |
| The machine-wide config could have been written by a non-administrator | Ignored, and `status` says so. It is used only if it and its folders are owned by Administrators/SYSTEM, writable by them alone, not reached through a link, and the file has a single hard link. | `win_acl.admin_control_problem` | `test_untrusted_machine_config_is_ignored`, `test_machine_config_created_by_a_standard_user_fails_the_real_acl_check`, `test_hard_linked_file_is_rejected`, `test_junction_or_symlink_is_rejected`, `test_missing_file_fails_closed` |
| The upstream URL is `http://`, malformed, or has no host | Configuration error. Plain `http` is accepted for loopback upstreams only. | `config` | `test_rejects_insecure_or_malformed_upstream`, `test_plain_http_is_allowed_for_loopback_upstreams_only` |
| The bind host is not `127.0.0.1` | Configuration error. | `config` | `test_rejects_non_loopback_bind_host` |
| An environment-variable template uses an unknown placeholder | Configuration error at load time, not a crash at publish time. | `config` | `test_env_export_templates_with_unknown_placeholders_are_a_config_error` |
| `serve --port` is outside 1024..65535 (and not 0) | Refused. | `cli._cmd_serve` | - |
| `server.max_request_body_mb` is negative, fractional or not a number | Configuration error. | `config` | `test_request_body_limit_must_be_a_whole_non_negative_number` |
| TLS verification is switched off in the config | Allowed, with a warning in the log at every start. | `proxy._build_ssl_context` | **Limit** (explicit operator choice) |

### 1.8 Install, uninstall, build

| Situation | What happens | Code | Test |
|---|---|---|---|
| Setup is run again over an existing installation, with its proxy running | The existing config is kept (also when the package brings another one); only this installation's own processes are stopped; the new proxy has the same port and the same URL secret. | `packaging/install-user.ps1` | CI job `package-setup-e2e` |
| Setup of this version is run over a running 0.3.0 installation (upgrade) | The 0.3.0 proxy is stopped and the new one started: one proxy, the new version (as the running proxy reports it), the same port and URL secret, the config kept (the new package's bundled config is not used), the `Path` entry once, the installed files replaced. | `packaging/install-user.ps1` | CI job `package-upgrade-e2e` (0.3.0 built from its release commit) |
| Setup and Uninstall by a standard (non-administrator) account | Work without administrator rights: everything goes to that account's own `%LOCALAPPDATA%` and `HKCU`, and the proxy runs as that account. Another account (here an administrator) is refused at the peer-SID gate even with the right URL secret, and cannot get the instance proof either. | `packaging/install-user.ps1`, `packaging/uninstall-user.ps1` | CI job `package-standard-user-e2e` |
| The user logs on to Windows (a real interactive logon) | Explorer starts the `HKCU\...\Run` entry that Setup registered: one proxy, the windowless `entragate-bg.exe serve`, in the new session and under the user's SID, on the same port with the same URL secret. It ends when the user logs off. | `win_env.install_hkcu_autostart` | CI job `package-standard-user-e2e` (a Remote Desktop session from the runner to itself as the standard account, see section 1.9) |
| The account has no `HKCU\...\Run` key yet (it has never signed in interactively) | The key is created; registering autostart does not fail. | `win_env.install_hkcu_autostart` | `test_autostart_is_registered_when_the_user_has_no_run_key_yet`; CI job `package-standard-user-e2e` (the throwaway account's new profile has no Run key); the other jobs log whether the runner account had one |
| The user `Path` already contains the entry, written with quotes, a trailing backslash or `%VAR%` | Recognised: no duplicate on install, removed on uninstall. Every other entry is written back unchanged and the registry value type is kept. | `Add-UserPathEntry`, `Remove-UserPathEntry` | CI job `package-setup-e2e` (a quoted entry, a `%VAR%` entry and the bin folder with a trailing backslash; `REG_EXPAND_SZ` and `REG_SZ`) |
| Uninstall | Stops the proxy, removes autostart, the token cache, published environment variables and the `Path` entry, and deletes `%LOCALAPPDATA%\entragate` with everything in it (program files, config, URL secret, logs). Nothing is kept. | `packaging/uninstall-user.ps1` | `test_published_env_names_are_recorded_for_uninstall`; CI jobs `package-setup-e2e` (after a sign-in, so with a real token cache), `package-standard-user-e2e`, `package-upgrade-e2e` |
| `Uninstall.cmd` is started from the installed bin folder, which it is about to delete | It leaves that folder first (a folder that is some program's current directory cannot be removed) and does not read from its own file afterwards. A command prompt it was typed into closes when it is done. | `packaging/Uninstall.cmd`, `packaging/uninstall-user.ps1` | CI job `package-setup-e2e` (started with the bin folder as working directory, as a double-click does) |
| Another program still has its current directory in the install folder during Uninstall (a terminal opened there) | Everything else is removed; the folder that is in use stays, and Uninstall says so and ends with an error instead of reporting success. | `packaging/uninstall-user.ps1` | - |
| A dependency is replaced upstream after release | The build installs third-party packages only from a lock file with hashes, and builds the project itself with the pinned build tool rather than one fetched at build time; a package that does not match fails the build. | `requirements/build.lock`, `scripts/build-package.ps1` | CI lock-install step |
| The executables are downloaded and run | They are not code-signed. | - | **Limit** |

### 1.9 What EntraGate has not been tested against

The automated tests and the real-process smoke run use a stand-in upstream and a stand-in
token source; two tests (`tests/test_device_code_sign_in.py`) use the real sign-in library
against a stand-in identity provider. The following have not been exercised: sign-in
against a real Entra ID tenant, a real Azure AI Gateway, and two real users on one session
host. (The package itself has been built from the lock file and its executables run in
isolation: start, status, the gates, the limits, rotate, restart, stop and the port-in-use
cases.)

Four CI jobs work with the built package on hosted Windows runners. `build-package` builds
it once with `scripts/build-package.ps1`; the other three install it. They use made-up
tenant and client IDs and stand-ins on loopback only; nothing is sent to Microsoft Entra
ID or to a gateway. The URL secret, the stand-in tokens and the throwaway account's
password are never written to the job log; secrets are compared by their SHA-256.

**`package-setup-e2e`** (`scripts/e2e/package_setup_e2e.py`, as the runner's administrator
account):

1. checks the zip against its `.sha256`, unpacks it, puts a `config.toml` next to
   `Setup.cmd`, and runs the installer the way `Setup.cmd` starts it, with the installer's
   `-SkipLogin` switch
   (`powershell.exe -NoProfile -ExecutionPolicy Bypass -File install-user.ps1 -SkipLogin`).
   It then checks the installed files, the user `Path` (see section 1.8), the autostart
   entry, that exactly one proxy runs, `entragate status`, the published environment
   variables, the health endpoint, the refusals for a missing or wrong secret, a bad
   `Host` and a web-page `Origin`, and that a forwarded request is answered with
   `401 missing_api_key` or, with a key, `401 entra_auth_error`, with nothing reaching the
   upstream;
2. runs the installer again over the running proxy and checks that an edited config is
   kept, that one proxy runs, and that port and URL secret are unchanged;
3. runs `rotate-secret`, `restart`, `stop`, the registered autostart command line, and
   `start` (twice) from the installed folder;
4. signs in and sends requests through the installed proxy. The config is changed the way
   an administrator would change it (edit `config.toml`, then `entragate restart`): the
   existing `azure_ad.authority` setting points at a stand-in identity provider, `auth_mode`
   is `device_code`, and the upstream is a stand-in that records what it receives. The
   stand-in identity provider (`scripts/e2e/stand_ins.py`) serves HTTPS on loopback in the
   shape of an AD FS authority (`https://127.0.0.1:<port>/adfs`: discovery, device
   authorization and token endpoints), approves every device code on its second poll and
   issues random, unsigned JWT-shaped tokens. Its certificate comes from a certificate
   authority made for the run, which is trusted only through `REQUESTS_CA_BUNDLE` in the
   environment of the commands the job starts (the proxy inherits it from
   `entragate restart`); nothing is added to a certificate store. The installed
   `Sign-In.cmd` (`entragate login --force`) signs in while the proxy is running, and the
   job checks: one device-code grant, all sign-in traffic to the configured authority, the
   token cache written DPAPI-encrypted, a second `entragate login` that reuses the cached
   session, and that the running proxy takes the sign-in over without a restart. Through
   the proxy it then checks that the upstream receives `Authorization: Bearer` with the
   issued token; that the harness's API key (as a bearer token, as `x-api-key`, or in the
   query string) arrives as `api-key` and `Ocp-Apim-Subscription-Key` and nowhere else, and
   is removed from the URL; that the body is unchanged and the URL secret stripped; that
   no token comes back to the harness; that Server-Sent Events arrive one at a time (the
   stand-in sends the next event only after the previous one has come out of the proxy);
   and that a `401` with a Bearer challenge from the upstream causes exactly one refresh
   grant and one replay with the new token and the same body, after which the new token
   is used without another grant. `proxy.log` must contain neither the URL secret nor any
   token. Then, through the same running proxy and with `auto_interactive_login = false`:
   `Sign-In.cmd` signs in again and the stand-in now issues access tokens that the sign-in
   library caches for 20 seconds (it treats a token with less than 5 minutes left as
   expired). After that time the next request is answered `200` with a new token obtained
   with the refresh token from the sign-in: one refresh grant, no device-code grant, and
   the upstream receives the new token. The stand-in then revokes the refresh tokens it has
   issued; once the token has expired again, requests are answered at once with
   `401 entra_auth_error` in JSON telling the user to run `entragate login`, nothing is
   forwarded and the proxy starts no sign-in of its own. `entragate login` (device code)
   then restores service: the next request is answered `200` with the token of that
   sign-in, by the same proxy process. `proxy.log` records the refused requests and
   contains no token, device code, API key or URL secret (the same check as above,
   covering every token issued in this part too);
5. runs `Uninstall.cmd` from the installed bin folder and checks that processes, the
   install folder (with the real token cache), the `Path` entry, the autostart entry and
   the published variables are gone and the other `Path` entries are intact; then runs it
   once more from the unpacked package, where there is nothing left to remove.

**`package-standard-user-e2e`** (`scripts/e2e/standard_user_e2e.py` and
`standard_user_agent.ps1`) creates a throwaway local account that is a member of Users
only, with a random password, and runs as that account, through a scheduled task registered
with its password ("run whether the user is logged on or not", run level Limited):
`install-user.ps1 -SkipLogin` from the unpacked package, started as `Setup.cmd` starts it,
and later the installed `uninstall-user.ps1`, started as `Uninstall.cmd` starts it. Task
Scheduler loads the account's own profile, so the account's own `HKCU`, `%LOCALAPPDATA%`
and DPAPI are used. The job checks that the account's token carries neither the
Administrator role nor the Administrators group; the installed files, config, `Path`,
autostart entry and `ENTRAGATE_URL` in that account's profile and hive; that the account's
`entragate status --json` and its own health request through its URL succeed; and, from
the runner's administrator account, that the proxy processes run under the standard
account's SID, that the proxy refuses the administrator's request **with** the correct URL
secret (`403 peer_sid_mismatch`) and its request for the instance proof, that the
administrator's own `HKCU` and `%LOCALAPPDATA%` are untouched, and that Uninstall restores
the account's `Path` and removes everything else.

Between Setup and Uninstall the same job signs the standard account in for real, with
Remote Desktop from the runner to itself, and watches its autostart entry
(`scripts/e2e/real_logon.py`). The proxy that Setup started is stopped first. The job adds
the account to Remote Desktop Users, allows saved credentials for `TERMSRV/*`, puts the
account's password into the runner account's Credential Manager through the API (not on a
command line) and starts the built-in client, `mstsc /v:127.0.0.2`. The client refuses
`localhost` and `127.0.0.1`, but the Remote Desktop listener accepts the whole loopback
range, so this is an ordinary Remote Desktop logon with Network Level Authentication:
Winlogon, userinit and Explorer run for the account. (Hosted runners already allow Remote
Desktop connections; nothing on the listener side had to be switched on.) From the
administrator account the job checks that a new active session exists for the account;
that exactly one proxy runs in that session, under the account's SID, as
`entragate-bg.exe serve` from the account's bin folder; that its parent is the account's
`explorer.exe` in that session (Explorer runs the `Run` entries; the job starts nothing in
the session); that it refuses the administrator at the peer-SID gate; and, as the account,
that `status --json` reports that process and the health request through the account's
URL is answered `200` with the same port and URL secret as at Setup. It then logs the
session off and checks that the session and the proxy are gone. If no session can be
opened (a second attempt is made with Network Level Authentication switched off), the job
fails and logs the client's dialogs, the Remote Desktop and logon events and a screenshot.

**`package-upgrade-e2e`** (`scripts/e2e/upgrade_e2e.py`) builds the 0.3.0 package from its
release commit (`b37d562`; there is no release tag) with that commit's own build script,
installs it, then runs this version's installer over the running 0.3.0 proxy. It reads
the running version from the proxy's instance proof (which also proves that the proxy
holds the URL secret) and checks one proxy, version 0.3.0 before and this version after,
the same port and URL secret, the config kept, the `Path` entry once, and a clean
Uninstall. 0.3.0 cannot register autostart for an account without an `HKCU\...\Run` key
(fixed in 0.3.1); if the runner account has none, the job creates the empty key first, as
every interactively used account has it.

How these runs differ from a real deployment:

- `Setup.cmd` itself is not run (it always attempts sign-in, and the jobs install with
  `-SkipLogin`); `Status.cmd` is not run.
- The sign-in is a device-code flow against a stand-in in the shape of an AD FS authority,
  with a test-only certificate authority supplied through `REQUESTS_CA_BUNDLE`. The
  interactive (browser) and broker modes, Microsoft's own authority and instance
  discovery, Conditional Access and MFA are not exercised.
- The standard account runs Setup and Uninstall in a batch logon in session 0 started by
  Task Scheduler. The job grants it "Log on as a batch job" for that; Setup does not need
  that right. Its real logon is a Remote Desktop logon to the runner itself, the first
  interactive logon of a profile that the batch logon created; a logon at the console, a
  logon after a restart, and Fast User Switching are not exercised. In
  `package-setup-e2e` the administrator account's autostart command is run by the job
  itself, not by a logon.
- The upgrade is from 0.3.0 only, by the administrator account, without a sign-in.

Still not exercised: two users on one machine at the same time (the
standard-user job has a second account, but it is the administrator, refused because its
process cannot be inspected by a standard user's proxy, see `proxy.log`), a machine-wide
config in `C:\ProgramData`, a package without a bundled config (Setup then opens the
example in Notepad), a package downloaded with a browser, and the failure paths of Setup
(a proxy that does not start, a config that does not load).

---

## Part 2: azure-ai-gatekeeper

This part describes azure-ai-gatekeeper 0.2.0, which lives in its own repository; test and
file names refer to that repository.

One service, running as LocalSystem, listens on loopback for every user of the host. For
each connection it works out which Windows user owns the calling process, asks that user's
agent (over a named pipe) for an Entra ID token, and forwards the request with that token.
The service never stores tokens; each agent keeps its own user's token cache.

Because the service is shared and privileged, the situations below fall into two groups:
one user trying to be taken for another, and one user trying to wear out or misdirect the
shared service.

### 2.1 Who is calling

| Situation | What happens | Code | Test |
|---|---|---|---|
| The service must decide which user a connection belongs to | The owning process of the client end of the connection is looked up in the kernel TCP table and its user is read from the process token. | `win_security.resolve_socket_peer_identity` | `test_ipv4_loopback_socket_owner_resolution`, `test_ipv6_loopback_socket_owner_resolution`, `test_token_is_requested_only_for_the_connections_own_user` |
| The process that opened the connection has exited and its process ID now belongs to a different user's process | Refused. The connection's creation time is compared with the process's creation time; a process that is younger than its own connection cannot be the one that opened it. A missing timestamp on either side is also a refusal. | `win_security.verify_connection_owner` | `test_owner_younger_than_connection_is_refused`, `test_missing_process_creation_time_is_refused`, `test_missing_connection_creation_time_is_refused`, `test_pid_mismatch_is_refused` |
| The system clock is set back by more than the age of a calling process | That process is refused until the clock catches up or it restarts: both timestamps are wall-clock, and the check fails closed. | same | **Limit** |
| The caller cannot be identified at all | 403; unknown never means allowed. | `proxy_service._dispatch` | `test_unverified_caller_is_refused` |
| The caller is a service account (SYSTEM, LOCAL SERVICE, ...) | Refused: there is no user identity to act for. | `proxy_service._dispatch` | `test_service_account_caller_is_refused` |
| The connection does not come from loopback | Refused. `listen_host` must be `127.0.0.1` (or `localhost`) - other addresses in the loopback range are refused too, because the `Host` gate would not accept them. With `listen_ipv6` (on by default) the service also listens on `[::1]`, never on any other address. | `win_security`, `config.normalize_listen_host` | `test_non_loopback_rejected`, `test_listen_host_must_be_ipv4_loopback`, `test_other_loopback_addresses_are_refused` |
| A web page in a user's browser calls the port (the browser is that user) | 403. `http`, `https`, `file`, `null`, empty and browser-extension origins are refused; a browser request that carries no `Origin` but declares itself cross-site through fetch metadata is refused too. There is no allow list. | `proxy_service._browser_origin_problem` | `test_web_origins_are_refused`, `test_cors_preflight_from_a_web_origin_is_refused`, `test_browser_request_without_origin_is_refused_by_fetch_metadata` |
| A web page reaches the port under its own host name (DNS rebinding) | 403: `Host` must be `127.0.0.1`, `localhost` or `[::1]` with the listening port, and must appear exactly once. This applies to the local endpoints as well. | `proxy_service._host_allowed` | `test_unexpected_host_header_is_refused`, `test_missing_host_header_is_refused`, `test_host_gate_also_covers_local_endpoints` |
| A desktop application's embedded web view calls the port | Accepted (custom schemes are not web origins); it is still identified as its user. | `proxy_service.origin_allowed` | `test_desktop_webview_schemes_are_accepted`, `test_non_web_origin_is_accepted` |
| Another program running as the same user calls the port | Allowed and served with that user's identity. Programs of the same user are inside the trust boundary by design. | - | **Limit** (by design) |
| A socket is created by one process and handed to another | The TCP table names the creating process. The identity check is therefore as strong as the operating system's attribution of the socket, and there is no second factor such as a per-user secret. | - | **Limit** |

### 2.2 The agent and the pipe

| Situation | What happens | Code | Test |
|---|---|---|---|
| A different user connects to a user's agent pipe | Refused by the pipe's access list (SYSTEM and that user only). | `pipe_ipc`, `win_security` SDDL builder | `test_sddl_builder` |
| The agent must decide whether its client is the service | Accepted only when every one of these holds: the pipe carries the built-in access list, opening the client process failed with exactly "access denied", and the client's session is session 0. The session is read from the pipe connection itself, because a standard user's agent has no access to the service's process and a lookup by process would always fail. Anything else is refused. | `pipe_ipc.UserNamedPipeServer._infer_system_client`, `pipe_ipc.get_pipe_client_session_id` | `TestAgentClientInference` (8 tests, one against a real pipe connection); `TestUninspectableClient` (2 tests: a full pipe exchange in which the lookup of the client process is refused) |
| Many requests reach one user's agent at the same moment | The agent creates its next listening pipe instance before it hands a connected one to a worker, serves at most one client fewer than the instance limit, and re-uses an instance whose client left before it was accepted, so the pipe never has zero instances: a caller waits for a free instance instead of being told the agent is not running, and the pipe name is never free for another process to take. | `pipe_ipc.UserNamedPipeServer._serve_loop` | `test_concurrent_calls`, `test_more_callers_than_instances_all_get_an_answer` |
| Accepting a connection on the agent's pipe fails | A client that connected and left before it was accepted is normal: the instance is reset and listens again. Any other failure, or 50 failures in a row, is logged as a warning; the agent then waits (longer each time, at most one second) and replaces the instance, creating the new one before it closes the old one, so the loop does not spin and the pipe name stays in existence. If no worker thread can be started for an accepted client, that is logged as an error and the client stays queued: the next free worker serves it, closes its instance and returns its slot, exactly once. | `pipe_ipc.UserNamedPipeServer._serve_loop` | `test_persistent_connect_error_warns_backs_off_and_recovers`, `test_client_left_fifty_times_in_a_row_warns_and_replaces_the_instance`, `test_other_error_after_a_client_left_is_reported_at_once`, `test_worker_start_failure_leaves_the_queued_client_to_its_worker` |
| The agent is stopped just as its accept loop is about to listen again | Stopping repeats its wake-up connection every 50 ms (for at most 3 s) until the accept loop has exited, because a single attempt can arrive while no instance is listening and be missed. This also holds when the loop runs in the caller's thread (`serve_forever`) and is stopped from another thread. | `pipe_ipc.UserNamedPipeServer.stop` | `test_stop_right_after_a_client_left_ends_the_accept_thread`, `test_stop_from_another_thread_ends_serve_forever` |
| A client of the agent's pipe connects and sends nothing, or gives up while waiting to be served | The agent's side of the pipe has no read deadline, and a request that was already sent is still handled after its caller has gone. Only the user's own processes and SYSTEM can connect, and the service bounds its own wait, so this affects only that user's agent. | - | **Limit** |
| That decision is an inference, not a proof | The agent cannot read the service's token over the current protocol. The conditions above are enforced by the kernel, but they do not name the service. The exchange between a real SYSTEM service and a standard user's agent has not been exercised by a test (it needs two accounts). | - | **Limit** |
| Another process creates a pipe with the agent's name first | The agent fails to start (it requires to be the first instance), so the situation is noticed. Requests for that user fail rather than being answered by the wrong party's token, since the service only accepts token-shaped replies and the token is useless for another identity. Service for that user is denied until the squatter is gone. | `pipe_ipc` | `test_duplicate_first_instance_blocked`; **Limit** (denial of service) |
| The agent is not running | 401 with a message that says so. | `proxy_service._fetch_user_jwt` | `test_agent_stopped_returns_clear_401` |
| The agent does not answer (a sign-in window is open, or it hangs) | The service's pipe exchange has a deadline (`token_request_timeout_seconds`); on expiry the request gets 504 and nothing is forwarded. | `pipe_ipc._overlapped_transfer` | `test_slow_agent_times_out_and_fast_agent_still_answers`, `test_agent_timeout_becomes_a_504_and_nothing_is_forwarded` |
| The agent answers with something that is not a token, or a broken frame | 502; the value is never placed in a header. | `proxy_service._fetch_user_jwt` | `test_token_that_is_not_token_shaped_is_never_forwarded`, `test_broken_agent_reply_becomes_a_502` |
| Health and identity endpoints are called | They never return tokens. The health endpoint is answered before the identity check (the installer and monitors rely on it) but behind the `Host` and `Origin` gates; it reports version and upstream address to any local caller. | `proxy_service` | `test_health_and_whoami_never_leak_tokens`; **Limit** (information only) |

### 2.3 The listener

| Situation | What happens | Code | Test |
|---|---|---|---|
| Another process tries to bind the service's port while it runs | Impossible: the socket is bound with exclusive address use, and address reuse is off. On Windows the service refuses to start if it cannot set that option. | `proxy_service._ProxyHTTPServer.server_bind` | `test_port_cannot_be_bound_by_a_second_socket`, `test_listener_does_not_enable_address_reuse` |
| The IPv6 loopback address at the same port is already held by another process | The service refuses to start (clients resolving `localhost` to `::1` would otherwise reach that process). | `proxy_service.MultiUserProxyServer.start` | `test_start_is_refused_when_the_ipv6_loopback_port_is_taken` |
| The service is stopped or restarting and another user's process takes the port | Clients cannot tell: they do not authenticate the service. A harness would send its gateway API key to that process. No Entra ID token is exposed, because tokens are added by the service. | - | **Limit** |

### 2.4 Shared-service resource limits

| Situation | What happens | Code | Test |
|---|---|---|---|
| A very large request body | 413 above `proxy.max_request_body_mb` (default 64). With a declared length the body is not read at all. | `proxy_service._read_request_body` | `test_declared_length_over_the_cap_is_refused_before_reading`, `test_chunked_body_over_the_cap_is_refused` |
| Negative, non-numeric or conflicting lengths; a length together with chunked encoding; bad chunk framing | 400. | `proxy_service._read_framed_body`, `_read_chunked_body` | `test_malformed_framing_is_refused` |
| A client connects and sends nothing, or sends headers a few bytes at a time | The connection is closed after `proxy.client_timeout_seconds`; the deadline covers the whole header phase, not each read. | `proxy_service._DeadlineSocketReader` | `test_silent_connection_is_closed`, `test_unfinished_request_head_is_dropped`, `test_head_deadline_covers_a_client_that_sends_a_little_at_a_time` |
| A client starts a body and never finishes it | 408 after `proxy.client_body_timeout_seconds`. | same | `test_incomplete_body_times_out_with_408` |
| One user opens many connections, silent or not | 429 above `proxy.max_connections_per_user`, sent as soon as the connection's owner is known, without waiting for a request, so excess connections do not each hold a thread until a timeout. The count covers the IPv4 and IPv6 listeners together; one user's connections do not count against another's; slots are returned on every exit path. | `proxy_service._Limits`, `_refuse_connection_over_user_limit` | `test_silent_connections_over_the_limit_are_refused_without_waiting`, `test_connections_over_the_limit_are_refused_and_slots_are_returned`, `test_one_users_connections_do_not_count_against_another`, `test_counters_return_to_zero_after_an_aborted_response`, `test_counters_return_to_zero_when_the_client_leaves_mid_body` |
| Connections arrive faster than their owners can be identified | Above `proxy.max_connections` (default 512) a connection is closed as it is accepted, with no response and no worker thread. | `proxy_service._ProxyHTTPServer.verify_request` | `test_connections_over_the_total_limit_are_closed_as_they_are_accepted`, `test_limit_is_shared_by_every_listener_of_the_service` |
| One user keeps many requests in flight (slow bodies, an open sign-in window) | 429 `too_many_requests` above `proxy.max_requests_per_user` (default 16), before a shared request slot is taken and before a token is requested. Other users are unaffected. | `proxy_service._dispatch` | `test_one_user_cannot_exceed_the_in_flight_limit` |
| A shared request slot is held while a body is read or a token is awaited | Still the case; the per-user in-flight cap bounds each user's share. | - | partly a **Limit** |
| A request with a body is sent to an endpoint that does not read bodies (health, identity, overload answer) | The connection is closed after the answer, so the unread body cannot be taken for a second request. | `proxy_service._answer_without_body` | `TestUnreadBodyClosesConnection` (4 tests) |

### 2.5 Forwarding

| Situation | What happens | Code | Test |
|---|---|---|---|
| `.` or `..` path segments, including encoded (three layers), encoded separators, backslash and `;parameter` forms | 400 before a token is requested. | `proxy_service.has_dot_segment` | `test_dot_segments_are_detected_in_every_spelling`, `test_paths_with_dot_segments_are_refused` |
| An absolute-form request target (`GET http://host/...`) | 400. | `proxy_service._dispatch` | `test_non_origin_form_request_target_is_refused` |
| The harness's API key arrives as bearer token, `x-api-key`, `api-key` or query parameter | Moved to the gateway's key header; a key in the query is removed from the URL. | header mapping | `TestHeaders` (4 tests) |
| No API key although one is required | 401, no token requested. | same | `test_missing_api_key_returns_401` |
| The gateway answers 401 with a claims challenge | One forced refresh with those claims, one retry. | `proxy_service` | `test_upstream_401_triggers_force_refresh_with_claims_and_retries` |
| The upstream fails, or sends less than it announced, after the response has started | The client connection is reset; no second response is written into the stream, and a short body is not left looking complete. | `proxy_service._abort_connection` | `test_no_second_response_head_and_the_connection_is_dropped`, `test_http_client_sees_a_failed_response` |
| The gateway's response declares both `Transfer-Encoding: chunked` and `Content-Length` | Passed on as chunked: the body is read as chunked, so the declared length does not describe it and is dropped. The client gets a complete chunked response and the connection stays usable. | `proxy_service._forward_upstream_response` | `test_response_is_forwarded_as_chunked_without_the_stale_length` |
| A header value from the client is not valid for forwarding | Generic 400; the value (which may be a key) is not echoed into a log or traceback. | `proxy_service` | covered by `test_debug_logs_never_contain_keys_or_tokens` |
| The upstream URL is `http://`, or carries credentials, a query or a fragment | The service refuses to start. | `config.validate_upstream_url` | `test_plain_http_upstream_is_refused`, `test_malformed_upstream_urls_are_refused` |
| `verify_tls = false` in the config | The service refuses to start; the code path that skipped verification is removed. A private certificate authority is supported through the Windows trust store or `ca_bundle`. | `config.validate_service_config` | `test_disabling_tls_verification_is_refused`, `test_tls_context_always_verifies` |

### 2.6 Configuration and logs

| Situation | What happens | Code | Test |
|---|---|---|---|
| The config file, its folder or the `ca_bundle` could be changed or replaced by a standard user | Service, agent and command line refuse to use it and say why. Owner and write access must be limited to SYSTEM, Administrators, TrustedInstaller or the account that is reading; links and hard-linked files are refused. | `win_acl.admin_control_problem`, `config.load_trusted_config` | `TestConfigTrust` (16 tests) |
| A `config.toml` lies in the working directory of a service account | Not searched. | `config.find_config_path` | `test_service_accounts_never_search_the_working_directory` |
| Limits or timeouts are zero, negative or not finite | Refused at start. | `config.validate_service_config` | `test_limits_must_be_positive_and_finite` |
| The config has a syntax error, or a value of the wrong type (a quoted number or boolean) | One-line refusal naming the setting, exit code 2; no traceback, and no silent conversion (a quoted `"false"` is not read as true). | `config.load_config`, `config.parse_config_dict` | `test_toml_syntax_error_is_a_one_line_refusal`, `test_wrong_typed_values_are_a_one_line_refusal_naming_the_setting` |
| A request line with a key in the query string is logged at debug level | The query is dropped from logged targets, and a filter on every handler masks key- and token-shaped values, including in exception text. | `logsafe` | `test_request_target_drops_query`, `test_redact_masks_keys_and_tokens`, `test_handler_filter_redacts_message_args_and_traceback`, `test_debug_logs_never_contain_keys_or_tokens` |

### 2.7 Installation and removal

The installer, uninstaller and logon-task scripts need administrator rights. Their helper
functions are exercised by `scripts/tests/Test-InstallHelpers.ps1` against temporary
folders; the scripts as a whole are parse-checked, not run, in CI.

| Situation | What happens | Code | Test |
|---|---|---|---|
| The config is written by Windows PowerShell 5.1, whose UTF-8 output starts with a byte-order mark the service cannot parse | The file is written without one, checked, and loaded once with the installed package before the service is started. A kept config that has one is repaired. | `Write-GkUtf8NoBom`, `Remove-GkUtf8Bom` | helper self-test |
| The data folder already exists with entries that let users write | Owner is set to Administrators and the access list is replaced (not merged) with a protected one; the result is read back and any difference aborts the install. Users can traverse the folder and read `config.toml`, nothing else. | `Set-GkProtectedAcl`, `Protect-GkDataDirectory` | helper self-test |
| The data folder, or something in it, is a link | The install aborts. | same | helper self-test |
| The data folder was created beforehand by a standard user | Not adopted: a folder whose owner is not SYSTEM, Administrators or TrustedInstaller is moved aside under a timestamped name and a fresh one is created. | `Move-GkDirectoryAside`, `Test-GkOwnerTrusted` | helper self-test; call site parse-checked |
| `-ProgramDataDir` is mistyped and names a system folder, a drive root or someone's data | Refused by install and by purge. The folder must be new, empty, or carry the marker file an earlier install wrote; system locations, their parents, drive roots and top-level folders are never accepted. (The default location without a marker is accepted for install, so that upgrades work, but never for purge.) | `Get-GkDataDirectoryState`, `Get-GkDataLocationProblems` | helper self-test |
| `-ProgramDataDir` contains `%` (an environment variable reference such as `%ProgramData%`) | Refused by install and by purge. Paths are taken literally and never expanded, so the folder that is checked is the folder that is used; the uninstaller lists and deletes only the path the check returned. | `Get-GkDataLocationProblems`, `ConvertTo-GkComparablePath`, `scripts/uninstall.ps1` | helper self-test |
| A folder above the data folder is a junction or link | Refused by install and by purge, whether or not the data folder itself exists yet: every existing folder above it, up to but not including the drive root, must be an ordinary folder. | `Get-GkDataDirectoryState` | helper self-test |
| An upgrade keeps a config the new version would refuse | The install stops before the existing service or program folder is touched, and says what to edit. New and kept configs are checked with the packaged validator first. | `Test-GkConfigWithPackage` | helper self-test; installer flow parse-checked |
| The config that will be in use (new or kept) sets `listen_port = 0` | The install stops before the existing service or program folder is touched: Windows would pick a different port at every start, so the installed service would have no known address. The service's own validator still accepts 0. | `Test-GkConfigWithPackage` | helper self-test (needs a wheel); installer flow parse-checked |
| The kept config uses a non-default port | The health check after install uses the port from the config in use. | installer | parse-checked |
| The data folder is not in the default location and a user runs the self-check script | The installer records the config path in the program folder and the script passes it on every command. | `Write-GkConfigPointer`, `Check-MyProxy.cmd` | helper self-test |
| `python` or `nssm` on `PATH` is in a location a standard user can write | Not used and not executed; the reasons are printed. A candidate must be on a local fixed drive, not reached through a link, owned by SYSTEM, Administrators or TrustedInstaller, and not writable by others, and the same holds for every parent folder. | `Get-GkPathTrustProblems` | helper self-test |
| Packages for the service come from a mutable package index | The service environment contains the project wheel and no third-party package. The agent environment installs from a lock file with hashes. Both live in the protected program folder and run with Python's isolated mode. | installer, `requirements/agent.txt` | CI lock and wheel steps |
| The NSSM binary is replaced | Its SHA-256 is printed, can be pinned with `-NssmSha256`, and the copy placed in the program folder is checked again. | installer | parse-checked |
| The service does not come up after install | The install fails instead of reporting success. | installer | parse-checked |
| Uninstall | Removes the logon task, running agents, the service and the program folder; keeps config, logs and token caches unless `-Purge` is given, and prints what was removed and kept. `-Purge` deletes a data folder only if it carries the marker file and has a trusted owner. A cache folder that is a link is skipped, never followed. | `scripts/uninstall.ps1`, `Remove-GkUserCache` | helper self-test |
| Uninstall cannot reach everything | Not removed: caches of profiles not on the machine or in a custom cache folder, Windows sign-in broker state, packages an earlier release installed into a machine-wide Python. | - | **Limit** |
| The executables and scripts are downloaded and run | They are not code-signed. | - | **Limit** |

### 2.8 What azure-ai-gatekeeper has not been tested against

The installer, uninstaller and logon-task scripts have not been run end to end. Nothing has
been exercised against a real Entra ID tenant, a real Azure AI Gateway, or two real users
on one session host - in particular the exchange between the service running as SYSTEM
and an agent running as a standard user. The native Windows-service wrapper (the alternative to NSSM) has no
automated test.
