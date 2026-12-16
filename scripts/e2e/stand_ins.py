"""Stand-ins for end-to-end tests: a certificate authority made for one run, an identity
provider that signs everybody in, and a gateway upstream that records what reaches it.

Nothing here talks to Microsoft Entra ID or to a real gateway. Everything listens on
127.0.0.1 only.

- ``JobCA`` makes a throwaway certificate authority and a server certificate for
  127.0.0.1. Its certificate is trusted only by processes that are pointed at the
  ``ca_file`` (``REQUESTS_CA_BUNDLE``); nothing is added to a Windows certificate store.
- ``StandInIdP`` serves HTTPS on loopback in the shape of an AD FS authority
  (``https://127.0.0.1:<port>/adfs``): OpenID Connect discovery, the device authorization
  endpoint and the token endpoint. Every device code is approved on its second poll (the
  first answer is ``authorization_pending``, so the polling is exercised too). Tokens are
  random, unsigned JWT-shaped strings that mean nothing anywhere else.
- ``RecordingUpstream`` is a plain-HTTP gateway stand-in on loopback (EntraGate accepts
  ``http://`` for loopback upstreams only). It records every request, streams Server-Sent
  Events in lock step with the test client, and can answer 401 to one chosen token.
- ``token_injection_checks`` sends requests through a running EntraGate and checks what
  reached the upstream. The CI job runs it against the installed proxy; the test suite runs
  it against an in-process proxy.

Requires the ``cryptography`` package (a dependency of MSAL, so it is in the build lock).
"""

from __future__ import annotations

import base64
import datetime
import http.client
import http.server
import ipaddress
import json
import secrets
import ssl
import threading
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
RESERVED_SCOPES = frozenset({"openid", "profile", "offline_access"})


# ----------------------------------------------------------------------------- certificates


class JobCA:
    """A certificate authority that exists for one run, and a server certificate for 127.0.0.1."""

    def __init__(self, folder: Path) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        now = datetime.datetime.now(datetime.UTC)
        not_before = now - datetime.timedelta(minutes=5)
        not_after = now + datetime.timedelta(hours=6)

        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "EntraGate e2e throwaway CA")])
        ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(ca_ski, critical=False)
            .sign(ca_key, hashes.SHA256())
        )

        key = ec.generate_private_key(ec.SECP256R1())
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(
                x509.SubjectAlternativeName(
                    [x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.DNSName("localhost")]
                ),
                critical=False,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False
            )
            .sign(ca_key, hashes.SHA256())
        )

        self.ca_file = folder / "job-ca.pem"
        self.cert_file = folder / "idp-cert.pem"
        self.key_file = folder / "idp-key.pem"
        self.ca_file.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
        self.cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.key_file.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        # The CA key is never written anywhere: nothing else can be signed with it.

    def server_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(self.cert_file), str(self.key_file))
        return ctx


# ----------------------------------------------------------------------------- identity provider


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def dummy_jwt(claims: dict[str, Any]) -> str:
    """An unsigned JWT-shaped string. It is not a credential anywhere."""
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    return f"{header}.{_b64url(json.dumps(claims).encode())}."


class StandInIdP:
    """An AD FS-shaped identity provider on https://127.0.0.1:<port>/adfs that signs everybody in."""

    def __init__(
        self,
        ca: JobCA,
        *,
        username: str = "e2e-user@stand-in.test",
        on_secret: Callable[[str], None] | None = None,
    ) -> None:
        self.username = username
        self.grants: list[str] = []  # grant types the token endpoint answered with tokens
        self.access_tokens: list[str] = []  # in the order issued
        self.requests: list[str] = []  # "METHOD path" of everything that reached it
        self._on_secret = on_secret or (lambda _s: None)
        self._lock = threading.Lock()
        self._device_polls: dict[str, int] = {}
        self._device_scopes: dict[str, str] = {}  # a device-code token request carries no scope
        self._refresh_tokens: set[str] = set()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _json(self, status: int, body: dict[str, Any]) -> None:
                data = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                outer.requests.append(f"GET {self.path}")
                if self.path.split("?")[0] == "/adfs/.well-known/openid-configuration":
                    self._json(200, outer.discovery())
                else:
                    self._json(404, {"error": "not_found"})

            def do_POST(self) -> None:
                outer.requests.append(f"POST {self.path}")
                length = int(self.headers.get("Content-Length") or 0)
                form = dict(urllib.parse.parse_qsl(self.rfile.read(length).decode("utf-8")))
                path = self.path.split("?")[0]
                if path == "/adfs/oauth2/devicecode":
                    self._json(200, outer.start_device_flow(form))
                elif path == "/adfs/oauth2/token":
                    status, body = outer.token(form)
                    self._json(status, body)
                else:
                    self._json(404, {"error": "not_found"})

            def log_message(self, *_args: object) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._server.socket = ca.server_context().wrap_socket(self._server.socket, server_side=True)
        self.port = int(self._server.server_address[1])
        self.base = f"https://127.0.0.1:{self.port}"
        self.authority = f"{self.base}/adfs"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    # -- endpoints -------------------------------------------------------------

    def discovery(self) -> dict[str, Any]:
        return {
            "issuer": self.authority,
            "authorization_endpoint": f"{self.authority}/oauth2/authorize",
            "token_endpoint": f"{self.authority}/oauth2/token",
            "device_authorization_endpoint": f"{self.authority}/oauth2/devicecode",
            "response_types_supported": ["code"],
            "grant_types_supported": [DEVICE_CODE_GRANT, "refresh_token"],
        }

    def start_device_flow(self, form: dict[str, str]) -> dict[str, Any]:
        device_code = secrets.token_urlsafe(32)
        self._on_secret(device_code)
        user_code = "E2E-" + secrets.token_hex(3).upper()
        with self._lock:
            self._device_polls[device_code] = 0
            self._device_scopes[device_code] = form.get("scope", "")
        return {
            "device_code": device_code,
            "user_code": user_code,
            "verification_uri": f"{self.authority}/device",
            "expires_in": 600,
            "interval": 1,
            "message": (
                f"Stand-in sign-in: the code {user_code} is approved automatically "
                "(no browser, no tenant)."
            ),
        }

    def token(self, form: dict[str, str]) -> tuple[int, dict[str, Any]]:
        grant = form.get("grant_type", "")
        client_id = form.get("client_id", "")
        scope = form.get("scope", "")
        with self._lock:
            if grant == DEVICE_CODE_GRANT:
                code = form.get("device_code", "")
                if code not in self._device_polls:
                    return 400, {"error": "invalid_grant", "error_description": "unknown device code"}
                self._device_polls[code] += 1
                if self._device_polls[code] < 2:
                    return 400, {"error": "authorization_pending"}
                del self._device_polls[code]
                scope = scope or self._device_scopes.pop(code, "")
            elif grant == "refresh_token":
                if form.get("refresh_token") not in self._refresh_tokens:
                    return 400, {"error": "invalid_grant", "error_description": "unknown refresh token"}
                self._refresh_tokens.discard(form.get("refresh_token", ""))
            else:
                return 400, {"error": "unsupported_grant_type"}
            return 200, self._issue(grant, client_id, scope)

    def _issue(self, grant: str, client_id: str, scope: str) -> dict[str, Any]:
        now = int(time.time())
        resource_scopes = [s for s in scope.split() if s not in RESERVED_SCOPES]
        access = dummy_jwt(
            {
                "iss": self.authority,
                "aud": resource_scopes[0].rsplit("/", 1)[0] if resource_scopes else client_id,
                "sub": "stand-in-subject",
                "upn": self.username,
                "scp": " ".join(resource_scopes),
                "iat": now,
                "exp": now + 3600,
                "jti": secrets.token_urlsafe(16),
            }
        )
        id_token = dummy_jwt(
            {
                "iss": self.authority,
                "aud": client_id,
                "sub": "stand-in-subject",
                "upn": self.username,
                "iat": now,
                "exp": now + 3600,
            }
        )
        refresh = secrets.token_urlsafe(32)
        for value in (access, id_token, refresh):
            self._on_secret(value)
        self._refresh_tokens.add(refresh)
        self.access_tokens.append(access)
        self.grants.append(grant)
        return {
            "token_type": "Bearer",
            "access_token": access,
            "expires_in": 3600,
            "refresh_token": refresh,
            "id_token": id_token,
            "scope": " ".join(resource_scopes),
        }

    def count(self, grant: str) -> int:
        return sum(1 for g in self.grants if g == grant)


# ----------------------------------------------------------------------------- upstream


class RecordingUpstream:
    """Gateway stand-in on http://127.0.0.1:<port>. Records requests; streams SSE in lock step.

    Paths (after the configured base URL):
      - ``.../stream``: Server-Sent Events, chunked. Event ``i+1`` is written only after the
        test client called ``ack(i)``, i.e. after event ``i`` came out of the proxy. If the
        proxy held events back, the acknowledgement never comes and the event is recorded
        as late.
      - ``.../needs-fresh-token``: 401 with a Bearer challenge when the request carries
        ``reject_token``, 200 otherwise.
      - anything else: 200 with a small JSON body.
    """

    def __init__(self, *, events: int = 4, ack_timeout: float = 15.0) -> None:
        self.records: list[dict[str, Any]] = []
        self.reject_token: str | None = None
        self.events = events
        self.ack_timeout = ack_timeout
        self.late_events: list[int] = []
        self._acks = [threading.Event() for _ in range(events)]
        self._lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _record(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                record = {
                    "method": self.command,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                }
                with outer._lock:
                    outer.records.append(record)
                return record

            def _send(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            def _chunk(self, data: bytes) -> None:
                self.wfile.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
                self.wfile.flush()

            def _answer(self) -> None:
                record = self._record()
                path = self.path.split("?")[0]
                if path.endswith("/stream"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    self.wfile.flush()
                    for i in range(outer.events):
                        self._chunk(f"data: event-{i}\n\n".encode("ascii"))
                        if not outer._acks[i].wait(outer.ack_timeout):
                            outer.late_events.append(i)
                    self._chunk(b"data: [DONE]\n\n")
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                    return
                auth = record["headers"].get("authorization", "")
                if path.endswith("/needs-fresh-token") and outer.reject_token is not None and (
                    auth == "Bearer " + outer.reject_token
                ):
                    self._send(
                        401,
                        b'{"error":"token expired"}',
                        {"WWW-Authenticate": 'Bearer error="invalid_token"'},
                    )
                    return
                self._send(200, b'{"stand_in":true}')

            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _answer

            def log_message(self, *_args: object) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port = int(self._server.server_address[1])
        self.base = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def ack(self, index: int) -> None:
        self._acks[index].set()

    def close(self) -> None:
        for event in self._acks:
            event.set()
        self._server.shutdown()
        self._server.server_close()


# ----------------------------------------------------------------------------- client checks


def _request(
    port: int, method: str, target: str, headers: dict[str, str], body: bytes | None
) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        conn.request(method, target, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def stream_in_lock_step(
    port: int, target: str, headers: dict[str, str], body: bytes, upstream: RecordingUpstream
) -> tuple[int, str, list[str]]:
    """POST and read Server-Sent Events, acknowledging each one to the upstream as it arrives.

    Returns (status, Content-Type, the data of every event in order).
    """
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    try:
        conn.request("POST", target, body=body, headers=headers)
        resp = conn.getresponse()
        content_type = resp.getheader("Content-Type") or ""
        events: list[str] = []
        while True:
            line = resp.readline()
            if not line:
                break
            if line.startswith(b"data: "):
                data = line[len(b"data: ") :].strip().decode("utf-8", errors="replace")
                events.append(data)
                if data.startswith("event-") and data[len("event-") :].isdigit():
                    upstream.ack(int(data[len("event-") :]))
        return resp.status, content_type, events
    finally:
        conn.close()


def token_injection_checks(
    port: int, url_secret: str, idp: StandInIdP, upstream: RecordingUpstream
) -> list[tuple[bool, str]]:
    """Requests through a running, signed-in EntraGate whose upstream is ``upstream``.

    Returns (passed, description) pairs. Descriptions never contain a token or the secret.
    """
    results: list[tuple[bool, str]] = []

    def check(condition: object, what: str) -> None:
        results.append((bool(condition), what))

    def last(path: str) -> dict[str, Any]:
        matching = [r for r in upstream.records if r["path"].split("?")[0] == path]
        return matching[-1] if matching else {"headers": {}, "body": b"", "path": ""}

    harness_key = "harness-key-" + secrets.token_hex(8)
    other_key = "x-api-key-" + secrets.token_hex(8)
    grants_before = list(idp.grants)
    token = idp.access_tokens[-1] if idp.access_tokens else None
    check(token is not None, "the stand-in identity provider has issued an access token")
    bearer = f"Bearer {token}"

    # 1. OpenAI-style harness: the API key arrives as a bearer token.
    payload = json.dumps({"model": "stand-in", "messages": [{"role": "user", "content": "hi"}]}).encode()
    status, answer = _request(
        port,
        "POST",
        f"/{url_secret}/openai/v1/chat/completions",
        {"Content-Type": "application/json", "Authorization": f"Bearer {harness_key}"},
        payload,
    )
    seen = last("/openai/v1/chat/completions")
    h = seen["headers"]
    check(status == 200, f"a signed-in request is forwarded and answered 200 (got {status})")
    check(h.get("authorization") == bearer, "the upstream's Authorization header is the issued access token (Bearer scheme)")
    check(
        h.get("api-key") == harness_key and h.get("ocp-apim-subscription-key") == harness_key,
        "the harness's bearer API key was moved to api-key and Ocp-Apim-Subscription-Key",
    )
    check(
        sum(1 for v in h.values() if harness_key in v) == 2,
        "the harness's API key appears in no other header (not in Authorization)",
    )
    check(seen["body"] == payload, "the request body reached the upstream unchanged")
    check(url_secret not in seen["path"], "the URL secret was stripped from the forwarded path")
    check(token is not None and token.encode() not in answer, "the answer to the harness does not contain the token")

    # 2. Anthropic-style harness: x-api-key.
    status, _ = _request(
        port,
        "POST",
        f"/{url_secret}/anthropic/v1/messages",
        {"Content-Type": "application/json", "x-api-key": other_key},
        b"{}",
    )
    h = last("/anthropic/v1/messages")["headers"]
    check(status == 200, f"an x-api-key request is answered 200 (got {status})")
    check(
        h.get("authorization") == bearer
        and h.get("api-key") == other_key
        and h.get("ocp-apim-subscription-key") == other_key
        and "x-api-key" not in h,
        "x-api-key was moved to the gateway key headers and the token was added",
    )

    # 3. The key in a query parameter is moved to the header and removed from the URL.
    status, _ = _request(port, "GET", f"/{url_secret}/openai/v1/models?api-version=1&api-key={harness_key}", {}, None)
    seen = last("/openai/v1/models")
    check(
        status == 200
        and seen["path"] == "/openai/v1/models?api-version=1"
        and seen["headers"].get("api-key") == harness_key
        and seen["headers"].get("authorization") == bearer,
        "a key in the query string was moved to the key header and removed from the forwarded URL",
    )
    check(idp.grants == grants_before, "these requests used the cached token (no new grant at the identity provider)")

    # 4. Server-Sent Events arrive one by one.
    status, content_type, events = stream_in_lock_step(
        port,
        f"/{url_secret}/openai/v1/stream",
        {"Content-Type": "application/json", "Authorization": f"Bearer {harness_key}"},
        b'{"stream":true}',
        upstream,
    )
    expected = [f"event-{i}" for i in range(upstream.events)] + ["[DONE]"]
    check(status == 200 and "text/event-stream" in content_type, f"the stream is answered 200 text/event-stream (got {status})")
    check(events == expected, f"all {upstream.events} events and [DONE] arrived in order (got {len(events)})")
    check(
        not upstream.late_events,
        "every event reached the harness before the upstream sent the next one (not buffered; "
        f"late: {upstream.late_events})",
    )
    check(last("/openai/v1/stream")["headers"].get("authorization") == bearer, "the stream request carried the token")

    # 5. A 401 from the upstream: one refresh at the identity provider, then one replay.
    upstream.reject_token = token
    refreshes = idp.count("refresh_token")
    body = b'{"replay":"' + secrets.token_hex(8).encode() + b'"}'
    status, _ = _request(
        port,
        "POST",
        f"/{url_secret}/openai/v1/needs-fresh-token",
        {"Content-Type": "application/json", "Authorization": f"Bearer {harness_key}"},
        body,
    )
    tries = [r for r in upstream.records if r["path"] == "/openai/v1/needs-fresh-token"]
    new_token = idp.access_tokens[-1]
    check(status == 200, f"after the upstream's 401 the harness gets 200 (got {status})")
    check(idp.count("refresh_token") == refreshes + 1, "exactly one refresh-token grant was made")
    check(
        len(tries) == 2
        and tries[0]["headers"].get("authorization") == bearer
        and tries[1]["headers"].get("authorization") == f"Bearer {new_token}"
        and new_token != token,
        "the request was sent twice: first with the old token, then with the refreshed one",
    )
    check(len(tries) == 2 and tries[0]["body"] == tries[1]["body"] == body, "the replay carried the same body")

    status, _ = _request(port, "POST", f"/{url_secret}/openai/v1/chat/completions", {"api-key": harness_key}, b"{}")
    check(
        status == 200
        and last("/openai/v1/chat/completions")["headers"].get("authorization") == f"Bearer {new_token}"
        and idp.count("refresh_token") == refreshes + 1,
        "the next request uses the refreshed token without another grant",
    )
    upstream.reject_token = None
    return results
