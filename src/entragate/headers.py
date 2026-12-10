"""Universal AI harness API key extraction, Azure AI Gateway header remapping, and routing."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, unquote_plus, urlencode, urlsplit, urlunsplit

from entragate.config import GatewayConfig

# Standard RFC 7230 hop-by-hop headers that must never be forwarded verbatim
HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


# Characters left untouched when normalising an already percent-encoded path: unreserved,
# sub-delims, ":" / "@", the segment separator, and "%" so existing escapes are preserved.
# Everything else ("?", "#", spaces, control and non-ASCII characters) is escaped, so a
# path can never spill into the query or fragment of the upstream URL.
# As above for a query string: keep separators and existing escapes, escape only what is illegal.
_ENCODED_QUERY_SAFE = "/%:@!$&'()*+,;=-._~?"
_ENCODED_PATH_SAFE = "/%:@!$&'()*+,;=-._~"


@dataclass(frozen=True)
class RemappedRequest:
    upstream_url: str
    headers: list[tuple[str, str]]
    extracted_api_key_source: str | None


class MissingApiKeyError(ValueError):
    """Raised when require_api_key=True and the harness supplied no API key."""


def _strip_auth_scheme(value: str) -> str:
    """Strip common Authorization header schemes (Bearer, ApiKey, Token) to recover the raw key."""
    stripped = value.strip()
    lower = stripped.lower()
    for prefix in ("bearer ", "apikey ", "api-key ", "token "):
        if lower.startswith(prefix):
            return stripped[len(prefix) :].strip()
    return stripped


def extract_api_key(
    headers: Iterable[tuple[str, str]],
    query_items: list[tuple[str, str]],
    *,
    incoming_headers: tuple[str, ...],
    incoming_query_params: tuple[str, ...],
) -> tuple[str | None, str | None, list[tuple[str, str]]]:
    """Extract the harness-provided API key from headers or query parameters.

    Returns (api_key, source_name, cleaned_query_items).
    """
    header_lookup: dict[str, str] = {}
    for name, val in headers:
        low = name.lower()
        if low not in header_lookup and val.strip():
            header_lookup[low] = val.strip()

    # 1. Check configured incoming headers in priority order
    for candidate in incoming_headers:
        raw = header_lookup.get(candidate.lower())
        if not raw:
            continue
        key = _strip_auth_scheme(raw) if candidate.lower() == "authorization" else raw
        if key:
            # Strip any duplicate query key params even if header won
            cleaned_q = _filter_query_params(query_items, incoming_query_params)
            return key, f"header:{candidate}", cleaned_q

    # 2. Fall back to configured query params (e.g. ?key=... or ?api-key=...)
    param_set = {p.lower() for p in incoming_query_params}
    extracted: str | None = None
    source: str | None = None
    cleaned_query: list[tuple[str, str]] = []
    for qk, qv in query_items:
        if qk.lower() in param_set and qv.strip():
            if extracted is None:
                extracted = qv.strip()
                source = f"query:{qk}"
            # Strip API key query param from upstream query string
            continue
        cleaned_query.append((qk, qv))

    return extracted, source, cleaned_query


def _filter_query_params(
    query_items: list[tuple[str, str]], strip_params: tuple[str, ...]
) -> list[tuple[str, str]]:
    if not strip_params:
        return query_items
    strip_set = {p.lower() for p in strip_params}
    return [(k, v) for k, v in query_items if k.lower() not in strip_set]


def strip_query_params_raw(raw_query: str, strip_params: Iterable[str]) -> str:
    """Remove the named parameters from a raw query string, leaving every other byte as sent.

    Parsing and re-encoding the whole query would silently rewrite it (``%20`` vs ``+``,
    ``a`` vs ``a=``, escaping of ``:`` ``/`` ``,`` ...), which some gateways treat as a
    different request.
    """
    strip_set = {p.lower() for p in strip_params}
    kept = [
        piece
        for piece in raw_query.split("&")
        if piece and unquote_plus(piece.partition("=")[0]).lower() not in strip_set
    ]
    return "&".join(kept)


def resolve_upstream_url(
    path: str,
    query_items: list[tuple[str, str]],
    gateway: GatewayConfig,
    *,
    raw_query: str | None = None,
) -> str:
    """Resolve incoming path + cleaned query against gateway.routes or upstream_base_url.

    ``path`` is the request path as sent by the harness, still percent-encoded. It is
    forwarded byte-for-byte apart from escaping characters that are illegal in a path.
    When ``raw_query`` is given it is used verbatim (it must already have the API-key
    parameters removed) instead of re-encoding ``query_items``.
    """
    norm_path = path if path.startswith("/") else "/" + path

    # Longest segment-boundary prefix match on routes
    matched_base: str | None = None
    remainder = norm_path
    for prefix in sorted(gateway.routes.keys(), key=len, reverse=True):
        if norm_path == prefix or norm_path.startswith(prefix + "/"):
            matched_base = gateway.routes[prefix]
            remainder = norm_path[len(prefix) :]
            break

    base = matched_base or gateway.upstream_base_url
    parsed = urlsplit(base)
    base_path = parsed.path.rstrip("/")
    joined_path = f"{base_path}{remainder}" if remainder else (base_path or "/")
    if not joined_path.startswith("/"):
        joined_path = "/" + joined_path
    joined_path = quote(joined_path, safe=_ENCODED_PATH_SAFE)

    # Merge any static query params on upstream_base_url with incoming query params
    static_items = list(parse_qsl(parsed.query, keep_blank_values=True))
    if raw_query is None:
        query_str = urlencode(static_items + list(query_items), doseq=True)
    else:
        incoming = quote(raw_query, safe=_ENCODED_QUERY_SAFE)
        query_str = "&".join(part for part in (urlencode(static_items, doseq=True), incoming) if part)

    return urlunsplit((parsed.scheme, parsed.netloc, joined_path, query_str, ""))


def build_upstream_request(
    *,
    path: str,
    raw_query: str,
    incoming_headers: Iterable[tuple[str, str]],
    entra_jwt: str,
    gateway: GatewayConfig,
) -> RemappedRequest:
    """Transform an incoming harness request into an Azure AI Gateway upstream request.

    ``path`` and ``raw_query`` must be the raw, still percent-encoded values from the
    request line (not aiohttp's decoded ``request.path`` / ``request.query_string``).

    - Extracts the harness API key from Authorization / x-api-key / api-key / Ocp-Apim-Subscription-Key / x-goog-api-key / query
    - Strips incoming auth/key & hop-by-hop headers
    - Sets Authorization: Bearer <entra_jwt> (or configured jwt_header)
    - Sets Ocp-Apim-Subscription-Key and/or api-key (configured upstream_api_key_headers)
    """
    headers_list = list(incoming_headers)
    query_items = parse_qsl(raw_query, keep_blank_values=True)

    api_key, key_source, cleaned_query = extract_api_key(
        headers_list,
        query_items,
        incoming_headers=gateway.incoming_api_key_headers,
        incoming_query_params=gateway.incoming_api_key_query_params,
    )

    if gateway.require_api_key and not api_key:
        raise MissingApiKeyError(
            "No API key was supplied by the harness. Configure your harness with your Azure AI Gateway API key "
            "(supported headers: "
            + ", ".join(gateway.incoming_api_key_headers)
            + ")."
        )

    upstream_url = resolve_upstream_url(
        path,
        cleaned_query,
        gateway,
        raw_query=strip_query_params_raw(raw_query, gateway.incoming_api_key_query_params),
    )

    # Collect any additional headers nominated by the Connection header
    connection_nominated: set[str] = set()
    for name, val in headers_list:
        if name.lower() == "connection":
            for token in val.split(","):
                t = token.strip().lower()
                if t:
                    connection_nominated.add(t)

    # Headers we will replace / strip before forwarding
    strip_headers: set[str] = set(HOP_BY_HOP_HEADERS) | connection_nominated | {"host"}
    strip_headers.add(gateway.jwt_header.lower())
    for h in gateway.incoming_api_key_headers:
        strip_headers.add(h.lower())
    for h in gateway.upstream_api_key_headers:
        strip_headers.add(h.lower())
    for h in gateway.extra_headers:
        strip_headers.add(h.lower())

    out_headers: list[tuple[str, str]] = []
    for name, val in headers_list:
        if name.lower() in strip_headers:
            continue
        out_headers.append((name, val))

    # Inject Entra ID JWT
    out_headers.append((gateway.jwt_header, f"{gateway.jwt_prefix}{entra_jwt}"))

    # Inject remapped harness API key into configured APIM/Azure headers
    if api_key:
        for target_header in gateway.upstream_api_key_headers:
            out_headers.append((target_header, api_key))

    # Inject any static configured headers
    for k, v in gateway.extra_headers.items():
        out_headers.append((k, v))

    return RemappedRequest(
        upstream_url=upstream_url,
        headers=out_headers,
        extracted_api_key_source=key_source,
    )


def filter_response_headers(
    upstream_headers: Iterable[tuple[str, str]],
) -> list[tuple[str, str]]:
    """Strip hop-by-hop response headers while preserving Content-Type, Content-Encoding, etc."""
    headers_list = list(upstream_headers)
    connection_nominated: set[str] = set()
    for name, val in headers_list:
        if name.lower() == "connection":
            for token in val.split(","):
                t = token.strip().lower()
                if t:
                    connection_nominated.add(t)

    strip = set(HOP_BY_HOP_HEADERS) | connection_nominated
    return [(k, v) for k, v in headers_list if k.lower() not in strip]
