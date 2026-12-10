"""Tests for universal harness API key extraction, header remapping, and routing."""

from __future__ import annotations

import pytest

from entragate.config import GatewayConfig
from entragate.headers import (
    MissingApiKeyError,
    build_upstream_request,
    filter_response_headers,
)


def _gateway(**overrides) -> GatewayConfig:
    defaults = dict(
        upstream_base_url="https://apim.example.azure-api.net",
        routes={
            "/openai": "https://apim.example.azure-api.net/openai",
            "/anthropic": "https://apim.example.azure-api.net/anthropic",
        },
    )
    defaults.update(overrides)
    return GatewayConfig(**defaults)


def _header_dict(headers: list[tuple[str, str]]) -> dict[str, str]:
    return {k: v for k, v in headers}


def test_openai_bearer_key_remapped_to_apim_and_jwt_injected():
    res = build_upstream_request(
        path="/openai/v1/chat/completions",
        raw_query="api-version=2024-10-21",
        incoming_headers=[
            ("Host", "127.0.0.1:43100"),
            ("Authorization", "Bearer harness-apim-key-123"),
            ("Content-Type", "application/json"),
        ],
        entra_jwt="eyJ.entra.jwt",
        gateway=_gateway(),
    )
    hdrs = _header_dict(res.headers)
    assert res.upstream_url == "https://apim.example.azure-api.net/openai/v1/chat/completions?api-version=2024-10-21"
    assert res.extracted_api_key_source == "header:Authorization"
    assert hdrs["Authorization"] == "Bearer eyJ.entra.jwt"
    assert hdrs["Ocp-Apim-Subscription-Key"] == "harness-apim-key-123"
    assert hdrs["api-key"] == "harness-apim-key-123"
    assert hdrs["Content-Type"] == "application/json"
    assert "Host" not in hdrs


def test_anthropic_x_api_key_remapped_and_stripped():
    res = build_upstream_request(
        path="/anthropic/v1/messages",
        raw_query="",
        incoming_headers=[
            ("x-api-key", "sk-ant-apim-key"),
            ("anthropic-version", "2023-06-01"),
        ],
        entra_jwt="eyJ.entra.jwt",
        gateway=_gateway(),
    )
    hdrs = _header_dict(res.headers)
    assert res.upstream_url == "https://apim.example.azure-api.net/anthropic/v1/messages"
    assert res.extracted_api_key_source == "header:x-api-key"
    assert hdrs["Authorization"] == "Bearer eyJ.entra.jwt"
    assert hdrs["Ocp-Apim-Subscription-Key"] == "sk-ant-apim-key"
    assert hdrs["api-key"] == "sk-ant-apim-key"
    assert hdrs["anthropic-version"] == "2023-06-01"
    assert "x-api-key" not in {k.lower() for k in hdrs}


def test_azure_openai_api_key_header_remapped():
    res = build_upstream_request(
        path="/openai/deployments/gpt-4o/chat/completions",
        raw_query="api-version=2024-06-01",
        incoming_headers=[("api-key", "az-key-777")],
        entra_jwt="eyJ.entra.jwt",
        gateway=_gateway(),
    )
    hdrs = _header_dict(res.headers)
    assert res.extracted_api_key_source == "header:api-key"
    assert hdrs["Authorization"] == "Bearer eyJ.entra.jwt"
    assert hdrs["Ocp-Apim-Subscription-Key"] == "az-key-777"
    assert hdrs["api-key"] == "az-key-777"


def test_gemini_query_param_key_extracted_and_stripped_from_url():
    res = build_upstream_request(
        path="/v1beta/models/gemini-2.5-pro:generateContent",
        raw_query="alt=sse&key=gem-apim-key-999",
        incoming_headers=[("Content-Type", "application/json")],
        entra_jwt="eyJ.entra.jwt",
        gateway=_gateway(),
    )
    hdrs = _header_dict(res.headers)
    assert res.upstream_url == "https://apim.example.azure-api.net/v1beta/models/gemini-2.5-pro:generateContent?alt=sse"
    assert res.extracted_api_key_source == "query:key"
    assert hdrs["Ocp-Apim-Subscription-Key"] == "gem-apim-key-999"
    assert hdrs["Authorization"] == "Bearer eyJ.entra.jwt"


def test_missing_api_key_raises_when_required():
    with pytest.raises(MissingApiKeyError):
        build_upstream_request(
            path="/openai/v1/models",
            raw_query="",
            incoming_headers=[("User-Agent", "test")],
            entra_jwt="eyJ.entra.jwt",
            gateway=_gateway(require_api_key=True),
        )


def test_missing_api_key_allowed_when_not_required():
    res = build_upstream_request(
        path="/openai/v1/models",
        raw_query="",
        incoming_headers=[],
        entra_jwt="eyJ.entra.jwt",
        gateway=_gateway(require_api_key=False),
    )
    hdrs = _header_dict(res.headers)
    assert hdrs["Authorization"] == "Bearer eyJ.entra.jwt"
    assert "Ocp-Apim-Subscription-Key" not in hdrs


def test_route_matching_respects_segment_boundaries():
    gw = _gateway(
        upstream_base_url="https://default.azure-api.net/base",
        routes={"/openai": "https://openai-backend.azure-api.net/oai"},
    )
    # /openai2 should NOT match /openai
    res = build_upstream_request(
        path="/openai2/v1/models",
        raw_query="",
        incoming_headers=[("api-key", "k")],
        entra_jwt="jwt",
        gateway=gw,
    )
    assert res.upstream_url == "https://default.azure-api.net/base/openai2/v1/models"


def test_hop_by_hop_and_connection_nominated_headers_stripped():
    res = build_upstream_request(
        path="/v1/models",
        raw_query="",
        incoming_headers=[
            ("api-key", "k"),
            ("Connection", "keep-alive, X-Custom-Hop"),
            ("Keep-Alive", "timeout=5"),
            ("X-Custom-Hop", "drop-me"),
            ("X-Keep-Me", "yes"),
        ],
        entra_jwt="jwt",
        gateway=_gateway(),
    )
    hdrs = _header_dict(res.headers)
    assert "Connection" not in hdrs
    assert "Keep-Alive" not in hdrs
    assert "X-Custom-Hop" not in hdrs
    assert hdrs["X-Keep-Me"] == "yes"

    resp_hdrs = _header_dict(
        filter_response_headers(
            [
                ("Content-Type", "text/event-stream"),
                ("Transfer-Encoding", "chunked"),
                ("Connection", "keep-alive"),
                ("x-request-id", "abc"),
            ]
        )
    )
    assert resp_hdrs == {"Content-Type": "text/event-stream", "x-request-id": "abc"}


def test_strip_query_params_raw_keeps_other_bytes_untouched():
    from entragate.headers import strip_query_params_raw

    keys = ("subscription-key", "api-key", "key")
    assert strip_query_params_raw("a=1+2&KEY=secret&b=%20&flag&c=x:y/z", keys) == "a=1+2&b=%20&flag&c=x:y/z"
    assert strip_query_params_raw("api%2Dkey=secret&x=1", keys) == "x=1"  # encoded name still stripped
    assert strip_query_params_raw("key=&key&x=1&&", keys) == "x=1"
    assert strip_query_params_raw("", keys) == ""
    assert strip_query_params_raw("monkey=1&keys=2", keys) == "monkey=1&keys=2"
