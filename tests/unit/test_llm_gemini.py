"""Tests for the Gemini transport; no network is used."""

from __future__ import annotations

import io
import json
import urllib.error
from typing import Self

import pytest

from kltn.llm.client import ClientConfig, LLMClient, LLMRequest, TransportError
from kltn.llm.gemini import GeminiTransport

KEY = "test-key-123"
REQUEST = LLMRequest(model="gemini-test", user="hello", system="be brief")


class FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self) -> bytes:
        return self._body


def ok_body(text: str = "answer", **extra: object) -> bytes:
    data = {"candidates": [{"content": {"parts": [{"text": text}]}, "finishReason": "STOP"}],
            "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 4,
                              "thoughtsTokenCount": 6},
            "modelVersion": "gemini-test-001"}
    data.update(extra)
    return json.dumps(data).encode()


def opener_returning(body: bytes, seen: list | None = None):
    def opener(http_request, timeout):
        if seen is not None:
            seen.append((http_request, timeout))
        return FakeResponse(body)
    return opener


def opener_raising(exc: BaseException):
    def opener(http_request, timeout):
        raise exc
    return opener


def http_error(code: int, body: str = "", headers: dict | None = None):
    return urllib.error.HTTPError("https://x", code, "err", headers or {},
                                  io.BytesIO(body.encode()))


def test_success_maps_text_tokens_and_request_shape() -> None:
    seen: list = []
    transport = GeminiTransport(KEY, opener=opener_returning(ok_body(), seen))
    response = transport(REQUEST, 12.0)
    assert (response.text, response.input_tokens, response.output_tokens) == ("answer", 10, 10)
    assert response.model == "gemini-test-001"
    http_request, timeout = seen[0]
    assert timeout == 12.0
    assert http_request.full_url.endswith("/models/gemini-test:generateContent")
    assert KEY not in http_request.full_url
    assert http_request.get_header("X-goog-api-key") == KEY
    sent = json.loads(http_request.data)
    assert sent["systemInstruction"]["parts"][0]["text"] == "be brief"
    assert sent["generationConfig"] == {"temperature": 0.0, "maxOutputTokens": 1024}


def test_thought_parts_are_not_returned_as_answer() -> None:
    body = json.dumps({"candidates": [{"content": {"parts": [
        {"text": "thinking...", "thought": True}, {"text": "final"}]},
        "finishReason": "STOP"}]}).encode()
    assert GeminiTransport(KEY, opener=opener_returning(body))(REQUEST, 5).text == "final"


@pytest.mark.parametrize("code,retriable", [(429, True), (500, True), (503, True),
                                            (400, False), (401, False), (403, False),
                                            (404, False)])
def test_http_errors_are_classified(code: int, retriable: bool) -> None:
    transport = GeminiTransport(KEY, opener=opener_raising(http_error(code)))
    with pytest.raises(TransportError) as info:
        transport(REQUEST, 5)
    assert info.value.retriable is retriable


def test_retry_after_header_is_read() -> None:
    transport = GeminiTransport(
        KEY, opener=opener_raising(http_error(429, headers={"Retry-After": "7"})))
    with pytest.raises(TransportError) as info:
        transport(REQUEST, 5)
    assert info.value.kind == "rate_limited" and info.value.retry_after == 7.0


def test_timeout_and_network_errors_are_retriable() -> None:
    for exc, kind in [(TimeoutError(), "timeout"),
                      (urllib.error.URLError(TimeoutError()), "timeout"),
                      (urllib.error.URLError("dns"), "network_error")]:
        with pytest.raises(TransportError) as info:
            GeminiTransport(KEY, opener=opener_raising(exc))(REQUEST, 5)
        assert info.value.retriable and info.value.kind == kind


@pytest.mark.parametrize("body,kind", [
    (json.dumps({"promptFeedback": {"blockReason": "SAFETY"}}).encode(), "blocked"),
    (json.dumps({"candidates": [{"finishReason": "SAFETY"}]}).encode(), "blocked"),
    (json.dumps({"candidates": [{"content": {"parts": [{"text": "{\"verd"}]},
                                 "finishReason": "MAX_TOKENS"}]}).encode(), "truncated"),
    (json.dumps({"candidates": []}).encode(), "bad_response"),
    (b"not json", "bad_response"),
])
def test_unusable_answers_are_errors_not_text(body: bytes, kind: str) -> None:
    with pytest.raises(TransportError) as info:
        GeminiTransport(KEY, opener=opener_returning(body))(REQUEST, 5)
    assert info.value.kind == kind and not info.value.retriable


def test_key_never_appears_in_error_message() -> None:
    transport = GeminiTransport(KEY, opener=opener_raising(http_error(401, "bad key")))
    with pytest.raises(TransportError) as info:
        transport(REQUEST, 5)
    assert KEY not in str(info.value)


def test_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(ValueError):
        GeminiTransport.from_env()
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    assert GeminiTransport.from_env() is not None


def test_works_through_client_with_retry() -> None:
    calls = {"n": 0}

    def opener(http_request, timeout):
        calls["n"] += 1
        if calls["n"] == 1:
            raise http_error(503)
        return FakeResponse(ok_body())

    client = LLMClient(GeminiTransport(KEY, opener=opener), ClientConfig(),
                       sleep=lambda s: None)
    result = client.complete(REQUEST)
    assert result.ok and result.retry_count == 1 and result.text == "answer"
