"""Google Gemini transport for ``LLMClient`` (REST ``generateContent``, standard library only).

The API key is read from an environment variable (default ``GEMINI_API_KEY``) when the transport
is built and is sent in the ``x-goog-api-key`` header, never in the URL, so it cannot leak into
error messages or logs. Error messages produced here never contain the key or the prompt.

Failure mapping (what the client may retry):
- HTTP 429 and 5xx, network errors and timeouts: retriable;
- other HTTP errors (400, 401, 403, 404): not retriable;
- prompt blocked, answer blocked, or answer cut at the token limit: not retriable, and never
  returned as text, so a truncated answer cannot be mistaken for a verdict.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from kltn.llm.client import LLMRequest, TransportError, TransportResponse

DEFAULT_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_KEY_ENV = "GEMINI_API_KEY"
_MAX_ERROR_BODY = 300

Opener = Callable[..., Any]


class GeminiTransport:
    def __init__(self, api_key: str, *, endpoint: str = DEFAULT_ENDPOINT,
                 opener: Opener = urllib.request.urlopen) -> None:
        if not api_key:
            raise ValueError("api_key is empty")
        self._api_key = api_key
        self._endpoint = endpoint.rstrip("/")
        self._opener = opener

    @classmethod
    def from_env(cls, env_var: str = DEFAULT_KEY_ENV, **kwargs: Any) -> GeminiTransport:
        key = os.environ.get(env_var, "").strip()
        if not key:
            raise ValueError(f"environment variable {env_var} is not set")
        return cls(key, **kwargs)

    def __call__(self, request: LLMRequest, timeout: float) -> TransportResponse:
        url = f"{self._endpoint}/models/{request.model}:generateContent"
        http_request = urllib.request.Request(
            url, data=json.dumps(_payload(request)).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json", "x-goog-api-key": self._api_key})
        try:
            with self._opener(http_request, timeout=timeout) as response:
                body = response.read()
        except urllib.error.HTTPError as exc:
            raise _http_error(exc) from None
        except TimeoutError:
            raise TransportError("request timed out", kind="timeout", retriable=True) from None
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise TransportError("request timed out", kind="timeout",
                                     retriable=True) from None
            raise TransportError("network error", kind="network_error",
                                 retriable=True) from None
        return _parse(body, request.model)


def _payload(request: LLMRequest) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "contents": [{"role": "user", "parts": [{"text": request.user}]}],
        "generationConfig": {"temperature": request.temperature,
                             "maxOutputTokens": request.max_output_tokens},
    }
    if request.system:
        payload["systemInstruction"] = {"parts": [{"text": request.system}]}
    return payload


def _http_error(exc: urllib.error.HTTPError) -> TransportError:
    code = exc.code
    retriable = code == 429 or code >= 500
    retry_after = None
    header = exc.headers.get("Retry-After") if exc.headers else None
    if header:
        try:
            retry_after = max(0.0, float(header))
        except ValueError:
            retry_after = None
    kind = "rate_limited" if code == 429 else f"http_{code}"
    try:
        detail = json.loads(exc.read().decode("utf-8", "replace")).get("error", {}).get(
            "message", "")
    except (ValueError, AttributeError, OSError):
        detail = ""
    message = f"HTTP {code}" + (f": {str(detail)[:_MAX_ERROR_BODY]}" if detail else "")
    return TransportError(message, kind=kind, retriable=retriable, retry_after=retry_after)


def _parse(body: bytes, model: str) -> TransportResponse:
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise TransportError("response is not valid JSON", kind="bad_response") from None
    if not isinstance(data, dict):
        raise TransportError("response is not a JSON object", kind="bad_response")

    feedback = data.get("promptFeedback") or {}
    if feedback.get("blockReason"):
        raise TransportError(f"prompt blocked: {feedback['blockReason']}", kind="blocked")

    candidates = data.get("candidates") or []
    if not candidates:
        raise TransportError("response has no candidates", kind="bad_response")
    candidate = candidates[0]
    finish = candidate.get("finishReason")
    if finish == "MAX_TOKENS":
        raise TransportError("answer cut at max_output_tokens", kind="truncated")
    if finish in {"SAFETY", "RECITATION", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII"}:
        raise TransportError(f"answer blocked: {finish}", kind="blocked")

    parts = (candidate.get("content") or {}).get("parts") or []
    text = "".join(p["text"] for p in parts
                   if isinstance(p, dict) and isinstance(p.get("text"), str)
                   and not p.get("thought"))

    usage = data.get("usageMetadata") or {}
    prompt_tokens = usage.get("promptTokenCount")
    output_tokens = usage.get("candidatesTokenCount")
    if output_tokens is not None:
        output_tokens += usage.get("thoughtsTokenCount") or 0  # thinking tokens are billed
    return TransportResponse(text=text, input_tokens=prompt_tokens,
                             output_tokens=output_tokens,
                             model=data.get("modelVersion") or model)
