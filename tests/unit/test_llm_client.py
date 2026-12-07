import json

import pytest

from kltn.llm.client import (
    ClientConfig,
    LLMClient,
    LLMRequest,
    Pricing,
    TransportError,
    TransportResponse,
)

REQUEST = LLMRequest(model="m", user="SECRET PACKAGE SOURCE", system="system prompt")


class FakeTransport:
    """Plays back a script of responses or exceptions, one per call."""

    def __init__(self, *script):
        self.script = list(script)
        self.calls = 0

    def __call__(self, request, timeout):
        self.calls += 1
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


class Clock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def monotonic(self):
        return self.now


def _client(transport, config=None, log_path=None):
    clock = Clock()
    client = LLMClient(transport, config, log_path=log_path, sleep=clock.sleep,
                       monotonic=clock.monotonic)
    return client, clock


def _ok(text="answer", i=100, o=20):
    return TransportResponse(text=text, input_tokens=i, output_tokens=o, model="m-2026")


def test_success_records_tokens_cost_and_never_logs_prompt(tmp_path):
    log = tmp_path / "calls.jsonl"
    config = ClientConfig(pricing=Pricing(1.0, 2.0))
    client, _ = _client(FakeTransport(_ok()), config, log)
    result = client.complete(REQUEST)
    assert result.ok and result.text == "answer" and result.error is None
    assert (result.input_tokens, result.output_tokens, result.model) == (100, 20, "m-2026")
    assert result.cost_usd == pytest.approx((100 * 1.0 + 20 * 2.0) / 1_000_000)
    assert client.usage.calls == 1 and client.usage.failed_calls == 0
    raw = log.read_text(encoding="utf-8")
    assert "SECRET PACKAGE SOURCE" not in raw and "answer" not in raw
    entry = json.loads(raw)
    assert entry["prompt_sha256"] == result.prompt_sha256 and entry["ok"] is True


def test_retriable_errors_are_retried_with_backoff():
    transport = FakeTransport(TransportError("busy", kind="rate_limit", retriable=True),
                              TransportError("busy", kind="rate_limit", retriable=True),
                              _ok())
    client, clock = _client(transport, ClientConfig(backoff_base_s=2.0))
    result = client.complete(REQUEST)
    assert result.ok and result.retry_count == 2 and transport.calls == 3
    assert clock.sleeps == [2.0, 4.0]
    assert result.latency_ms == 6000 and client.usage.retries == 2


def test_non_retriable_error_is_returned_not_raised_and_not_retried():
    transport = FakeTransport(TransportError("bad key", kind="auth", retriable=False))
    client, clock = _client(transport)
    result = client.complete(REQUEST)
    assert not result.ok and result.text is None and result.error["type"] == "auth"
    assert transport.calls == 1 and clock.sleeps == []
    assert client.usage.failed_calls == 1


def test_retries_are_limited():
    errors = [TransportError("5xx", kind="server", retriable=True) for _ in range(3)]
    transport = FakeTransport(*errors)
    client, _ = _client(transport, ClientConfig(max_retries=2))
    result = client.complete(REQUEST)
    assert not result.ok and transport.calls == 3 and result.retry_count == 2


def test_timeout_is_retriable():
    client, _ = _client(FakeTransport(TimeoutError(), _ok()))
    result = client.complete(REQUEST)
    assert result.ok and result.retry_count == 1


def test_unexpected_transport_exception_does_not_stop_the_run():
    client, _ = _client(FakeTransport(KeyError("choices")))
    result = client.complete(REQUEST)
    assert not result.ok and result.error["type"] == "KeyError"


def test_empty_text_is_an_error_not_an_answer():
    client, _ = _client(FakeTransport(_ok(text="  ")))
    result = client.complete(REQUEST)
    assert not result.ok and result.error["type"] == "empty_response"
    assert result.input_tokens == 100  # tokens were still spent


def test_retry_after_is_honoured_up_to_the_backoff_cap():
    transport = FakeTransport(
        TransportError("slow down", kind="rate_limit", retriable=True, retry_after=10.0),
        TransportError("slow down", kind="rate_limit", retriable=True, retry_after=500.0),
        _ok())
    client, clock = _client(transport, ClientConfig(backoff_base_s=1.0, backoff_max_s=30.0))
    client.complete(REQUEST)
    assert clock.sleeps == [10.0, 30.0]


def test_cost_cap_stops_further_calls_without_calling_the_provider():
    config = ClientConfig(max_cost_usd=0.001, pricing=Pricing(10.0, 10.0))
    transport = FakeTransport(_ok(i=1000, o=1000), _ok())
    client, _ = _client(transport, config)
    first = client.complete(REQUEST)
    second = client.complete(REQUEST)
    assert first.ok and first.cost_usd == pytest.approx(0.02)
    assert not second.ok and second.error["type"] == "budget_exceeded"
    assert transport.calls == 1


def test_missing_token_counts_are_counted_not_hidden():
    client, _ = _client(FakeTransport(TransportResponse(text="ok")),
                        ClientConfig(pricing=Pricing(1.0, 1.0)))
    result = client.complete(REQUEST)
    assert result.ok and result.cost_usd is None
    assert client.usage.usage_unknown_calls == 1


def test_config_is_validated():
    with pytest.raises(ValueError, match="pricing"):
        ClientConfig(max_cost_usd=1.0)
    with pytest.raises(ValueError, match="timeout"):
        ClientConfig(timeout_s=0)
    with pytest.raises(ValueError, match="max_retries"):
        ClientConfig(max_retries=-1)
