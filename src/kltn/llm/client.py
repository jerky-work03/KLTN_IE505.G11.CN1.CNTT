"""Provider-neutral LLM client with timeout, retry and cost logging.

The client wraps a ``Transport``: a callable that sends one request to a provider and returns
text plus token counts. Provider adapters (and API keys, read from the environment) live in
the transport, so this module never sees a secret and does not depend on any provider.

Rules of the project contract that this module enforces:
- a provider failure never raises and never looks like an answer: it comes back as a result
  with ``ok=False`` and an ``error`` that the runner must map to ``error``/``inconclusive``;
- retries only follow errors the transport marks retriable (timeouts, rate limits, 5xx);
- an optional cost cap stops further calls once the recorded spend reaches it;
- the call log keeps a SHA-256 of the prompt, never the prompt or the answer, because
  prompts contain source code from malicious packages.

Timeout and retry defaults are the values used by the pilot (task #41); they, the price and the
cost cap are recorded in ``configs/experiments/llm.toml``.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

_MAX_MESSAGE_CHARS = 300


@dataclass(frozen=True)
class LLMRequest:
    """One chat-style request. Sampling is deterministic by default (temperature 0)."""

    model: str
    user: str
    system: str | None = None
    max_output_tokens: int = 1024
    temperature: float = 0.0


@dataclass(frozen=True)
class TransportResponse:
    """What a transport returns for one successful provider call."""

    text: str
    input_tokens: int | None = None
    output_tokens: int | None = None
    model: str | None = None


class TransportError(Exception):
    """Provider failure. ``retriable`` tells the client whether another attempt may help."""

    def __init__(self, message: str, *, kind: str = "transport_error",
                 retriable: bool = False, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.kind = kind
        self.retriable = retriable
        self.retry_after = retry_after


class Transport(Protocol):
    def __call__(self, request: LLMRequest, timeout: float) -> TransportResponse:
        """Send ``request`` and return the response, or raise ``TransportError``.

        The transport enforces ``timeout`` (seconds) and may raise ``TimeoutError``.
        Error messages must not contain credentials.
        """


@dataclass(frozen=True)
class Pricing:
    """Price in US dollars per one million tokens."""

    input_per_million: float
    output_per_million: float

    def cost(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens * self.input_per_million
                + output_tokens * self.output_per_million) / 1_000_000


@dataclass(frozen=True)
class ClientConfig:
    timeout_s: float = 60.0
    max_retries: int = 3
    backoff_base_s: float = 2.0
    backoff_max_s: float = 30.0
    max_cost_usd: float | None = None
    pricing: Pricing | None = None

    def __post_init__(self) -> None:
        if self.timeout_s <= 0:
            raise ValueError("timeout_s must be positive")
        if self.max_retries < 0:
            raise ValueError("max_retries must not be negative")
        if self.backoff_base_s < 0 or self.backoff_max_s < 0:
            raise ValueError("backoff values must not be negative")
        if self.max_cost_usd is not None:
            if self.max_cost_usd <= 0:
                raise ValueError("max_cost_usd must be positive")
            if self.pricing is None:
                raise ValueError("max_cost_usd needs pricing to be enforced")


@dataclass(frozen=True)
class LLMResult:
    ok: bool
    text: str | None
    model: str
    prompt_sha256: str
    input_tokens: int | None
    output_tokens: int | None
    latency_ms: int
    retry_count: int
    cost_usd: float | None
    error: dict[str, str] | None


@dataclass
class Usage:
    """Running totals over every call of one client."""

    calls: int = 0
    failed_calls: int = 0
    retries: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    usage_unknown_calls: int = 0  # answered without token counts: cost not recorded


class LLMClient:
    def __init__(self, transport: Transport, config: ClientConfig | None = None, *,
                 log_path: Path | None = None,
                 sleep: Callable[[float], None] = time.sleep,
                 monotonic: Callable[[], float] = time.monotonic) -> None:
        self._transport = transport
        self.config = config or ClientConfig()
        self._log_path = log_path
        self._sleep = sleep
        self._monotonic = monotonic
        self.usage = Usage()

    def complete(self, request: LLMRequest) -> LLMResult:
        """Run one request with retries. Never raises for provider problems."""
        started = self._monotonic()
        digest = _prompt_digest(request)
        retry_count = 0
        while True:
            if self._budget_exhausted():
                outcome = _failure("budget_exceeded", "recorded cost reached max_cost_usd")
                break
            try:
                response = self._transport(request, self.config.timeout_s)
            except TransportError as exc:
                outcome = _failure(exc.kind, str(exc))
                retriable, retry_after = exc.retriable, exc.retry_after
            except TimeoutError as exc:
                outcome = _failure("timeout", str(exc) or "request timed out")
                retriable, retry_after = True, None
            except Exception as exc:  # noqa: BLE001 - a bad transport must not stop a run
                outcome = _failure(type(exc).__name__, str(exc))
                retriable, retry_after = False, None
            else:
                outcome = response
                break
            if not retriable or retry_count >= self.config.max_retries:
                break
            self._sleep(self._delay(retry_count, retry_after))
            retry_count += 1

        latency_ms = round((self._monotonic() - started) * 1000)
        return self._finish(request, digest, outcome, retry_count, latency_ms)

    def _finish(self, request: LLMRequest, digest: str,
                outcome: TransportResponse | dict[str, str], retry_count: int,
                latency_ms: int) -> LLMResult:
        input_tokens = output_tokens = None
        text: str | None = None
        model = request.model
        if isinstance(outcome, TransportResponse):
            input_tokens, output_tokens = outcome.input_tokens, outcome.output_tokens
            model = outcome.model or request.model
            if isinstance(outcome.text, str) and outcome.text.strip():
                text, error = outcome.text, None
            else:
                error = {"type": "empty_response", "message": "provider returned no text"}
        else:
            error = outcome

        cost = self._record_cost(input_tokens, output_tokens, answered=isinstance(
            outcome, TransportResponse))
        result = LLMResult(ok=error is None, text=text, model=model, prompt_sha256=digest,
                           input_tokens=input_tokens, output_tokens=output_tokens,
                           latency_ms=latency_ms, retry_count=retry_count, cost_usd=cost,
                           error=error)
        self.usage.calls += 1
        self.usage.retries += retry_count
        if not result.ok:
            self.usage.failed_calls += 1
        self._log(result)
        return result

    def _record_cost(self, input_tokens: int | None, output_tokens: int | None, *,
                     answered: bool) -> float | None:
        if not answered:
            return None
        if input_tokens is None or output_tokens is None:
            self.usage.usage_unknown_calls += 1
            return None
        self.usage.input_tokens += input_tokens
        self.usage.output_tokens += output_tokens
        pricing = self.config.pricing
        if pricing is None:
            return None
        cost = pricing.cost(input_tokens, output_tokens)
        self.usage.cost_usd += cost
        return cost

    def _budget_exhausted(self) -> bool:
        cap = self.config.max_cost_usd
        return cap is not None and self.usage.cost_usd >= cap

    def _delay(self, retry_count: int, retry_after: float | None) -> float:
        delay = min(self.config.backoff_max_s, self.config.backoff_base_s * 2 ** retry_count)
        if retry_after is not None:
            delay = min(self.config.backoff_max_s, max(delay, retry_after))
        return delay

    def _log(self, result: LLMResult) -> None:
        if self._log_path is None:
            return
        entry = {
            "time": datetime.now(UTC).isoformat(timespec="seconds"),
            "model": result.model,
            "prompt_sha256": result.prompt_sha256,
            "ok": result.ok,
            "input_tokens": result.input_tokens,
            "output_tokens": result.output_tokens,
            "latency_ms": result.latency_ms,
            "retry_count": result.retry_count,
            "cost_usd": result.cost_usd,
            "error": result.error,
        }
        self._log_path.parent.mkdir(parents=True, exist_ok=True)
        with self._log_path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(entry, ensure_ascii=False) + "\n")


def _failure(kind: str, message: str) -> dict[str, str]:
    return {"type": kind, "message": message[:_MAX_MESSAGE_CHARS]}


def _prompt_digest(request: LLMRequest) -> str:
    payload = json.dumps([request.system, request.user], ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
