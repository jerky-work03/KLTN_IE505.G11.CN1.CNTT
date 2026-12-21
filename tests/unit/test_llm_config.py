"""configs/experiments/llm.toml must describe what the code does by default."""

import tomllib
from pathlib import Path

from kltn.llm.client import ClientConfig, LLMRequest, Pricing
from kltn.llm.selector import SELECTOR_VERSION, SelectorConfig

_CONFIG = tomllib.loads(
    (Path(__file__).resolve().parents[2] / "configs/experiments/llm.toml").read_text("utf-8")
)


def test_limits_match_the_code_defaults_used_by_the_pilot():
    selector, client = SelectorConfig(), ClientConfig()
    request = LLMRequest(model="m", user="u")
    assert _CONFIG["file_selector"] == f"selector-v{SELECTOR_VERSION}"
    assert _CONFIG["selector"] == {
        "max_tokens": selector.max_tokens, "max_file_tokens": selector.max_file_tokens,
    }
    assert _CONFIG["client"]["timeout_s"] == client.timeout_s
    assert _CONFIG["client"]["max_retries"] == client.max_retries
    assert _CONFIG["max_output_tokens"] == request.max_output_tokens
    assert _CONFIG["temperature"] == request.temperature


def test_cost_cap_can_be_enforced_with_the_recorded_price():
    config = ClientConfig(max_cost_usd=_CONFIG["client"]["max_cost_usd"],
                          pricing=Pricing(**_CONFIG["pricing"]))
    assert config.pricing.cost(1_000_000, 0) == _CONFIG["pricing"]["input_per_million"]
