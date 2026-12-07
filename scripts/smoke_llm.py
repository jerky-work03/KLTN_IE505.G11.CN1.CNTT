"""Goi thu mot request that qua LLMClient + GeminiTransport (task #39).

Chay: python scripts/smoke_llm.py [--model gemini-3.5-flash-lite]
Can bien moi truong GEMINI_API_KEY (nap tu .env neu co). Prompt la mot cau vo hai, khong chua
ma nguon. Ket qua in ra khong gom noi dung prompt; log ghi vao runs/llm-smoke/calls.jsonl.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from kltn.llm.client import ClientConfig, LLMClient, LLMRequest
from kltn.llm.gemini import GeminiTransport


def _load_dotenv(path: Path) -> None:
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        name, sep, value = line.partition("=")
        if sep and not name.strip().startswith("#") and name.strip() not in os.environ:
            os.environ[name.strip()] = value.strip().strip('"').strip("'")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="gemini-3.5-flash-lite")
    parser.add_argument("--log", type=Path, default=Path("runs/llm-smoke/calls.jsonl"))
    args = parser.parse_args()
    _load_dotenv(Path(".env"))
    try:
        transport = GeminiTransport.from_env()
    except ValueError as exc:
        print(f"Thieu cau hinh: {exc}", file=sys.stderr)
        return 2
    client = LLMClient(transport, ClientConfig(), log_path=args.log)
    result = client.complete(LLMRequest(model=args.model, max_output_tokens=256,
                                        user="Reply with exactly one word: pong"))
    print(f"ok={result.ok} model={result.model} latency_ms={result.latency_ms} "
          f"tokens_in={result.input_tokens} tokens_out={result.output_tokens} "
          f"retries={result.retry_count} error={result.error}")
    return 0 if result.ok else 1


if __name__ == "__main__":
    sys.exit(main())
