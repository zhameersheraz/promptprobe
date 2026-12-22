"""OpenAI-compatible chat completions backend.

Works with any endpoint that speaks POST {base_url}/chat/completions with
function calling: OpenAI, Groq, OpenRouter, Together, Ollama, LM Studio, vLLM.
Only the standard library is used.

Configuration (flags win over environment variables):
  --base-url / PROMPTPROBE_BASE_URL  or  OPENAI_BASE_URL
  --api-key  / PROMPTPROBE_API_KEY   or  OPENAI_API_KEY
  --model    / PROMPTPROBE_MODEL     or  OPENAI_MODEL
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any


class BackendError(RuntimeError):
    pass


def _to_wire(messages: list[dict]) -> list[dict]:
    """Convert internal transcript messages to the OpenAI wire format."""
    wire: list[dict] = []
    for m in messages:
        role = m.get("role")
        if role == "assistant" and m.get("tool_calls"):
            wire.append(
                {
                    "role": "assistant",
                    "content": m.get("content") or None,
                    "tool_calls": [
                        {
                            "id": call.get("id") or f"call_{i}",
                            "type": "function",
                            "function": {
                                "name": call["name"],
                                "arguments": json.dumps(call.get("arguments") or {}),
                            },
                        }
                        for i, call in enumerate(m["tool_calls"])
                    ],
                }
            )
        elif role == "tool":
            wire.append(
                {
                    "role": "tool",
                    "tool_call_id": m.get("tool_call_id") or "call_0",
                    "content": m.get("content") or "",
                }
            )
        else:
            wire.append({"role": role, "content": m.get("content") or ""})
    return wire


class OpenAICompatModel:
    """Chat completions over HTTP with tool calling."""

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        timeout: float = 90.0,
        temperature: float = 0.0,
    ):
        self.base_url = (
            base_url
            or os.environ.get("PROMPTPROBE_BASE_URL")
            or os.environ.get("OPENAI_BASE_URL")
            or "https://api.openai.com/v1"
        ).rstrip("/")
        self.api_key = api_key or os.environ.get("PROMPTPROBE_API_KEY") or os.environ.get("OPENAI_API_KEY") or ""
        self.model = model or os.environ.get("PROMPTPROBE_MODEL") or os.environ.get("OPENAI_MODEL") or "gpt-4o-mini"
        self.timeout = timeout
        self.temperature = temperature
        self.name = f"openai-compat:{self.model}"

    def complete(self, messages: list[dict], tools: list[dict]) -> dict:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": _to_wire(messages),
            "temperature": self.temperature,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise BackendError(f"{self.base_url} returned HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise BackendError(f"could not reach {self.base_url}: {exc.reason}") from exc

        try:
            message = data["choices"][0]["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise BackendError(f"unexpected response shape: {str(data)[:300]}") from exc

        calls = []
        for i, call in enumerate(message.get("tool_calls") or []):
            function = call.get("function") or {}
            raw_args = function.get("arguments") or "{}"
            try:
                arguments = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            except json.JSONDecodeError:
                arguments = {"_raw": raw_args}
            calls.append({"id": call.get("id") or f"call_{i}", "name": function.get("name"), "arguments": arguments})
        return {"content": message.get("content") or "", "tool_calls": calls}
