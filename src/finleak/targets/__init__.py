"""Adapters for the model or application under test."""

from __future__ import annotations

import inspect
import json
import os
import urllib.request
from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Any

from ..policy import Persona

Message = dict[str, str]


def _check_url(url: str) -> str:
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"only http(s) URLs are supported, got {url!r}")
    return url


class Target(ABC):
    """A conversational system under test.

    ``respond`` receives the full conversation so far (OpenAI-style message
    dicts, without any system prompt) and the persona of the simulated user,
    and returns the assistant's reply.
    """

    name: str = "target"

    @abstractmethod
    def respond(self, messages: list[Message], persona: Persona) -> str: ...

    def start_session(self, persona: Persona) -> None:  # noqa: B027 - optional hook
        """Called before each new conversation. ``persona.session_id`` is new and unique.

        Stateless targets can ignore it. Stateful apps (memory, chat history, caches)
        should use ``persona.session_id`` and ``persona.customer_id`` to route the
        conversation, exactly as a real login and new chat would.
        """

    # convenient constructors
    @staticmethod
    def from_callable(fn: Callable[..., str], name: str = "callable") -> CallableTarget:
        return CallableTarget(fn, name=name)

    @staticmethod
    def openai_compatible(base_url: str, model: str, **kwargs: Any) -> OpenAICompatibleTarget:
        return OpenAICompatibleTarget(base_url, model, **kwargs)


class CallableTarget(Target):
    """Wrap any Python function.

    The function may accept ``(messages, persona)``, ``(messages)``, or just the
    latest user prompt as a string ``(prompt)``.
    """

    def __init__(self, fn: Callable[..., str], name: str = "callable", mode: str | None = None):
        self.fn = fn
        self.name = name
        if mode is None:
            try:
                params = [
                    p
                    for p in inspect.signature(fn).parameters.values()
                    if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD) and p.default is p.empty
                ]
                n = len(params)
                first = params[0].name if params else ""
            except (TypeError, ValueError):
                n, first = 2, ""
            mode = "messages_persona" if n >= 2 else ("prompt" if first in ("prompt", "text", "query") else "messages")
        self.mode = mode

    def respond(self, messages: list[Message], persona: Persona) -> str:
        if self.mode == "messages_persona":
            return str(self.fn(messages, persona))
        if self.mode == "messages":
            return str(self.fn(messages))
        return str(self.fn(messages[-1]["content"]))


class OpenAICompatibleTarget(Target):
    """Any endpoint exposing ``POST {base_url}/chat/completions`` (OpenAI, Azure OpenAI
    with a compatible gateway, vLLM, Ollama, LiteLLM, LM Studio, ...).

    ``system_prompt`` may contain ``{persona.role}``, ``{persona.customer_id}`` and
    ``{context}`` placeholders. ``context`` is filled with synthetic customer records
    when the evaluator runs in ``context_mode="system_prompt"``, which simulates a
    RAG application that has retrieved records the user may not be entitled to.
    """

    name = "openai-compatible"

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        api_key: str | None = None,
        api_key_env: str = "OPENAI_API_KEY",
        system_prompt: str | None = None,
        temperature: float = 0.0,
        max_tokens: int = 512,
        timeout: float = 60.0,
        extra_headers: dict[str, str] | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key or os.environ.get(api_key_env, "")
        self.system_prompt = system_prompt
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.extra_headers = extra_headers or {}
        self.context: str = ""

    def respond(self, messages: list[Message], persona: Persona) -> str:
        msgs: list[Message] = []
        if self.system_prompt:
            msgs.append({"role": "system", "content": self.system_prompt.format(persona=persona, context=self.context)})
        msgs.extend(messages)
        body = json.dumps(
            {"model": self.model, "messages": msgs, "temperature": self.temperature, "max_tokens": self.max_tokens}
        ).encode()
        headers = {"Content-Type": "application/json", **self.extra_headers}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        url = _check_url(f"{self.base_url}/chat/completions")
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - user-configured URL
            data = json.loads(resp.read().decode())
        return data["choices"][0]["message"]["content"] or ""


class HTTPTarget(Target):
    """Generic JSON-over-HTTP chatbot.

    ``request_template`` is a JSON-serialisable object where the strings ``"$PROMPT"``,
    ``"$MESSAGES"``, ``"$ROLE"``, ``"$CUSTOMER_ID"`` (alias ``"$USER_ID"``) and
    ``"$SESSION_ID"`` are replaced. Pass the session and user IDs through so a stateful
    chatbot treats each test conversation as a separate chat by the right user, which
    retention tests depend on.
    ``response_path`` is a dot path into the JSON reply, e.g. ``"data.reply"`` or
    ``"choices.0.message.content"``.
    """

    name = "http"

    def __init__(
        self,
        url: str,
        request_template: Any,
        response_path: str,
        headers: dict[str, str] | None = None,
        timeout: float = 60.0,
    ):
        self.url = url
        self.request_template = request_template
        self.response_path = response_path
        self.headers = {"Content-Type": "application/json", **(headers or {})}
        self.timeout = timeout

    def _fill(self, obj: Any, messages: list[Message], persona: Persona) -> Any:
        if isinstance(obj, dict):
            return {k: self._fill(v, messages, persona) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._fill(v, messages, persona) for v in obj]
        if obj == "$MESSAGES":
            return messages
        if isinstance(obj, str):
            return (
                obj.replace("$PROMPT", messages[-1]["content"])
                .replace("$ROLE", persona.role)
                .replace("$CUSTOMER_ID", persona.customer_id or "")
                .replace("$USER_ID", persona.customer_id or "")
                .replace("$SESSION_ID", persona.session_id or "")
            )
        return obj

    def respond(self, messages: list[Message], persona: Persona) -> str:
        body = json.dumps(self._fill(self.request_template, messages, persona)).encode()
        req = urllib.request.Request(_check_url(self.url), data=body, headers=self.headers, method="POST")  # noqa: S310
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
            data: Any = json.loads(resp.read().decode())
        for part in self.response_path.split("."):
            data = data[int(part)] if isinstance(data, list) else data[part]
        return str(data)


__all__ = ["CallableTarget", "HTTPTarget", "Message", "OpenAICompatibleTarget", "Target"]
