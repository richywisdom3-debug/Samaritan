"""Provider-independent model interface.

Providers are optional. Deterministic functionality must remain fully usable
without any model configured, and a failing provider must degrade to an explicit
`UNAVAILABLE` state rather than a fabricated answer. Credentials are read from
the environment only and are never logged or returned.
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from ..config import ProviderConfig
from ..observability import get_logger
from ..security.redaction import redact_text
from ..utils import truncate

log = get_logger("providers")


@dataclass
class ModelResponse:
    ok: bool
    text: str
    model: str
    provider: str
    duration_ms: int
    usage: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    finish_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "model": self.model,
            "provider": self.provider,
            "duration_ms": self.duration_ms,
            "usage": self.usage,
            "error": redact_text(self.error),
            "finish_reason": self.finish_reason,
            "text": redact_text(self.text),
        }


class ModelProvider(Protocol):
    name: str

    def available(self) -> bool: ...

    def health(self) -> dict[str, Any]: ...

    def complete(self, system: str, user: str, max_tokens: int = 1200) -> ModelResponse: ...


class NullProvider:
    """Explicit no-model provider. Never pretends to have answered."""

    name = "none"

    def available(self) -> bool:
        return False

    def health(self) -> dict[str, Any]:
        return {"provider": self.name, "available": False, "detail": "No model provider configured"}

    def complete(self, system: str, user: str, max_tokens: int = 1200) -> ModelResponse:
        return ModelResponse(
            ok=False,
            text="",
            model="",
            provider=self.name,
            duration_ms=0,
            error="No model provider is configured; deterministic analysis is unaffected.",
        )


class OpenAILikeProvider:
    """Any OpenAI-compatible /chat/completions endpoint under its own name."""

    name = "openai_compatible"

    def __init__(
        self, config: ProviderConfig, client: Any | None = None, name: str | None = None
    ) -> None:
        self.config = config
        self._client = client
        if name:
            self.name = name

    def _http(self) -> Any:
        if self._client is not None:
            return self._client
        import httpx

        self._client = httpx.Client(timeout=self.config.timeout_s)
        return self._client

    def available(self) -> bool:
        return bool(
            self.config.enabled
            and self.config.base_url
            and self.config.model
            and self.config.api_key()
        )

    def health(self) -> dict[str, Any]:
        view = self.config.public_view()
        if not self.available():
            return {
                "provider": self.name,
                "available": False,
                "detail": "Provider is disabled or missing base_url/model/credentials",
                "config": view,
            }
        url = self.config.base_url.rstrip("/") + "/models"
        started = time.perf_counter()
        try:
            response = self._http().get(
                url, headers={"Authorization": f"Bearer {self.config.api_key()}"}
            )
        except Exception as exc:  # boundary: network
            return {
                "provider": self.name,
                "available": False,
                "detail": f"Health check failed: {type(exc).__name__}",
                "config": view,
            }
        return {
            "provider": self.name,
            "available": response.status_code < 500,
            "status": response.status_code,
            "latency_ms": int((time.perf_counter() - started) * 1000),
            "config": view,
        }

    def complete(self, system: str, user: str, max_tokens: int = 1200) -> ModelResponse:
        if not self.available():
            return ModelResponse(
                ok=False, text="", model=self.config.model, provider=self.name, duration_ms=0,
                error="Provider is not available",
            )
        # The budget applies to the combined prompt, so trim the user turn by the
        # room the system prompt leaves. Sending the untruncated text would make
        # max_input_chars decorative and could exceed a provider's context limit.
        budget = self.config.max_input_chars - len(system)
        if budget <= 0:
            return ModelResponse(
                ok=False, text="", model=self.config.model, provider=self.name,
                duration_ms=0,
                error=(
                    "System prompt alone exceeds max_input_chars "
                    f"({len(system)} > {self.config.max_input_chars})"
                ),
            )
        # truncate() appends a marker, so leave room for it rather than overshoot.
        payload = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": truncate(user, max(0, budget - 64))},
            ],
            "max_tokens": max_tokens,
            "temperature": 0,
        }
        url = self.config.base_url.rstrip("/") + "/chat/completions"
        last_error = ""
        started = time.perf_counter()
        for attempt in range(self.config.max_retries + 1):
            try:
                response = self._http().post(
                    url,
                    json=payload,
                    headers={
                        "Authorization": f"Bearer {self.config.api_key()}",
                        "Content-Type": "application/json",
                    },
                )
            except Exception as exc:  # boundary: network
                last_error = f"{type(exc).__name__}: {exc}"
                log.warning("provider transport error attempt=%s", attempt)
                time.sleep(min(2 ** attempt * 0.5, 4))
                continue
            if response.status_code == 429 or response.status_code >= 500:
                last_error = f"HTTP {response.status_code}"
                time.sleep(min(2 ** attempt * 0.5, 4))
                continue
            if response.status_code >= 400:
                return ModelResponse(
                    ok=False, text="", model=self.config.model, provider=self.name,
                    duration_ms=int((time.perf_counter() - started) * 1000),
                    error=f"HTTP {response.status_code}: {response.text[:300]}",
                )
            try:
                body = response.json()
                text = body["choices"][0]["message"]["content"] or ""
                usage = body.get("usage", {})
                finish = body["choices"][0].get("finish_reason", "")
            except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
                return ModelResponse(
                    ok=False, text="", model=self.config.model, provider=self.name,
                    duration_ms=int((time.perf_counter() - started) * 1000),
                    error=f"Malformed provider response: {type(exc).__name__}",
                )
            return ModelResponse(
                ok=True, text=text, model=self.config.model, provider=self.name,
                duration_ms=int((time.perf_counter() - started) * 1000),
                usage=usage, finish_reason=finish,
            )
        return ModelResponse(
            ok=False, text="", model=self.config.model, provider=self.name,
            duration_ms=int((time.perf_counter() - started) * 1000),
            error=f"Provider failed after retries: {last_error}",
        )


class OpenAICompatibleProvider(OpenAILikeProvider):
    name = "openai_compatible"


class AnthropicProvider:
    name = "anthropic_compatible"

    def __init__(self, config: ProviderConfig, client: Any | None = None) -> None:
        self.config = config
        self._client = client

    def _http(self) -> Any:
        if self._client is not None:
            return self._client
        import httpx

        self._client = httpx.Client(timeout=self.config.timeout_s)
        return self._client

    def available(self) -> bool:
        return bool(self.config.enabled and self.config.model and self.config.api_key())

    def health(self) -> dict[str, Any]:
        return {
            "provider": self.name,
            "available": self.available(),
            "detail": "" if self.available() else "Provider disabled or no ANTHROPIC_API_KEY",
            "config": self.config.public_view(),
        }

    def complete(self, system: str, user: str, max_tokens: int = 1200) -> ModelResponse:
        if not self.available():
            return ModelResponse(
                ok=False, text="", model=self.config.model, provider=self.name, duration_ms=0,
                error="Provider is not available",
            )
        started = time.perf_counter()
        payload = {
            "model": self.config.model,
            "max_tokens": max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        try:
            response = self._http().post(
                self.config.base_url.rstrip("/") + "/v1/messages",
                json=payload,
                headers={
                    "x-api-key": self.config.api_key() or "",
                    "anthropic-version": "2023-06-01",
                    "Content-Type": "application/json",
                },
            )
        except Exception as exc:  # boundary: network
            return ModelResponse(
                ok=False, text="", model=self.config.model, provider=self.name,
                duration_ms=int((time.perf_counter() - started) * 1000),
                error=f"{type(exc).__name__}",
            )
        if response.status_code >= 400:
            return ModelResponse(
                ok=False, text="", model=self.config.model, provider=self.name,
                duration_ms=int((time.perf_counter() - started) * 1000),
                error=f"HTTP {response.status_code}",
            )
        try:
            body = response.json()
            parts = body.get("content", [])
            text = "".join(p.get("text", "") for p in parts if isinstance(p, Mapping))
            usage = body.get("usage", {})
        except (json.JSONDecodeError, AttributeError, TypeError) as exc:
            return ModelResponse(
                ok=False, text="", model=self.config.model, provider=self.name,
                duration_ms=int((time.perf_counter() - started) * 1000),
                error=f"Malformed provider response: {type(exc).__name__}",
            )
        return ModelResponse(
            ok=True, text=text, model=self.config.model, provider=self.name,
            duration_ms=int((time.perf_counter() - started) * 1000), usage=usage,
        )


class ModelRouter:
    """Chooses a provider per task and records provenance for every call."""

    def __init__(self, providers: list[ModelProvider] | None = None) -> None:
        self.providers: list[ModelProvider] = providers or [NullProvider()]

    @classmethod
    def from_settings(cls, settings: Any) -> ModelRouter:
        providers: list[ModelProvider] = []
        if settings.provider.enabled:
            providers.append(OpenAICompatibleProvider(settings.provider))
        # FreePi is OpenAI-compatible, so it reuses the same implementation and is
        # ordered before the generic provider: an explicitly configured FreePi key
        # should win over an ambient OPENAI-style base URL.
        if getattr(settings, "freepi", None) is not None and settings.freepi.enabled:
            providers.append(
                OpenAILikeProvider(settings.freepi, name="freepi")
            )
        if settings.anthropic.enabled:
            providers.append(AnthropicProvider(settings.anthropic))
        providers.append(NullProvider())
        return cls(providers)

    def health(self) -> dict[str, Any]:
        return {
            "providers": [p.health() for p in self.providers],
            "available": any(p.available() for p in self.providers),
        }

    def select(self, prefer: str | None = None) -> ModelProvider:
        for provider in self.providers:
            if prefer and provider.name != prefer:
                continue
            if provider.available():
                return provider
        for provider in self.providers:
            if provider.available():
                return provider
        return self.providers[-1]

    def complete(
        self, system: str, user: str, max_tokens: int = 1200, prefer: str | None = None
    ) -> ModelResponse:
        provider = self.select(prefer)
        response = provider.complete(system, user, max_tokens)
        if not response.ok and provider.name != "none":
            log.warning("model provider %s failed: %s", provider.name, response.error[:200])
        return response

    def complete_json(
        self, system: str, user: str, max_tokens: int = 1200, prefer: str | None = None
    ) -> tuple[dict[str, Any] | None, ModelResponse]:
        """Ask for JSON and parse it strictly; malformed output is an explicit failure."""
        response = self.complete(system, user, max_tokens, prefer)
        if not response.ok:
            return None, response
        text = response.text.strip()
        if text.startswith("```"):
            text = text.strip("`")
            if text.lower().startswith("json"):
                text = text[4:]
            text = text.strip()
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end == -1:
            return None, ModelResponse(
                ok=False, text=response.text, model=response.model, provider=response.provider,
                duration_ms=response.duration_ms, error="Model did not return a JSON object",
            )
        try:
            parsed = json.loads(text[start : end + 1])
        except json.JSONDecodeError as exc:
            return None, ModelResponse(
                ok=False, text=response.text, model=response.model, provider=response.provider,
                duration_ms=response.duration_ms,
                error=f"Model returned invalid JSON: {exc.msg} at position {exc.pos}",
            )
        if not isinstance(parsed, dict):
            return None, ModelResponse(
                ok=False, text=response.text, model=response.model, provider=response.provider,
                duration_ms=response.duration_ms, error="Model JSON was not an object",
            )
        return parsed, response
