"""Adapters fournisseurs HTTP du LLM Router MVP (P1b.11).

Trois adapters communs sont fournis : Anthropic, OpenAI et Ollama (local).
Ils utilisent `httpx.AsyncClient` injectable (tests hors réseau via
`MockTransport`) et normalisent erreurs/timeouts en exceptions du Router.
Ajouter un fournisseur = implémenter `LLMProvider` + l'enregistrer, sans
modifier le Router.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Any

import httpx

from app.llm.base import (
    LLMConfigError,
    LLMProvider,
    LLMProviderError,
    LLMRequest,
    LLMResponse,
    LLMTimeoutError,
)

PricingMap = Mapping[str, tuple[float, float]]


class _HTTPProvider(LLMProvider):
    """Base commune : coûts optionnels et gestion HTTP normalisée."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str | None = None,
        client: httpx.AsyncClient | None = None,
        timeout_s: float = 60.0,
        prices: PricingMap | None = None,
        name: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        if not base_url.strip():
            raise LLMConfigError("base_url fournisseur requise")
        default_name = str(getattr(type(self), "name", type(self).__name__))
        resolved_name = (name or default_name).strip().lower()
        if not resolved_name:
            raise LLMConfigError("nom de gateway/endpoint requis")
        self.name = resolved_name
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self._client = client
        self._timeout_s = timeout_s
        self._prices = {key.strip(): value for key, value in (prices or {}).items()}
        self._headers = {
            str(key).strip(): str(value)
            for key, value in (headers or {}).items()
            if str(key).strip()
        }

    def estimate_cost(self, model: str, input_tokens: int, output_tokens: int) -> float:
        price = self._prices.get(model.strip())
        if price is None:
            return 0.0
        input_per_1k, output_per_1k = price
        return max(0.0, input_tokens / 1000 * input_per_1k + output_tokens / 1000 * output_per_1k)

    async def _post_json(
        self,
        *,
        url: str,
        headers: Mapping[str, str],
        payload: Mapping[str, Any],
        timeout_s: float | None,
        model: str,
    ) -> tuple[dict[str, Any], int]:
        timeout = timeout_s or self._timeout_s
        merged_headers = {**self._headers, **{str(k): str(v) for k, v in headers.items()}}
        started = time.perf_counter()
        try:
            if self._client is not None:
                response = await self._client.post(
                    url, headers=merged_headers, json=dict(payload), timeout=timeout
                )
            else:
                async with httpx.AsyncClient(timeout=timeout) as client:
                    response = await client.post(
                        url, headers=merged_headers, json=dict(payload)
                    )
        except httpx.TimeoutException as exc:
            raise LLMTimeoutError(
                f"timeout fournisseur {self.name} ({model})", provider=self.name, model=model
            ) from exc
        except httpx.HTTPError as exc:
            raise LLMProviderError(
                f"erreur réseau fournisseur {self.name}: {exc}",
                provider=self.name,
                model=model,
                retryable=True,
            ) from exc

        latency_ms = int((time.perf_counter() - started) * 1000)
        if response.status_code >= 400:
            retryable = response.status_code == 429 or response.status_code >= 500
            snippet = response.text[:300] if response.text else ""
            raise LLMProviderError(
                f"fournisseur {self.name} HTTP {response.status_code}: {snippet}",
                provider=self.name,
                model=model,
                retryable=retryable,
                status_code=response.status_code,
            )
        try:
            data = response.json()
        except ValueError as exc:
            raise LLMProviderError(
                f"réponse JSON invalide du fournisseur {self.name}",
                provider=self.name,
                model=model,
                retryable=False,
            ) from exc
        if not isinstance(data, dict):
            raise LLMProviderError(
                f"réponse inattendue du fournisseur {self.name}",
                provider=self.name,
                model=model,
                retryable=False,
            )
        return data, latency_ms


class AnthropicAdapter(_HTTPProvider):
    """Adapter Messages API Anthropic."""

    name = "anthropic"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str = "https://api.anthropic.com",
        client: httpx.AsyncClient | None = None,
        timeout_s: float = 60.0,
        prices: PricingMap | None = None,
        api_version: str = "2023-06-01",
        name: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(
            base_url=base_url,
            api_key=api_key,
            client=client,
            timeout_s=timeout_s,
            prices=prices,
            name=name,
            headers=headers,
        )
        self._api_version = api_version

    async def complete(self, model: str, request: LLMRequest) -> LLMResponse:
        if not model.strip():
            raise LLMConfigError("modèle Anthropic requis")
        headers = {
            "content-type": "application/json",
            "anthropic-version": self._api_version,
        }
        if self.api_key:
            headers["x-api-key"] = self.api_key
        payload: dict[str, Any] = {
            "model": model,
            "max_tokens": request.max_tokens,
            "temperature": request.temperature,
            "messages": [{"role": msg.role, "content": msg.content} for msg in request.messages],
        }
        if request.system is not None:
            payload["system"] = request.system
        if request.top_p is not None:
            payload["top_p"] = request.top_p

        data, latency_ms = await self._post_json(
            url=f"{self.base_url}/v1/messages",
            headers=headers,
            payload=payload,
            timeout_s=request.timeout_s,
            model=model,
        )
        blocks = data.get("content", [])
        text_parts: list[str] = []
        if isinstance(blocks, list):
            for block in blocks:
                if isinstance(block, dict) and block.get("type") == "text":
                    text_value = block.get("text")
                    if isinstance(text_value, str):
                        text_parts.append(text_value)
        usage_raw = data.get("usage")
        usage: dict[str, Any] = usage_raw if isinstance(usage_raw, dict) else {}
        input_tokens = int(usage.get("input_tokens", 0) or 0)
        output_tokens = int(usage.get("output_tokens", 0) or 0)
        return LLMResponse(
            text="".join(text_parts),
            provider=self.name,
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=self.estimate_cost(model, input_tokens, output_tokens),
            latency_ms=latency_ms,
            raw=data,
        )


class OpenAIAdapter(_HTTPProvider):
    """Adapter Chat Completions OpenAI (compatible endpoints /v1)."""

    name = "openai"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str = "https://api.openai.com/v1",
        client: httpx.AsyncClient | None = None,
        timeout_s: float = 60.0,
        prices: PricingMap | None = None,
        name: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(
            base_url=base_url,
            api_key=api_key,
            client=client,
            timeout_s=timeout_s,
            prices=prices,
            name=name,
            headers=headers,
        )

    async def complete(self, model: str, request: LLMRequest) -> LLMResponse:
        if not model.strip():
            raise LLMConfigError("modèle OpenAI requis")
        headers = {"content-type": "application/json"}
        if self.api_key:
            headers["authorization"] = f"Bearer {self.api_key}"
        messages: list[dict[str, str]] = []
        if request.system is not None:
            messages.append({"role": "system", "content": request.system})
        messages.extend({"role": msg.role, "content": msg.content} for msg in request.messages)
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "max_tokens": request.max_tokens,
            "temperature": request.temperature,
        }
        if request.top_p is not None:
            payload["top_p"] = request.top_p

        data, latency_ms = await self._post_json(
            url=f"{self.base_url}/chat/completions",
            headers=headers,
            payload=payload,
            timeout_s=request.timeout_s,
            model=model,
        )
        choices = data.get("choices")
        text = ""
        if isinstance(choices, list) and choices:
            first = choices[0]
            if isinstance(first, dict):
                message = first.get("message")
                if isinstance(message, dict) and isinstance(message.get("content"), str):
                    text = message["content"]
        usage_raw = data.get("usage")
        usage: dict[str, Any] = usage_raw if isinstance(usage_raw, dict) else {}
        input_tokens = int(usage.get("prompt_tokens", 0) or 0)
        output_tokens = int(usage.get("completion_tokens", 0) or 0)
        return LLMResponse(
            text=text,
            provider=self.name,
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=self.estimate_cost(model, input_tokens, output_tokens),
            latency_ms=latency_ms,
            raw=data,
        )


class OllamaAdapter(_HTTPProvider):
    """Adapter Ollama local (aucune clé API, coût par défaut nul)."""

    name = "ollama"

    def __init__(
        self,
        *,
        base_url: str = "http://localhost:11434",
        client: httpx.AsyncClient | None = None,
        timeout_s: float = 120.0,
        prices: PricingMap | None = None,
        name: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(
            base_url=base_url,
            api_key=None,
            client=client,
            timeout_s=timeout_s,
            prices=prices,
            name=name,
            headers=headers,
        )

    async def complete(self, model: str, request: LLMRequest) -> LLMResponse:
        if not model.strip():
            raise LLMConfigError("modèle Ollama requis")
        messages: list[dict[str, str]] = []
        if request.system is not None:
            messages.append({"role": "system", "content": request.system})
        messages.extend({"role": msg.role, "content": msg.content} for msg in request.messages)
        options: dict[str, Any] = {
            "temperature": request.temperature,
            "num_predict": request.max_tokens,
        }
        if request.top_p is not None:
            options["top_p"] = request.top_p
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "stream": False,
            "options": options,
        }
        data, latency_ms = await self._post_json(
            url=f"{self.base_url}/api/chat",
            headers={"content-type": "application/json"},
            payload=payload,
            timeout_s=request.timeout_s,
            model=model,
        )
        message = data.get("message")
        text = ""
        if isinstance(message, dict) and isinstance(message.get("content"), str):
            text = message["content"]
        input_tokens = int(data.get("prompt_eval_count", 0) or 0)
        output_tokens = int(data.get("eval_count", 0) or 0)
        return LLMResponse(
            text=text,
            provider=self.name,
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=self.estimate_cost(model, input_tokens, output_tokens),
            latency_ms=latency_ms,
            raw=data,
        )
