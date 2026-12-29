"""Tests des adapters HTTP fournisseurs du LLM Router (P1b.11), hors réseau."""

from __future__ import annotations

import json

import httpx
import pytest

from app.llm.base import LLMConfigError, LLMProviderError, LLMRequest, LLMTimeoutError
from app.llm.providers import AnthropicAdapter, OllamaAdapter, OpenAIAdapter


def _client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _request(**kwargs) -> LLMRequest:
    return LLMRequest(
        system="Tu es un assistant.",
        messages=[{"role": "user", "content": "Ping"}],
        **kwargs,
    )


async def test_anthropic_adapter_builds_payload_and_parses_response() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        captured["json"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "content": [
                    {"type": "text", "text": "Bonjour"},
                    {"type": "tool_use", "id": "x"},
                    {"type": "text", "text": " monde"},
                ],
                "usage": {"input_tokens": 100, "output_tokens": 50},
            },
        )

    async with _client(handler) as client:
        adapter = AnthropicAdapter(
            api_key="sk-ant-test",
            client=client,
            prices={"claude-test": (0.01, 0.05)},
        )
        response = await adapter.complete(
            "claude-test",
            _request(temperature=0.3, max_tokens=128, top_p=0.9, timeout_s=12.0),
        )

    assert response.text == "Bonjour monde"
    assert response.provider == "anthropic"
    assert response.model == "claude-test"
    assert response.input_tokens == 100
    assert response.output_tokens == 50
    assert response.cost_usd == pytest.approx(0.01 * 100 / 1000 + 0.05 * 50 / 1000)
    assert response.latency_ms is not None
    assert captured["url"] == "https://api.anthropic.com/v1/messages"
    headers = captured["headers"]
    assert isinstance(headers, dict)
    assert headers["x-api-key"] == "sk-ant-test"
    assert headers["anthropic-version"] == "2023-06-01"
    payload = captured["json"]
    assert isinstance(payload, dict)
    assert payload["model"] == "claude-test"
    assert payload["max_tokens"] == 128
    assert payload["temperature"] == 0.3
    assert payload["top_p"] == 0.9
    assert payload["system"] == "Tu es un assistant."
    assert payload["messages"] == [{"role": "user", "content": "Ping"}]


async def test_openai_adapter_builds_payload_and_parses_response() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        captured["json"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"role": "assistant", "content": "Pong"}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 10},
            },
        )

    async with _client(handler) as client:
        adapter = OpenAIAdapter(
            api_key="sk-test",
            client=client,
            prices={"gpt-test": (0.002, 0.004)},
        )
        response = await adapter.complete("gpt-test", _request(temperature=0.5, max_tokens=256))

    assert response.text == "Pong"
    assert response.provider == "openai"
    assert response.input_tokens == 20
    assert response.output_tokens == 10
    assert response.cost_usd == pytest.approx(0.002 * 20 / 1000 + 0.004 * 10 / 1000)
    assert captured["url"] == "https://api.openai.com/v1/chat/completions"
    headers = captured["headers"]
    assert isinstance(headers, dict)
    assert headers["authorization"] == "Bearer sk-test"
    payload = captured["json"]
    assert isinstance(payload, dict)
    assert payload["model"] == "gpt-test"
    assert payload["messages"] == [
        {"role": "system", "content": "Tu es un assistant."},
        {"role": "user", "content": "Ping"},
    ]


async def test_openai_adapter_supports_gateway_alias_and_custom_headers() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"role": "assistant", "content": "OK"}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1},
            },
        )

    async with _client(handler) as client:
        adapter = OpenAIAdapter(
            api_key="sk-test",
            base_url="https://openrouter.ai/api/v1",
            client=client,
            name="OpenRouter",
            headers={"HTTP-Referer": "https://example.test", "X-Title": "TEGBESSOU"},
        )
        response = await adapter.complete("anthropic/claude", _request())

    assert adapter.name == "openrouter"
    assert response.provider == "openrouter"
    assert captured["url"] == "https://openrouter.ai/api/v1/chat/completions"
    headers = captured["headers"]
    assert isinstance(headers, dict)
    assert headers["http-referer"] == "https://example.test"
    assert headers["x-title"] == "TEGBESSOU"
    assert headers["authorization"] == "Bearer sk-test"


async def test_ollama_adapter_builds_payload_and_parses_response() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["json"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "message": {"role": "assistant", "content": "Local"},
                "prompt_eval_count": 30,
                "eval_count": 15,
            },
        )

    async with _client(handler) as client:
        adapter = OllamaAdapter(base_url="http://ollama.local:11434/", client=client)
        response = await adapter.complete(
            "qwen:7b", _request(temperature=0.1, max_tokens=512, top_p=0.8)
        )

    assert response.text == "Local"
    assert response.provider == "ollama"
    assert response.input_tokens == 30
    assert response.output_tokens == 15
    assert response.cost_usd == 0.0
    assert captured["url"] == "http://ollama.local:11434/api/chat"
    payload = captured["json"]
    assert isinstance(payload, dict)
    assert payload["model"] == "qwen:7b"
    assert payload["stream"] is False
    assert payload["options"] == {
        "temperature": 0.1,
        "num_predict": 512,
        "top_p": 0.8,
    }
    assert payload["messages"][0]["role"] == "system"


@pytest.mark.parametrize(
    ("status_code", "retryable"),
    [(429, True), (503, True), (400, False), (401, False)],
)
async def test_adapters_normalize_http_errors(status_code: int, retryable: bool) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, text="provider failure")

    async with _client(handler) as client:
        adapter = OpenAIAdapter(api_key="k", client=client)
        with pytest.raises(LLMProviderError) as exc_info:
            await adapter.complete("gpt-test", _request())
    assert exc_info.value.status_code == status_code
    assert exc_info.value.retryable is retryable
    assert "HTTP" in str(exc_info.value)


async def test_adapters_normalize_timeout_and_network_errors() -> None:
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    def network_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    async with _client(timeout_handler) as client:
        adapter = AnthropicAdapter(api_key="k", client=client)
        with pytest.raises(LLMTimeoutError) as timeout_info:
            await adapter.complete("claude-test", _request())
    assert timeout_info.value.retryable is True

    async with _client(network_handler) as client:
        adapter = OllamaAdapter(client=client)
        with pytest.raises(LLMProviderError) as network_info:
            await adapter.complete("qwen", _request())
    assert network_info.value.retryable is True
    assert network_info.value.provider == "ollama"


async def test_adapters_reject_invalid_response_and_empty_model() -> None:
    def invalid_json(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not-json")

    def non_object_json(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=["unexpected"])

    async with _client(invalid_json) as client:
        adapter = OpenAIAdapter(client=client)
        with pytest.raises(LLMProviderError) as exc_info:
            await adapter.complete("gpt", _request())
    assert exc_info.value.retryable is False

    async with _client(non_object_json) as client:
        adapter = AnthropicAdapter(client=client)
        with pytest.raises(LLMProviderError) as exc_info:
            await adapter.complete("claude", _request())
    assert exc_info.value.retryable is False

    adapter = OllamaAdapter()
    with pytest.raises(LLMConfigError):
        await adapter.complete("  ", _request())


def test_adapter_estimate_cost_without_prices_returns_zero() -> None:
    adapter = AnthropicAdapter()
    assert adapter.estimate_cost("unknown", 1000, 1000) == 0.0
    priced = AnthropicAdapter(prices={"claude": (1.0, 2.0)})
    assert priced.estimate_cost("claude", 1000, 1000) == 3.0
    assert priced.estimate_cost("unknown", 1000, 1000) == 0.0


def test_adapter_requires_base_url() -> None:
    with pytest.raises(LLMConfigError):
        AnthropicAdapter(base_url="   ")
