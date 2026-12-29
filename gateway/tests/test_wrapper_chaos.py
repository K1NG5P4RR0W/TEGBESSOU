import pytest

from app.wrappers.chaos import ChaosWrapper, InvalidTargetError
from app.wrappers.base import WrapperResult


def test_build_args_basic_with_key() -> None:
    w = ChaosWrapper(api_key="test-key")
    args = w.build_args("Example.com")
    assert args[0] == "curl"
    assert "chaos.projectdiscovery.io/dns/example.com" in " ".join(args)
    assert "Authorization: test-key" in " ".join(args)


def test_build_args_without_key_returns_error() -> None:
    w = ChaosWrapper(api_key=None)
    args = w.build_args("example.com")
    assert "ERROR: Chaos API key required" in " ".join(args)


def test_build_args_rejects_bad_targets() -> None:
    w = ChaosWrapper(api_key="key")
    for bad in ["", "not a domain", "http://x.com", "a;rm -rf /", "127.0.0.1", "example"]:
        with pytest.raises(Exception):
            w.build_args(bad)


def test_parse_normalizes_and_dedupes() -> None:
    w = ChaosWrapper(api_key="key")
    out = "api.example.com\nmail.example.com\napi.example.com\nWWW.example.com\n"
    result = w.parse(out, "Example.com")
    assert result.tool == "chaos"
    assert result.target == "example.com"
    values = sorted(i.value for i in result.items)
    assert values == ["api.example.com", "mail.example.com", "www.example.com"]
    assert all(i.kind == "subdomain" for i in result.items)
    assert all(i.metadata["source"] == "chaos" for i in result.items)


def test_parse_empty() -> None:
    w = ChaosWrapper(api_key="key")
    assert w.parse("", "example.com").items == []


def test_parse_filters_other_domains() -> None:
    w = ChaosWrapper(api_key="key")
    out = "other.domain.com\nx.example.com\n"
    r = w.parse(out, "example.com")
    assert [i.value for i in r.items] == ["x.example.com"]


def test_parse_handles_error_output() -> None:
    w = ChaosWrapper(api_key="key")
    result = w.parse("ERROR: Chaos API key required", "example.com")
    assert result.items == []


def test_build_args_rejects_empty_target() -> None:
    w = ChaosWrapper(api_key="key")
    with pytest.raises(Exception):
        w.build_args("")
