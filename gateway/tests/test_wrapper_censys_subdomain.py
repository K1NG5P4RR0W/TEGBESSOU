import pytest

from app.wrappers.censys_subdomain import CensysSubdomainWrapper, InvalidTargetError
from app.wrappers.base import WrapperResult


MOCK_JSON = {
    "result": {
        "hits": [
            {
                "parsed": {
                    "names": ["api.example.com", "www.example.com"]
                }
            },
            {
                "parsed": {
                    "names": ["mail.example.com"]
                }
            },
            {
                "parsed": {
                    "names": ["api.example.com", "other.domain.com"]
                }
            }
        ]
    }
}


def test_build_args_basic_with_credentials() -> None:
    w = CensysSubdomainWrapper(api_id="id", api_secret="secret")
    args = w.build_args("Example.com")
    assert args[0] == "curl"
    assert "search.censys.io/api/v2/hosts/search" in " ".join(args)
    assert "Authorization: Basic" in " ".join(args)
    assert "example.com" in " ".join(args)


def test_build_args_without_credentials_returns_error() -> None:
    w = CensysSubdomainWrapper(api_id=None, api_secret=None)
    args = w.build_args("example.com")
    assert "ERROR: Censys API credentials required" in " ".join(args)


def test_build_args_rejects_bad_targets() -> None:
    w = CensysSubdomainWrapper(api_id="id", api_secret="secret")
    for bad in ["", "not a domain", "http://x.com", "a;rm -rf /", "127.0.0.1", "example"]:
        with pytest.raises(Exception):
            w.build_args(bad)


def test_parse_normalizes_dedupes_and_keeps_source() -> None:
    import json
    w = CensysSubdomainWrapper(api_id="id", api_secret="secret")
    result = w.parse(json.dumps(MOCK_JSON), "Example.com")
    assert result.tool == "censys"
    assert result.target == "example.com"
    values = sorted(i.value for i in result.items)
    assert values == ["api.example.com", "mail.example.com", "www.example.com"]
    assert all(i.kind == "subdomain" for i in result.items)
    assert all(i.metadata["source"] == "censys" for i in result.items)


def test_parse_empty() -> None:
    import json
    w = CensysSubdomainWrapper(api_id="id", api_secret="secret")
    assert w.parse("", "example.com").items == []


def test_parse_filters_other_domains() -> None:
    import json
    data = {
        "result": {
            "hits": [
                {"parsed": {"names": ["api.example.com"]}},
                {"parsed": {"names": ["other.domain.com"]}}
            ]
        }
    }
    w = CensysSubdomainWrapper(api_id="id", api_secret="secret")
    r = w.parse(json.dumps(data), "example.com")
    assert [i.value for i in r.items] == ["api.example.com"]


def test_parse_handles_error_output() -> None:
    w = CensysSubdomainWrapper(api_id=None, api_secret=None)
    result = w.parse("ERROR: Censys API credentials required", "example.com")
    assert result.items == []


def test_build_args_rejects_empty_target() -> None:
    w = CensysSubdomainWrapper(api_id="id", api_secret="secret")
    with pytest.raises(Exception):
        w.build_args("")
