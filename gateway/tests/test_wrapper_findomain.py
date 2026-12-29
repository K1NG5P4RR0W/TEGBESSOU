import pytest

from app.wrappers.findomain import FindomainWrapper, InvalidTargetError
from app.wrappers.base import WrapperResult


def test_build_args_basic() -> None:
    w = FindomainWrapper()
    args = w.build_args("Example.com")
    assert args[0] == "findomain"
    assert "-t" in args
    assert "example.com" in args
    assert "-q" in args
    assert "-u" in args


def test_build_args_is_a_list_no_shell() -> None:
    args = FindomainWrapper().build_args("example.com")
    assert isinstance(args, list)
    assert "example.com" in args


def test_build_args_rejects_bad_targets() -> None:
    w = FindomainWrapper()
    for bad in ["", "not a domain", "http://x.com", "a;rm -rf /", "127.0.0.1", "example"]:
        with pytest.raises(Exception):
            w.build_args(bad)


def test_parse_normalizes_and_dedupes() -> None:
    w = FindomainWrapper()
    out = "api.example.com\nmail.example.com\napi.example.com\nWWW.example.com\n"
    result = w.parse(out, "Example.com")
    assert result.tool == "findomain"
    assert result.target == "example.com"
    values = sorted(i.value for i in result.items)
    assert values == ["api.example.com", "mail.example.com", "www.example.com"]
    assert all(i.kind == "subdomain" for i in result.items)
    assert all(i.metadata["source"] == "findomain" for i in result.items)


def test_parse_empty() -> None:
    assert FindomainWrapper().parse("", "example.com").items == []


def test_parse_filters_other_domains() -> None:
    out = "other.domain.com\nx.example.com\n"
    r = FindomainWrapper().parse(out, "example.com")
    assert [i.value for i in r.items] == ["x.example.com"]


def test_build_args_rejects_empty_target() -> None:
    w = FindomainWrapper()
    with pytest.raises(Exception):
        w.build_args("")
