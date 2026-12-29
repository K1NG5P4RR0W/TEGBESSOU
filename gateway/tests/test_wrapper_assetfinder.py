import pytest

from app.wrappers.assetfinder import AssetfinderWrapper, InvalidTargetError
from app.wrappers.base import WrapperResult


def test_build_args_basic() -> None:
    w = AssetfinderWrapper()
    assert w.build_args("Example.com") == [
        "assetfinder",
        "--subs-only",
        "example.com",
    ]


def test_build_args_is_a_list_no_shell() -> None:
    args = AssetfinderWrapper().build_args("example.com")
    assert isinstance(args, list)
    assert "example.com" in args


def test_build_args_rejects_bad_targets() -> None:
    w = AssetfinderWrapper()
    for bad in ["", "not a domain", "http://x.com", "a;rm -rf /", "127.0.0.1", "example"]:
        with pytest.raises(InvalidTargetError):
            w.build_args(bad)


def test_parse_normalizes_and_dedupes() -> None:
    w = AssetfinderWrapper()
    out = "api.example.com\nmail.example.com\napi.example.com\nWWW.example.com\n"
    result = w.parse(out, "Example.com")
    assert isinstance(result, WrapperResult)
    assert result.tool == "assetfinder"
    assert result.target == "example.com"
    values = sorted(i.value for i in result.items)
    assert values == ["api.example.com", "mail.example.com", "www.example.com"]
    assert all(i.kind == "subdomain" for i in result.items)
    assert all(i.metadata["source"] == "assetfinder" for i in result.items)


def test_parse_empty() -> None:
    assert AssetfinderWrapper().parse("", "example.com").items == []


def test_parse_filters_other_domains() -> None:
    out = "other.domain.com\nx.example.com\n"
    r = AssetfinderWrapper().parse(out, "example.com")
    assert [i.value for i in r.items] == ["x.example.com"]


def test_build_args_rejects_empty_target() -> None:
    w = AssetfinderWrapper()
    with pytest.raises(InvalidTargetError):
        w.build_args("")
