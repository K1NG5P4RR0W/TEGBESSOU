import pytest

from app.wrappers.base import WrapperResult
from app.wrappers.subdominator import InvalidTargetError, SubdominatorWrapper

SAMPLE = "\n".join([
    '{"subdomain":"api.example.com","source":"crt.sh"}',
    '{"subdomain":"mail.example.com","source":"ct"}',
    '{"subdomain":"api.example.com","source":"autre"}',
    "",
    "ceci-nest-pas-du-json",
    '{"sans_subdomain":"x"}',
    '{"subdomain":"WWW.example.com"}',
    '{"subdomain":"other.domain.com"}',
])


def test_build_args_basic() -> None:
    w = SubdominatorWrapper()
    args = w.build_args("Example.com")
    assert args[0] == "subdominator"
    assert "-d" in args
    assert "example.com" in args
    assert "-silent" in args
    assert "-json" in args


def test_build_args_is_a_list_no_shell() -> None:
    args = SubdominatorWrapper().build_args("example.com")
    assert isinstance(args, list)
    assert "example.com" in args


def test_build_args_rejects_bad_targets() -> None:
    w = SubdominatorWrapper()
    for bad in ["", "not a domain", "http://x.com", "a;rm -rf /", "127.0.0.1", "example"]:
        with pytest.raises(InvalidTargetError):
            w.build_args(bad)


def test_parse_dedupes_normalizes_and_keeps_source() -> None:
    result = SubdominatorWrapper().parse(SAMPLE, "Example.com")
    assert isinstance(result, WrapperResult)
    assert result.tool == "subdominator"
    assert result.target == "example.com"
    values = sorted(i.value for i in result.items)
    assert values == ["api.example.com", "mail.example.com", "www.example.com"]
    assert all(i.kind == "subdomain" for i in result.items)
    api = next(i for i in result.items if i.value == "api.example.com")
    assert api.metadata["source"] == "subdominator"
    assert api.metadata["source_detail"] == "crt.sh"


def test_parse_empty() -> None:
    assert SubdominatorWrapper().parse("", "example.com").items == []


def test_parse_tolerates_garbage() -> None:
    out = 'garbage\n{bad}\n{"subdomain":"x.example.com"}'
    r = SubdominatorWrapper().parse(out, "example.com")
    assert [i.value for i in r.items] == ["x.example.com"]


def test_parse_filters_other_domains() -> None:
    out = '{"subdomain":"other.domain.com"}\n{"subdomain":"x.example.com"}'
    r = SubdominatorWrapper().parse(out, "example.com")
    assert [i.value for i in r.items] == ["x.example.com"]


def test_build_args_rejects_empty_target() -> None:
    w = SubdominatorWrapper()
    with pytest.raises(InvalidTargetError):
        w.build_args("")
