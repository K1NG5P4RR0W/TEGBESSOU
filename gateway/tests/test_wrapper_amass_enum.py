import pytest

from app.wrappers.amass_enum import AmassEnumWrapper, InvalidTargetError
from app.wrappers.base import WrapperResult

SAMPLE = "\n".join([
    '{"name":"api.example.com","source":"crtsh","tag":"cert"}',
    '{"name":"mail.example.com","source":"dnsdumpster"}',
    '{"name":"api.example.com","source":"autre"}',
    "",
    "ceci-nest-pas-du-json",
    '{"sans_name":"x"}',
    '{"name":"WWW.example.com"}',
    '{"name":"other.domain.com"}',
])


def test_build_args_basic() -> None:
    w = AmassEnumWrapper()
    args = w.build_args("Example.com")
    assert args[0] == "amass"
    assert args[1] == "enum"
    assert "-d" in args
    assert "example.com" in args
    assert "-passive" in args
    assert "-json" in args


def test_build_args_flags() -> None:
    args = AmassEnumWrapper(passive=False).build_args("example.com")
    assert "-passive" not in args

    args = AmassEnumWrapper(sources=["crtsh", "github"]).build_args("example.com")
    assert "-src" in args
    idx = args.index("-src")
    assert "crtsh" in args[idx + 1]

    args = AmassEnumWrapper(exclude_sources=["alienvault"]).build_args("example.com")
    assert "-exclude-src" in args


def test_build_args_is_a_list_no_shell() -> None:
    args = AmassEnumWrapper().build_args("example.com")
    assert isinstance(args, list)
    assert "example.com" in args


def test_build_args_rejects_bad_targets() -> None:
    w = AmassEnumWrapper()
    for bad in ["", "not a domain", "http://x.com", "a;rm -rf /", "127.0.0.1", "example"]:
        with pytest.raises(InvalidTargetError):
            w.build_args(bad)


def test_parse_dedupes_normalizes_and_keeps_source() -> None:
    w = AmassEnumWrapper()
    result = w.parse(SAMPLE, "Example.com")
    assert isinstance(result, WrapperResult)
    assert result.tool == "amass"
    assert result.target == "example.com"
    values = sorted(i.value for i in result.items)
    assert values == ["api.example.com", "mail.example.com", "www.example.com"]
    assert all(i.kind == "subdomain" for i in result.items)
    api = next(i for i in result.items if i.value == "api.example.com")
    assert api.metadata["source"] == "amass"
    assert api.metadata["source_detail"] == "crtsh"


def test_parse_empty() -> None:
    assert AmassEnumWrapper().parse("", "example.com").items == []


def test_parse_tolerates_garbage() -> None:
    out = 'garbage\n{bad}\n{"name":"x.example.com"}'
    r = AmassEnumWrapper().parse(out, "example.com")
    assert [i.value for i in r.items] == ["x.example.com"]


def test_parse_filters_other_domains() -> None:
    out = '{"name":"other.domain.com"}\n{"name":"x.example.com"}'
    r = AmassEnumWrapper().parse(out, "example.com")
    assert [i.value for i in r.items] == ["x.example.com"]


def test_build_args_rejects_empty_target() -> None:
    w = AmassEnumWrapper()
    with pytest.raises(InvalidTargetError):
        w.build_args("")
