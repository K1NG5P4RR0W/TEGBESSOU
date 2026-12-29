"""Tests pour le wrapper gau."""

import json

import pytest

from app.wrappers.base import WrapperResult
from app.wrappers.gau import GauWrapper, InvalidTargetError

# Sortie JSON Lines de gau (--json)
SAMPLE_JSON = "\n".join(
    [
        json.dumps(
            {
                "url": "https://example.com/page1",
                "source": "wayback",
                "timestamp": "2023-01-15T10:30:00Z",
            }
        ),
        json.dumps(
            {
                "url": "https://example.com/page2",
                "source": "commoncrawl",
                "timestamp": "2023-02-20T14:45:00Z",
            }
        ),
        json.dumps(
            {
                "url": "https://api.example.com/users",
                "source": "wayback",
                "timestamp": "2022-11-01T08:00:00Z",
            }
        ),
        "",  # ligne vide
        "pas-du-json",
        json.dumps({"sans_url": "x"}),
        json.dumps(
            {
                "url": "https://example.com/page1",
                "source": "otx",
            }
        ),  # doublon URL, source différente
    ]
)

# Sortie texte simple (ancienne version sans --json)
SAMPLE_TEXT = "\n".join(
    [
        "https://example.com/old1",
        "https://example.com/old2",
        "",
        "not a url",
        "https://api.example.com/v1",
    ]
)


def test_build_args_basic() -> None:
    w = GauWrapper()
    args = w.build_args("example.com")
    assert args[:2] == ["gau", "example.com"]
    assert "--subs" in args
    assert "--providers" in args
    idx = args.index("--providers")
    assert args[idx + 1] == "wayback,commoncrawl,otx,urlscan"
    assert "--json" in args
    assert "--timeout" in args
    assert args[args.index("--timeout") + 1] == "30"
    assert "--retries" in args
    assert args[args.index("--retries") + 1] == "2"


def test_build_args_without_subs() -> None:
    w = GauWrapper(include_subs=False)
    args = w.build_args("example.com")
    assert "--subs" not in args


def test_build_args_custom_providers() -> None:
    w = GauWrapper(providers=("wayback", "urlscan"))
    args = w.build_args("example.com")
    idx = args.index("--providers")
    assert args[idx + 1] == "wayback,urlscan"


def test_build_args_custom_timeout_retries() -> None:
    w = GauWrapper(timeout=60, retries=5)
    args = w.build_args("example.com")
    assert args[args.index("--timeout") + 1] == "60"
    assert args[args.index("--retries") + 1] == "5"


def test_build_args_is_a_list_no_shell() -> None:
    w = GauWrapper()
    args = w.build_args("example.com")
    assert isinstance(args, list)
    assert "example.com" in args


def test_build_args_rejects_bad_targets() -> None:
    w = GauWrapper()
    for bad in [
        "",
        "not a domain",
        "a;rm -rf /",
        "host&id",
        "`id`",
        "$PATH",
        "http://example.com",
        "example.com/path",
        "user@host",
        "192.168.1.1",
    ]:
        with pytest.raises(InvalidTargetError):
            w.build_args(bad)


def test_parse_json_extracts_historical_urls() -> None:
    result = GauWrapper().parse(SAMPLE_JSON, "example.com")
    assert isinstance(result, WrapperResult)
    assert result.tool == "gau"
    assert result.target == "example.com"

    values = sorted(i.value for i in result.items)
    expected = [
        "https://api.example.com/users",
        "https://example.com/page1",
        "https://example.com/page2",
    ]
    assert values == expected

    # Vérifier les métadonnées
    page1 = next(i for i in result.items if i.value == "https://example.com/page1")
    assert page1.kind == "historical_url"
    assert page1.metadata["source"] == "wayback"  # première occurrence conservée
    assert page1.metadata["timestamp"] == "2023-01-15T10:30:00Z"


def test_parse_json_dedupes_by_url_keeps_first_source() -> None:
    result = GauWrapper().parse(SAMPLE_JSON, "example.com")
    values = [i.value for i in result.items]
    assert values.count("https://example.com/page1") == 1
    page1 = next(i for i in result.items if i.value == "https://example.com/page1")
    assert page1.metadata["source"] == "wayback"  # pas "otx"


def test_parse_json_fallback_text_lines() -> None:
    # Mélange JSON + texte
    mixed = json.dumps({"url": "https://example.com/json", "source": "wayback"}) + "\nhttps://example.com/text\n"
    result = GauWrapper().parse(mixed, "example.com")
    values = sorted(i.value for i in result.items)
    assert values == ["https://example.com/json", "https://example.com/text"]


def test_parse_text_only_fallback() -> None:
    result = GauWrapper().parse(SAMPLE_TEXT, "example.com")
    values = sorted(i.value for i in result.items)
    expected = [
        "https://api.example.com/v1",
        "https://example.com/old1",
        "https://example.com/old2",
    ]
    assert values == expected
    # Sans --json, la source est "unknown"
    for item in result.items:
        assert item.metadata["source"] == "unknown"


def test_parse_empty() -> None:
    assert GauWrapper().parse("", "example.com").items == []


def test_parse_tolerates_garbage() -> None:
    valid = json.dumps({"url": "https://example.com/valid", "source": "wayback"})
    out = "garbage\n{invalid\n" + valid
    result = GauWrapper().parse(out, "example.com")
    assert len(result.items) == 1
    assert result.items[0].value == "https://example.com/valid"


def test_parse_skips_missing_url() -> None:
    out = json.dumps({"source": "wayback", "timestamp": "2023-01-01T00:00:00Z"})
    result = GauWrapper().parse(out, "example.com")
    assert result.items == []


def test_parse_preserves_timestamp() -> None:
    data = {
        "url": "https://example.com/test",
        "source": "wayback",
        "timestamp": "2023-06-15T12:00:00Z",
    }
    out = json.dumps(data)
    result = GauWrapper().parse(out, "example.com")
    item = result.items[0]
    assert item.metadata["timestamp"] == "2023-06-15T12:00:00Z"
    assert item.metadata["source"] == "wayback"


def test_parse_missing_timestamp() -> None:
    out = json.dumps({"url": "https://example.com/test", "source": "commoncrawl"})
    result = GauWrapper().parse(out, "example.com")
    item = result.items[0]
    assert "timestamp" not in item.metadata
    assert item.metadata["source"] == "commoncrawl"
