"""Tests pour le wrapper katana."""

import json

import pytest

from app.wrappers.base import WrapperResult
from app.wrappers.katana import InvalidTargetError, KatanaWrapper

# Sortie JSON Lines réaliste de katana (-j)
SAMPLE = "\n".join(
    [
        json.dumps(
            {
                "url": "https://api.example.com/users",
                "method": "GET",
                "path": "/api/users",
                "query": "page=1&limit=10",
                "status_code": 200,
                "content_length": 1024,
                "content_type": "application/json",
            }
        ),
        json.dumps(
            {
                "url": "https://api.example.com/users/123",
                "method": "GET",
                "path": "/api/users/123",
                "status_code": 200,
            }
        ),
        json.dumps(
            {
                "url": "https://example.com/login",
                "method": "POST",
                "path": "/login",
                "form": {"username": "test", "password": "secret"},
                "status_code": 200,
            }
        ),
        "",  # ligne vide
        "pas-du-json",
        json.dumps({"sans_url": "x"}),
        json.dumps(
            {
                "url": "https://api.example.com/users",
                "method": "GET",
            }
        ),  # doublon
        json.dumps(
            {
                "url": "https://cdn.example.com/app.js",
                "method": "GET",
                "source": "js",
                "status_code": 200,
            }
        ),
    ]
)


def test_build_args_basic() -> None:
    w = KatanaWrapper()
    args = w.build_args("https://example.com")
    assert args[:5] == ["katana", "-u", "https://example.com", "-j", "-silent"]
    assert "-d" in args
    assert args[args.index("-d") + 1] == "3"
    assert "-scope" in args
    assert args[args.index("-scope") + 1] == "rdn"
    assert "-timeout" in args
    assert "-rate-limit" in args
    assert "-jc" in args
    assert "-fx" in args


def test_build_args_domain_auto_prefix() -> None:
    w = KatanaWrapper()
    args = w.build_args("example.com")
    assert "https://example.com" in args


def test_build_args_headless() -> None:
    w = KatanaWrapper(headless=True)
    args = w.build_args("https://example.com")
    assert "-headless" in args


def test_build_args_no_js_crawling() -> None:
    w = KatanaWrapper(js_crawling=False)
    args = w.build_args("https://example.com")
    assert "-jc" not in args


def test_build_args_no_form_extraction() -> None:
    w = KatanaWrapper(form_extraction=False)
    args = w.build_args("https://example.com")
    assert "-fx" not in args


def test_build_args_custom_depth_and_rate() -> None:
    w = KatanaWrapper(depth=5, rate_limit=300)
    args = w.build_args("https://example.com")
    assert args[args.index("-d") + 1] == "5"
    assert args[args.index("-rate-limit") + 1] == "300"


def test_build_args_is_a_list_no_shell() -> None:
    w = KatanaWrapper()
    args = w.build_args("https://example.com")
    assert isinstance(args, list)
    assert "https://example.com" in args


def test_build_args_rejects_bad_targets() -> None:
    w = KatanaWrapper()
    for bad in ["", "not a url", "a;rm -rf /", "host&id", "`id`", "$PATH", "ftp://example.com"]:
        with pytest.raises(InvalidTargetError):
            w.build_args(bad)


def test_parse_extracts_endpoints_with_metadata() -> None:
    result = KatanaWrapper().parse(SAMPLE, "https://example.com")
    assert isinstance(result, WrapperResult)
    assert result.tool == "katana"
    assert result.target == "https://example.com"

    values = sorted(i.value for i in result.items)
    expected = [
        "https://api.example.com/users",
        "https://api.example.com/users/123",
        "https://cdn.example.com/app.js",
        "https://example.com/login",
    ]
    assert values == expected

    # Vérifier les métadonnées
    login = next(i for i in result.items if i.value == "https://example.com/login")
    assert login.kind == "endpoint"
    assert login.metadata["method"] == "POST"
    assert login.metadata["form"] == {"username": "test", "password": "secret"}


def test_parse_dedupes_by_url() -> None:
    result = KatanaWrapper().parse(SAMPLE, "https://example.com")
    values = [i.value for i in result.items]
    assert values.count("https://api.example.com/users") == 1


def test_parse_keeps_source_file() -> None:
    result = KatanaWrapper().parse(SAMPLE, "https://example.com")
    js_file = next(i for i in result.items if i.value == "https://cdn.example.com/app.js")
    assert js_file.metadata["source_file"] == "js"


def test_parse_fallback_when_no_form() -> None:
    out = json.dumps({"url": "https://example.com/page", "method": "GET"})
    result = KatanaWrapper().parse(out, "https://example.com")
    assert len(result.items) == 1
    assert result.items[0].value == "https://example.com/page"
    assert "form" not in result.items[0].metadata


def test_parse_empty() -> None:
    assert KatanaWrapper().parse("", "https://example.com").items == []


def test_parse_tolerates_garbage() -> None:
    out = "garbage\n{invalid\n" + json.dumps({"url": "https://example.com/test", "method": "GET"})
    result = KatanaWrapper().parse(out, "https://example.com")
    assert len(result.items) == 1
    assert result.items[0].value == "https://example.com/test"


def test_parse_skips_missing_url() -> None:
    out = json.dumps({"method": "GET", "path": "/test"})
    result = KatanaWrapper().parse(out, "https://example.com")
    assert result.items == []


def test_parse_status_code_and_content_type() -> None:
    out = json.dumps(
        {
            "url": "https://example.com/api",
            "method": "GET",
            "status_code": 200,
            "content_type": "application/json",
            "content_length": 512,
        }
    )
    result = KatanaWrapper().parse(out, "https://example.com")
    item = result.items[0]
    assert item.metadata["status_code"] == 200
    assert item.metadata["content_type"] == "application/json"
    assert item.metadata["content_length"] == 512
