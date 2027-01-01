"""V1-E1-R1 : sécurisation de l'exemption locale DEC-013 (identité d'exécutable).

La faille corrigée : l'exemption de `run_noop` reposait sur le NOM de base de
l'exécutable (`args[0].rsplit("/")`), permettant à un binaire tiers portant le
nom d'un binaire autorisé (ex. `/tmp/echo`) d'obtenir l'exemption locale sans
fencing. La correction exige une IDENTITÉ : chemin absolu canonique dans la
liste EXACTE des exécutables approuvés, cible résolue dans la liste, fichier
régulier exécutable propriété de root non inscriptible, parents root non
inscriptibles. Toute ambiguïté => classé réseau => fencing requis.

Niveaux DEC-012 D6 : U (classification + identité injectée) + I (worker
effectif via fakeredis, processus réels locaux, preuve d'absence d'exécution).
"""

from __future__ import annotations

# ruff: noqa: E501, S108
import os
import pathlib
import stat
import types
import uuid
from typing import Any

import fakeredis.aioredis
import pytest

import app.worker as worker
from app.security.egress_lock import LOCK_KEY
from app.worker import (
    _noop_local_identity_ok,
    _noop_requires_network,
    run_noop,
    run_subfinder,
)

ENG = uuid.UUID("11111111-1111-4111-8111-111111111111")
_TOKEN = f"{ENG}:7:tok-r1"


def _fencing() -> dict:
    return {"engagement_id": str(ENG), "epoch": 7, "token": _TOKEN}


# ------------------------------------------------------- U : classification

def test_approved_exact_system_paths_are_local() -> None:
    for path in (
        "/bin/echo",
        "/usr/bin/echo",
        "/bin/id",
        "/usr/bin/id",
        "/bin/sleep",
        "/usr/bin/sleep",
    ):
        assert _noop_local_identity_ok(path) is True, path
        assert _noop_requires_network([path, "x"]) is False, path


def test_same_name_in_tmp_is_network(tmp_path: pathlib.Path) -> None:
    fake = tmp_path / "echo"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    assert _noop_local_identity_ok(str(fake)) is False
    assert _noop_requires_network([str(fake), "x"]) is True


def test_same_name_in_cwd_is_network() -> None:
    assert _noop_requires_network(["echo", "x"]) is True  # nom nu
    assert _noop_requires_network(["./echo", "x"]) is True
    assert _noop_requires_network(["bin/echo", "x"]) is True  # relatif


def test_dotdot_and_non_canonical_paths_are_network() -> None:
    for bad in (
        "/bin/../bin/echo",
        "/bin/./echo",
        "/bin//echo",
        "/bin/echo/",
        "/usr/bin//id",
    ):
        assert _noop_requires_network([bad, "x"]) is True, bad


def test_unknown_binary_is_network() -> None:
    assert _noop_requires_network(["/usr/bin/cat", "/etc/hostname"]) is True
    assert _noop_requires_network(["/usr/bin/false"]) is True  # retiré de la liste


def test_empty_or_untyped_argv_is_network() -> None:
    assert _noop_requires_network([]) is True
    assert _noop_requires_network(None) is True  # type: ignore[arg-type]
    assert _noop_requires_network(["/bin/echo", 1]) is True  # type: ignore[list-item]
    assert _noop_requires_network("/bin/echo") is True  # type: ignore[arg-type]


# ------------------------------- U : politique lien symbolique / identité (injectée)

_REAL_STAT = os.stat


def _patch_os(monkeypatch: pytest.MonkeyPatch, *, realpath: Any, st: Any, access: Any = os.access) -> None:
    monkeypatch.setattr(worker.os.path, "realpath", realpath)
    monkeypatch.setattr(worker.os, "stat", st)
    monkeypatch.setattr(worker.os, "access", access)


def test_symlink_to_non_approved_target_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_os(
        monkeypatch,
        realpath=lambda p: "/tmp/evil" if p == "/bin/echo" else p,
        st=_REAL_STAT,
    )
    assert _noop_local_identity_ok("/bin/echo") is False


def test_symlink_to_approved_target_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_os(
        monkeypatch,
        realpath=lambda p: "/usr/bin/echo" if p == "/bin/echo" else p,
        st=_REAL_STAT,
    )
    assert _noop_local_identity_ok("/bin/echo") is True


def test_non_regular_file_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    def _st_dir(path: str, *a: Any, **k: Any) -> Any:
        return types.SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o755, st_uid=0
        )

    _patch_os(monkeypatch, realpath=lambda p: p, st=_st_dir)
    assert _noop_local_identity_ok("/bin/echo") is False


def test_non_root_owner_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    def _st_uid(path: str, *a: Any, **k: Any) -> Any:
        st = _REAL_STAT(path)
        return types.SimpleNamespace(st_mode=st.st_mode, st_uid=1000)

    _patch_os(monkeypatch, realpath=lambda p: p, st=_st_uid)
    assert _noop_local_identity_ok("/bin/echo") is False


def test_world_writable_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    def _st_ww(path: str, *a: Any, **k: Any) -> Any:
        st = _REAL_STAT(path)
        return types.SimpleNamespace(st_mode=st.st_mode | stat.S_IWOTH, st_uid=0)

    _patch_os(monkeypatch, realpath=lambda p: p, st=_st_ww)
    assert _noop_local_identity_ok("/bin/echo") is False


def test_missing_executable_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    def _st_missing(path: str, *a: Any, **k: Any) -> Any:
        raise FileNotFoundError(path)

    _patch_os(monkeypatch, realpath=lambda p: p, st=_st_missing)
    assert _noop_local_identity_ok("/bin/echo") is False


# ------------------------------- I : comportement effectif du worker

async def _fenced_redis() -> fakeredis.aioredis.FakeRedis:
    redis = fakeredis.aioredis.FakeRedis()
    await redis.set(LOCK_KEY, _TOKEN)
    return redis


async def test_run_noop_approved_local_executes() -> None:
    redis = await _fenced_redis()
    result = await run_noop(
        {"redis": redis, "job_id": "r1-noop-ok"}, ["/bin/echo", "r1-local-ok"], 5.0
    )
    assert result["status"] == "done"
    assert "r1-local-ok" in result["stdout"]
    await redis.aclose()


async def test_run_noop_tmp_impostor_refused_no_execution(tmp_path: pathlib.Path) -> None:
    """Usurpation du nom : le faux binaire n'est JAMAIS exécuté (aucun
    fichier marqueur, stdout vide, refus fencing)."""
    marker = tmp_path / "should-not-exist"
    impostor = tmp_path / "echo"
    impostor.write_text(f"#!/bin/sh\ntouch {marker}\n")
    impostor.chmod(0o755)
    redis = await _fenced_redis()
    result = await run_noop(
        {"redis": redis, "job_id": "r1-noop-impostor"}, [str(impostor), "x"], 5.0
    )
    assert result["status"] == "failed"
    assert "fencing_missing" in (result.get("error") or "")
    assert result["stdout"] == ""
    assert not marker.exists()
    await redis.aclose()


async def test_run_noop_bare_name_and_empty_refused() -> None:
    redis = await _fenced_redis()
    for args in (["echo", "x"], []):
        result = await run_noop({"redis": redis, "job_id": "r1-noop-bad"}, args, 5.0)
        assert result["status"] == "failed"
        assert "fencing_missing" in (result.get("error") or "")
    await redis.aclose()


async def test_network_task_without_fencing_still_refused() -> None:
    redis = await _fenced_redis()
    result = await run_subfinder(
        {"redis": redis, "job_id": "r1-net-nofence"}, ["/bin/echo", "x"], 5.0
    )
    assert result["status"] == "failed"
    assert "fencing_missing" in (result.get("error") or "")
    await redis.aclose()


async def test_network_task_with_valid_fencing_still_runs(tmp_path: pathlib.Path) -> None:
    script = tmp_path / "fake_subfinder.py"
    script.write_text('import sys; sys.stdout.write("{}\\n")\n')
    redis = await _fenced_redis()
    result = await run_subfinder(
        {"redis": redis, "job_id": "r1-net-fenced"},
        ["python3", str(script)],
        5.0,
        fencing=_fencing(),
    )
    assert result["status"] == "done"
    await redis.aclose()
