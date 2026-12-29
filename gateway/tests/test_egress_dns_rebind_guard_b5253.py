"""B5.2.5.3 — Garde de production ``EGRESS_DNS_REBIND_OK`` (DEC-011, DEC-012 D2).

Niveau **unitaire** (logique pure + garde shell) : la variable était recopiée
verbatim dans le fragment dnsmasq sans aucune validation ; en production, une
valeur non vide ouvrait donc silencieusement ``rebind-domain-ok`` pour le nom
choisi. La garde impose :

- ``EGRESS_ENVIRONMENT`` absent ⇒ ``production`` (défaut fail-closed) ;
  valeur explicite hors {production, development, test} ⇒ refus ;
- ``EGRESS_DNS_REBIND_OK`` absente/vide ⇒ ``()``, tout environnement ;
- non vide hors ``test`` explicite ⇒ refus (production ET développement) ;
- en ``test``, alias = nom DNS minuscule sous ``.test`` uniquement
  (RFC 6761, jamais routable) ; tout le reste (espace interne, ``/``, ``;``,
  wildcard, jeton vide, whitespace-only) ⇒ refus ;
- ``_apply_runtime`` refuse AVANT l'écriture du fragment (état deny
  précédent conservé, aucune exemption activée) ;
- ``main()`` refuse au démarrage (retour 2), même entrypoint contourné ;
- ``entrypoint.sh`` refuse avant tout démarrage de service (garde shell
  exécutée réellement sur le script, cas de refus uniquement — elle sort
  avant tout effet de bord).

Le comportement réel de dnsmasq avec/sans exemption reste prouvé par les
probes runtime B5.2.3.2 (inchangées : le générateur pur n'a pas changé).
Ces tests ne démontrent aucun comportement Docker (DEC-012 D6).
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess

import pytest

from app.security import egress_watcher as watcher_mod
from app.security.egress_watcher import (
    EgressApplyError,
    RebindOkConfigError,
    _apply_runtime,
    parse_rebind_ok,
    rebind_ok_from_environ,
    resolve_egress_environment,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
ENTRYPOINT = REPO_ROOT / "egress-gateway" / "entrypoint.sh"


# ---------------------------------------------------------- classification


def test_absent_environment_defaults_to_production() -> None:
    """Défaut fail-closed : sans marqueur, le sas est en production."""
    assert resolve_egress_environment(None) == "production"
    assert resolve_egress_environment("production") == "production"
    assert resolve_egress_environment("development") == "development"
    assert resolve_egress_environment("test") == "test"


@pytest.mark.parametrize(
    "raw", ["prod", "Production", "PRODUCTION", " test", "test ", "", "staging", "0"]
)
def test_invalid_environment_is_refused(raw: str) -> None:
    with pytest.raises(RebindOkConfigError):
        resolve_egress_environment(raw)


# ---------------------------------------------------------- matrice principale


@pytest.mark.parametrize("environment", ["production", "development", "test"])
@pytest.mark.parametrize("raw", [None, ""])
def test_absent_or_empty_rebind_is_allowed_everywhere(environment: str, raw: str | None) -> None:
    """Production/développement/test + variable absente ou vide ⇒ normal."""
    assert parse_rebind_ok(raw, environment=environment) == ()


@pytest.mark.parametrize("environment", ["production", "development"])
def test_nonempty_rebind_refused_outside_explicit_test(environment: str) -> None:
    """Le cœur de la garde : même un alias de test valide est refusé en prod/dev."""
    with pytest.raises(RebindOkConfigError, match="non vide refusé"):
        parse_rebind_ok("target.test,other.test", environment=environment)


def test_production_is_the_default_guard() -> None:
    """Sans EGRESS_ENVIRONMENT du tout, une valeur non vide est refusée."""
    with pytest.raises(RebindOkConfigError):
        rebind_ok_from_environ({"EGRESS_DNS_REBIND_OK": "target.test"})


def test_test_environment_keeps_existing_alias_behaviour() -> None:
    """Test autorisé + alias valides ⇒ comportement existant conservé."""
    assert parse_rebind_ok("target.test,other.test", environment="test") == (
        "target.test",
        "other.test",
    )
    assert parse_rebind_ok("exempt.test", environment="test") == ("exempt.test",)
    # Espaces autour des jetons tolérés, doublons dédupliqués (ordre conservé).
    assert parse_rebind_ok("target.test, other.test,target.test", environment="test") == (
        "target.test",
        "other.test",
    )


# ---------------------------------------------------------- variantes de parsing


@pytest.mark.parametrize(
    "raw",
    [
        "   ",  # whitespace-only : non vide, aucun alias — refusé partout
        "\t",
        "target.test,,other.test",  # jeton vide
        ",target.test",  # jeton vide en tête
        "target.test,",  # jeton vide en queue
        "target.test, ,other.test",  # jeton espaces
        "target;other.test",  # mauvais séparateur
        "target.test;other.test",
        "bad domain.test",  # espace interne
        "target.test/other.test",  # injection de directive
        "*.test",  # wildcard
        "target.*.test",
        "example.com",  # hors .test
        "target.example.com",
        "test",  # TLD seul, aucun alias
        ".target.test",  # label vide
        "target..test",
        "target.test.",  # point final : refusé (forme stricte)
        "TARGET.TEST",  # casse : refusé (aucune normalisation silencieuse)
        "target_test.test",  # underscore hors charset DNS strict
        "-target.test",  # label commençant par '-'
        "target.test\nother.test",  # newline
        "target.test\rexit",  # CR
        "tar get.test",
    ],
)
def test_malformed_rebind_values_refused_in_test(raw: str) -> None:
    """En test même : toute forme ambiguë/malformée est refusée (fail-closed)."""
    with pytest.raises(RebindOkConfigError):
        parse_rebind_ok(raw, environment="test")


@pytest.mark.parametrize("raw", ["   ", "bad domain", "example.com", ",,"])
def test_malformed_rebind_values_refused_in_production(raw: str) -> None:
    with pytest.raises(RebindOkConfigError):
        parse_rebind_ok(raw, environment="production")


def test_unknown_environment_argument_refused() -> None:
    with pytest.raises(RebindOkConfigError):
        parse_rebind_ok("target.test", environment="staging")


# ---------------------------------------------------------- garde à l'activation


def _isolate_dnsmasq_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path) -> pathlib.Path:
    dnsmasq_dir = tmp_path / "dnsmasq.d"
    monkeypatch.setattr(watcher_mod, "_DNSMASQ_DIR", dnsmasq_dir)
    return dnsmasq_dir / "egress.conf"


def test_apply_runtime_refuses_before_writing_any_fragment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """Production + non vide ⇒ EgressApplyError, aucun fragment écrit :
    l'exception ne peut pas être activée, même partiellement."""
    fragment = _isolate_dnsmasq_dir(monkeypatch, tmp_path)
    monkeypatch.delenv("EGRESS_ENVIRONMENT", raising=False)
    monkeypatch.setenv("EGRESS_DNS_REBIND_OK", "target.test")
    with pytest.raises(EgressApplyError, match="rebinding refusée"):
        _apply_runtime(None, tmp_path / "state")
    assert not fragment.exists()


def test_apply_runtime_refuses_invalid_alias_in_test(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """Test + alias hors .test ⇒ refus sûr avant écriture."""
    fragment = _isolate_dnsmasq_dir(monkeypatch, tmp_path)
    monkeypatch.setenv("EGRESS_ENVIRONMENT", "test")
    monkeypatch.setenv("EGRESS_DNS_REBIND_OK", "example.com")
    with pytest.raises(EgressApplyError, match="rebinding refusée"):
        _apply_runtime(None, tmp_path / "state")
    assert not fragment.exists()


def test_apply_runtime_test_aliases_still_emit_exemptions(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """Test + alias valides ⇒ le fragment deny porte les exemptions connues
    (comportement B5.2.3.2 conservé) ; nginx/dnsmasq simulés au strict
    nécessaire pour atteindre l'écriture du fragment."""
    fragment = _isolate_dnsmasq_dir(monkeypatch, tmp_path)
    monkeypatch.setattr(watcher_mod, "_NGINX_CONF", tmp_path / "nginx.conf")
    monkeypatch.setenv("EGRESS_ENVIRONMENT", "test")
    monkeypatch.setenv("EGRESS_DNS_REBIND_OK", "target.test,other.test")
    monkeypatch.setenv("EGRESS_DNS_UPSTREAM", "127.0.0.11")

    def fake_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(watcher_mod.subprocess, "run", fake_run)
    monkeypatch.setattr(watcher_mod, "_terminate_dnsmasq", lambda: None)
    _apply_runtime(None, tmp_path / "state")
    text = fragment.read_text(encoding="utf-8")
    assert "rebind-domain-ok=/target.test/" in text
    assert "rebind-domain-ok=/other.test/" in text
    assert text.splitlines()[:2] == ["bogus-priv", "stop-dns-rebind"]


def test_apply_runtime_production_empty_rebind_denies_all(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """Production + vide ⇒ fragment deny sans exemption (comportement normal)."""
    fragment = _isolate_dnsmasq_dir(monkeypatch, tmp_path)
    monkeypatch.setattr(watcher_mod, "_NGINX_CONF", tmp_path / "nginx.conf")
    monkeypatch.delenv("EGRESS_ENVIRONMENT", raising=False)
    monkeypatch.setenv("EGRESS_DNS_REBIND_OK", "")

    def fake_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(watcher_mod.subprocess, "run", fake_run)
    monkeypatch.setattr(watcher_mod, "_terminate_dnsmasq", lambda: None)
    _apply_runtime(None, tmp_path / "state")
    assert "rebind-domain-ok" not in fragment.read_text(encoding="utf-8")


# ---------------------------------------------------------- garde au démarrage


def test_main_refuses_nonempty_rebind_at_startup(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """main() retourne 2 avant tout chargement/activation (patron upstream)."""
    monkeypatch.delenv("EGRESS_ENVIRONMENT", raising=False)
    monkeypatch.setenv("EGRESS_DNS_REBIND_OK", "target.test")
    rc = watcher_mod.main(
        [
            "--policy-dir",
            str(tmp_path),
            "--state-dir",
            str(tmp_path),
            "--public-key",
            str(tmp_path / "nonexistent.pub"),
        ]
    )
    assert rc == 2


def test_main_refuses_invalid_environment_at_startup(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    monkeypatch.setenv("EGRESS_ENVIRONMENT", "staging")
    monkeypatch.setenv("EGRESS_DNS_REBIND_OK", "")
    rc = watcher_mod.main(
        [
            "--policy-dir",
            str(tmp_path),
            "--state-dir",
            str(tmp_path),
            "--public-key",
            str(tmp_path / "nonexistent.pub"),
        ]
    )
    assert rc == 2


# ---------------------------------------------------------- garde entrypoint.sh


def test_entrypoint_guard_precedes_any_service_start() -> None:
    """Le script refuse avant génération de politique, nftables, dnsmasq."""
    script = ENTRYPOINT.read_text(encoding="utf-8")
    guard = script.index("Garde de production EGRESS_DNS_REBIND_OK")
    assert guard < script.index("mkdir -p /var/log/egress")
    assert guard < script.index("nft -f")
    assert guard < script.index("exec") if "exec" in script else True
    assert "EGRESS_ENVIRONMENT:-production" in script
    assert "REFUS fail-closed" in script


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash absent")
def test_entrypoint_shell_syntax_valid() -> None:
    bash = shutil.which("bash")
    assert bash is not None
    proc = subprocess.run(  # noqa: S603
        [bash, "-n", str(ENTRYPOINT)], capture_output=True, text=True, timeout=10
    )
    assert proc.returncode == 0, proc.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash absent")
@pytest.mark.parametrize(
    "env_extra",
    [
        {"EGRESS_ENVIRONMENT": "production", "EGRESS_DNS_REBIND_OK": "target.test"},
        {"EGRESS_ENVIRONMENT": "development", "EGRESS_DNS_REBIND_OK": "target.test"},
        {"EGRESS_DNS_REBIND_OK": "target.test"},  # défaut production
        {"EGRESS_ENVIRONMENT": "staging", "EGRESS_DNS_REBIND_OK": ""},
        {"EGRESS_ENVIRONMENT": "production", "EGRESS_DNS_REBIND_OK": "   "},
    ],
)
def test_entrypoint_refuses_before_any_startup(env_extra: dict[str, str]) -> None:
    """Exécution réelle du script en cas de refus : sortie 1, message explicite,
    avant tout effet de bord (la garde précède mkdir/nftables/services)."""
    env = {
        **os.environ,
        "WORKER_NET_SUBNET": "10.90.0.0/24",
        **env_extra,
    }
    bash = shutil.which("bash")
    assert bash is not None
    proc = subprocess.run(  # noqa: S603
        [bash, str(ENTRYPOINT)], capture_output=True, text=True, timeout=10, env=env
    )
    assert proc.returncode == 1
    assert "REFUS fail-closed" in proc.stderr
