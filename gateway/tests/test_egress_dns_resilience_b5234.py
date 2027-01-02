"""Tests B5.2.3.4 — résilience DNS, validation de l'amont et supervision.

Niveau unitaire/intégration watcher : validation stricte de
``EGRESS_DNS_UPSTREAM`` (un seul amont littéral IPv4/IPv6 + port optionnel),
absence de fallback implicite sur valeur vide, chemin deny/revocation jamais
bloqué par une variable invalide, arrêt dnsmasq déjà effectué non bloquant,
et boucle de supervision dnsmasq survivant aux sorties non nulles.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
import subprocess
import uuid
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.security import egress_watcher as watcher_mod
from app.security.egress_policy import (
    EgressPolicy,
    PolicyMetadata,
    PolicyStatus,
    compute_scope_hash,
    sign_policy,
)
from app.security.egress_watcher import (
    EgressApplyError,
    EgressPolicyWatcher,
    ScanOutcome,
    _apply_runtime,
    validate_dns_upstream,
    write_dnsmasq_fragment,
)
from app.security.scope import ScopeRule

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
ENTRYPOINT = REPO_ROOT / "egress-gateway" / "entrypoint.sh"

NOW = dt.datetime(2026, 12, 26, 10, 0, tzinfo=dt.UTC)
ENG = uuid.UUID("66666666-6666-4666-8666-666666666666")
SCOPE = [ScopeRule(kind="domain", value="example.com", disposition="in_scope")]
OSINT_B = ["api.hackertarget.com"]


@pytest.fixture()
def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def make_policy(
    private_key: Ed25519PrivateKey,
    *,
    version: int = 1,
    status: PolicyStatus = PolicyStatus.ACTIVE,
    allowlist_a: list[str] | None = None,
) -> EgressPolicy:
    unsigned = EgressPolicy(
        policy_id=uuid.uuid4(),
        engagement_id=ENG,
        policy_version=version,
        created_at=NOW,
        expires_at=NOW + dt.timedelta(hours=4),
        status=status,
        allowlist_a=allowlist_a or ["target.test"],
        allowlist_b=list(OSINT_B),
        metadata=PolicyMetadata(generator="gateway:egress-policy-generator:v1"),
        provenance=f"gateway:egress-policy-generator:v1:engagement:{ENG}",
        scope_hash=compute_scope_hash(SCOPE),
        fencing_epoch=7,  # R2-B : ancre d'autorité requise par le watcher
    )
    return sign_policy(unsigned, private_key)


def write_current(tmp_path: pathlib.Path, policy: EgressPolicy) -> None:
    eng_dir = tmp_path / "policy" / str(policy.engagement_id)
    eng_dir.mkdir(parents=True, exist_ok=True)
    target = f"v{policy.policy_version}.yaml"
    (eng_dir / target).write_text(policy.model_dump_json(indent=2) + "\n", encoding="utf-8")
    current = eng_dir / "current"
    if current.exists() or current.is_symlink():
        current.unlink()
    os.symlink(target, current)


class ApplySpy:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path) -> None:
        self.fragment = tmp_path / "dnsmasq.d" / "egress.conf"
        self.nginx_conf = tmp_path / "nginx.conf"
        self.pidfile = tmp_path / "dnsmasq.pid"
        self.state_dir = tmp_path / "state"
        self.calls: list[list[str]] = []
        self.kills: list[int] = []
        self.pidfile.write_text("4242\n", encoding="utf-8")
        monkeypatch.setattr(watcher_mod, "_DNSMASQ_DIR", self.fragment.parent)
        monkeypatch.setattr(watcher_mod, "_NGINX_CONF", self.nginx_conf)
        monkeypatch.setattr(watcher_mod, "_DNSMASQ_PIDFILE", self.pidfile)
        monkeypatch.setenv("EGRESS_DNS_REBIND_OK", "")

        def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
            self.calls.append(list(argv))
            if argv[:2] == ["nginx", "-t"]:
                return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
            if argv[:1] == ["nginx"] and "-s" in argv and argv[-1] == "reload":
                return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
            raise AssertionError(f"commande inattendue: {argv}")

        def fake_kill(pid: int, sig: int) -> None:
            assert sig == watcher_mod.signal.SIGTERM
            self.kills.append(pid)

        monkeypatch.setattr(watcher_mod.subprocess, "run", fake_run)
        monkeypatch.setattr(watcher_mod.os, "kill", fake_kill)

    def watcher(
        self,
        tmp_path: pathlib.Path,
        private_key: Ed25519PrivateKey,
        cutoffs: list[tuple[uuid.UUID, str]],
    ) -> EgressPolicyWatcher:
        return EgressPolicyWatcher(
            tmp_path / "policy",
            self.state_dir,
            public_key=private_key.public_key(),
            now_fn=lambda: NOW,
            on_activate=lambda policy: _apply_runtime(policy, self.state_dir),
            cutoff=lambda policy, reason: cutoffs.append((policy.engagement_id, reason)),
        )

    def state(self) -> dict[str, object]:
        return json.loads((self.state_dir / "active.json").read_text(encoding="utf-8"))

    def hosts_map(self) -> str:
        return (self.state_dir / "allowed_hosts.map").read_text(encoding="utf-8")


# ---------------------------------------------------- validation de l'amont DNS


@pytest.mark.parametrize(
    "value",
    [
        "9.9.9.9",
        "127.0.0.11",
        "127.0.0.1#5353",
        "2001:db8::1",
        "2001:db8::1#5353",
        "::1#53",
    ],
)
def test_validate_dns_upstream_accepts_literal_ip_with_optional_port(value: str) -> None:
    assert validate_dns_upstream(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        " ",
        " 9.9.9.9",
        "9.9.9.9 ",
        "9.9.9.9#",
        "9.9.9.9#0",
        "9.9.9.9#65536",
        "9.9.9.9#abc",
        "9.9.9.9#-1",
        "9.9.9.9#53#54",
        "9.9.9.9# 53",
        "dns.example.com",
        "9.9.9.9/24",
        "9.9.9.9,8.8.8.8",
        "9.9.9.9@eth0",
        "server=9.9.9.9",
        "9.9.9.9\nserver=/.//127.0.0.1",
        "9.9.9.9\r",
        "9.9.9.9\x00",
        "1.2.3",
        "999.1.1.1",
        "fe80::1%eth0",
        "[::1]#53",
    ],
)
def test_validate_dns_upstream_rejects_empty_hostname_port_and_injection(value: str) -> None:
    with pytest.raises(ValueError):
        validate_dns_upstream(value)


def test_fragment_emits_validated_upstream_for_ipv4_and_ipv6(
    private_key: Ed25519PrivateKey,
) -> None:
    policy = make_policy(private_key, allowlist_a=["target.test"])
    for upstream in ("127.0.0.1#5353", "2001:db8::1#5353"):
        fragment = write_dnsmasq_fragment(policy, upstream=upstream)
        assert f"server=/target.test/{upstream}" in fragment
        assert f"server=/api.hackertarget.com/{upstream}" in fragment


@pytest.mark.parametrize(
    "upstream",
    [
        "",
        "resolver.example.com",
        "9.9.9.9/24",
        "9.9.9.9\nserver=/.//127.0.0.1",
        "9.9.9.9#0",
    ],
)
def test_fragment_refuses_invalid_upstream_without_writing_server_lines(
    private_key: Ed25519PrivateKey, upstream: str
) -> None:
    policy = make_policy(private_key)
    with pytest.raises(ValueError):
        write_dnsmasq_fragment(policy, upstream=upstream)
    deny_fragment = write_dnsmasq_fragment(None, upstream=upstream)
    assert "server=" not in deny_fragment
    assert deny_fragment.splitlines()[:2] == ["bogus-priv", "stop-dns-rebind"]


# -------------------------------------------------------- application runtime


def test_apply_runtime_unset_upstream_uses_documented_default(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = ApplySpy(monkeypatch, tmp_path)
    monkeypatch.delenv("EGRESS_DNS_UPSTREAM", raising=False)
    _apply_runtime(make_policy(private_key), spy.state_dir)
    fragment = spy.fragment.read_text(encoding="utf-8")
    assert "server=/target.test/9.9.9.9" in fragment
    assert spy.kills == [4242]


@pytest.mark.parametrize("value", ["", "resolver.example.com", "9.9.9.9\nserver=/.//127.0.0.1"])
def test_apply_runtime_explicit_invalid_upstream_fails_closed_before_writing(
    tmp_path: pathlib.Path,
    private_key: Ed25519PrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    value: str,
) -> None:
    spy = ApplySpy(monkeypatch, tmp_path)
    monkeypatch.setenv("EGRESS_DNS_UPSTREAM", value)
    with pytest.raises(EgressApplyError, match="amont DNS invalide"):
        _apply_runtime(make_policy(private_key), spy.state_dir)
    assert not spy.fragment.exists()
    assert spy.calls == []
    assert spy.kills == []


def test_apply_runtime_deny_is_never_blocked_by_invalid_upstream(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = ApplySpy(monkeypatch, tmp_path)
    monkeypatch.setenv("EGRESS_DNS_UPSTREAM", "not-an-ip")
    _apply_runtime(None, spy.state_dir)
    fragment = spy.fragment.read_text(encoding="utf-8")
    assert "server=" not in fragment
    assert spy.kills == [4242]


def test_watcher_initial_activation_with_invalid_upstream_leaves_deny(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = ApplySpy(monkeypatch, tmp_path)
    monkeypatch.setenv("EGRESS_DNS_UPSTREAM", "")
    write_current(tmp_path, make_policy(private_key))
    watcher = spy.watcher(tmp_path, private_key, [])

    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is None
    assert "server=" not in spy.fragment.read_text(encoding="utf-8")
    assert spy.state()["engagement_id"] is None
    assert spy.hosts_map() == ""


def test_revocation_with_invalid_upstream_still_deactivates(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = ApplySpy(monkeypatch, tmp_path)
    monkeypatch.setenv("EGRESS_DNS_UPSTREAM", "127.0.0.11")
    cutoffs: list[tuple[uuid.UUID, str]] = []
    write_current(tmp_path, make_policy(private_key))
    watcher = spy.watcher(tmp_path, private_key, cutoffs)
    assert watcher.scan_once() == ScanOutcome.ACTIVATED

    monkeypatch.setenv("EGRESS_DNS_UPSTREAM", "invalid upstream")
    write_current(tmp_path, make_policy(private_key, version=2, status=PolicyStatus.REVOKED))
    assert watcher.scan_once() == ScanOutcome.DEACTIVATED_REVOKED
    assert cutoffs == [(ENG, "revoked")]
    assert watcher.active_policy is None
    assert "server=" not in spy.fragment.read_text(encoding="utf-8")
    assert spy.state()["engagement_id"] is None


def test_main_rejects_invalid_upstream_before_loading_key(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EGRESS_DNS_UPSTREAM", "")

    def fail_if_called(path: pathlib.Path) -> object:
        raise AssertionError("la clé ne doit pas être chargée avec une config invalide")

    monkeypatch.setattr(watcher_mod, "load_public_key", fail_if_called)
    rc = watcher_mod.main(
        [
            "--policy-dir",
            str(tmp_path / "policy"),
            "--state-dir",
            str(tmp_path / "state"),
            "--public-key",
            str(tmp_path / "missing.pub"),
        ]
    )
    assert rc == 2


# ----------------------------------------------------------- arrêt dnsmasq


def test_terminate_dnsmasq_already_stopped_is_success(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(watcher_mod, "_DNSMASQ_PIDFILE", tmp_path / "missing.pid")
    killed: list[tuple[int, int]] = []
    monkeypatch.setattr(
        watcher_mod.subprocess,
        "run",
        lambda argv, **kwargs: SimpleNamespace(returncode=1, stdout=b"", stderr=b""),
    )
    monkeypatch.setattr(watcher_mod.os, "kill", lambda pid, sig: killed.append((pid, sig)))
    watcher_mod._terminate_dnsmasq()
    assert killed == []


def test_terminate_dnsmasq_stale_pidfile_falls_back_to_running_process(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pidfile = tmp_path / "dnsmasq.pid"
    pidfile.write_text("4242\n", encoding="utf-8")
    monkeypatch.setattr(watcher_mod, "_DNSMASQ_PIDFILE", pidfile)
    killed: list[tuple[int, int]] = []

    def fake_kill(pid: int, sig: int) -> None:
        if pid == 4242:
            raise ProcessLookupError("pid obsolète")
        killed.append((pid, sig))

    monkeypatch.setattr(watcher_mod.os, "kill", fake_kill)
    monkeypatch.setattr(
        watcher_mod.subprocess,
        "run",
        lambda argv, **kwargs: SimpleNamespace(returncode=0, stdout=b"777\n", stderr=b""),
    )
    watcher_mod._terminate_dnsmasq()
    assert killed == [(777, watcher_mod.signal.SIGTERM)]


def test_terminate_dnsmasq_stale_pidfile_without_process_is_success(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pidfile = tmp_path / "dnsmasq.pid"
    pidfile.write_text("4242\n", encoding="utf-8")
    monkeypatch.setattr(watcher_mod, "_DNSMASQ_PIDFILE", pidfile)

    def fake_kill(pid: int, sig: int) -> None:
        raise ProcessLookupError("pid obsolète")

    monkeypatch.setattr(watcher_mod.os, "kill", fake_kill)
    monkeypatch.setattr(
        watcher_mod.subprocess,
        "run",
        lambda argv, **kwargs: SimpleNamespace(returncode=1, stdout=b"", stderr=b""),
    )
    watcher_mod._terminate_dnsmasq()


def test_terminate_dnsmasq_permission_failure_still_raises(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pidfile = tmp_path / "dnsmasq.pid"
    pidfile.write_text("4242\n", encoding="utf-8")
    monkeypatch.setattr(watcher_mod, "_DNSMASQ_PIDFILE", pidfile)

    def fake_kill(pid: int, sig: int) -> None:
        raise PermissionError("refusé")

    monkeypatch.setattr(watcher_mod.os, "kill", fake_kill)
    with pytest.raises(EgressApplyError):
        watcher_mod._terminate_dnsmasq()


# ------------------------------------------------------- supervision dnsmasq


def test_entrypoint_dnsmasq_supervision_survives_nonzero_exit() -> None:
    text = ENTRYPOINT.read_text(encoding="utf-8")
    assert 'dnsmasq -C "$DNSMASQ_CONF" || _dnsmasq_rc=$?' in text
    assert "while true; do dnsmasq" not in text
    subprocess.run(["bash", "-n", str(ENTRYPOINT)], check=True)  # noqa: S603, S607
