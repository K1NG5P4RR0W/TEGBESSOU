"""Tests B5.2.3.3 — cache DNS, transitions de politique et échecs runtime.

Le fragment est réellement généré par ``write_dnsmasq_fragment`` ; nginx et
dnsmasq sont remplacés par des espions déterministes (sauf la preuve
dnsmasq réelle ``dns_cache_probe_b5233.py`` et le test Docker runtime).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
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
)
from app.security.scope import ScopeRule

NOW = dt.datetime(2026, 12, 24, 10, 0, tzinfo=dt.UTC)
ENG = uuid.UUID("11111111-1111-4111-8111-111111111111")
ENG2 = uuid.UUID("33333333-3333-4333-8333-333333333333")
SCOPE = [ScopeRule(kind="domain", value="example.com", disposition="in_scope")]
OSINT_B = ["api.hackertarget.com"]


@pytest.fixture()
def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def make_policy(
    private_key: Ed25519PrivateKey,
    *,
    engagement_id: uuid.UUID = ENG,
    version: int = 1,
    status: PolicyStatus = PolicyStatus.ACTIVE,
    expires: dt.datetime | None = None,
    allowlist_a: list[str] | None = None,
) -> EgressPolicy:
    unsigned = EgressPolicy(
        policy_id=uuid.uuid4(),
        engagement_id=engagement_id,
        policy_version=version,
        created_at=NOW,
        expires_at=expires or NOW + dt.timedelta(hours=4),
        status=status,
        allowlist_a=allowlist_a or ["target.example.com"],
        allowlist_b=list(OSINT_B),
        metadata=PolicyMetadata(generator="gateway:egress-policy-generator:v1"),
        provenance=f"gateway:egress-policy-generator:v1:engagement:{engagement_id}",
        scope_hash=compute_scope_hash(SCOPE),
        fencing_epoch=7,  # R2-B : ancre d'autorité requise par le watcher
    )
    return sign_policy(unsigned, private_key)


def write_current(tmp_path: pathlib.Path, policy: EgressPolicy) -> None:
    eng_dir = tmp_path / "policy" / str(policy.engagement_id)
    eng_dir.mkdir(parents=True, exist_ok=True)
    target_name = f"v{policy.policy_version}.yaml"
    (eng_dir / target_name).write_text(policy.model_dump_json(indent=2) + "\n", encoding="utf-8")
    current = eng_dir / "current"
    if current.exists() or current.is_symlink():
        current.unlink()
    os.symlink(target_name, current)


class RuntimeSpy:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path) -> None:
        self.fragment = tmp_path / "dnsmasq.d" / "egress.conf"
        self.nginx_conf = tmp_path / "nginx.conf"
        self.pidfile = tmp_path / "dnsmasq.pid"
        self.state_dir = tmp_path / "state"
        self.calls: list[list[str]] = []
        self.kills: list[int] = []
        self.fragment_at_reload: bool | None = None
        self.fragment_at_kill: str | None = None
        self.broken_test = False
        self.broken_reload = False
        self.kill_failures_remaining = 0
        monkeypatch.setattr(watcher_mod, "_DNSMASQ_DIR", self.fragment.parent)
        monkeypatch.setattr(watcher_mod, "_NGINX_CONF", self.nginx_conf)
        monkeypatch.setattr(watcher_mod, "_DNSMASQ_PIDFILE", self.pidfile)
        monkeypatch.setenv("EGRESS_DNS_UPSTREAM", "127.0.0.11")
        monkeypatch.setenv("EGRESS_DNS_REBIND_OK", "")
        self.pidfile.write_text("4242\n", encoding="utf-8")

        def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
            self.calls.append(list(argv))
            if argv[:2] == ["nginx", "-t"]:
                return SimpleNamespace(
                    returncode=1 if self.broken_test else 0,
                    stdout=b"",
                    stderr=b"nginx test failed" if self.broken_test else b"",
                )
            if argv[:1] == ["nginx"] and "-s" in argv and argv[-1] == "reload":
                self.fragment_at_reload = self.fragment.exists()
                return SimpleNamespace(
                    returncode=1 if self.broken_reload else 0,
                    stdout=b"",
                    stderr=b"nginx reload failed" if self.broken_reload else b"",
                )
            raise AssertionError(f"commande inattendue: {argv}")

        def fake_kill(pid: int, sig: int) -> None:
            assert sig == watcher_mod.signal.SIGTERM
            if self.kill_failures_remaining > 0:
                self.kill_failures_remaining -= 1
                raise OSError("dnsmasq absent")
            self.fragment_at_kill = self.fragment.read_text(encoding="utf-8")
            self.kills.append(pid)

        monkeypatch.setattr(watcher_mod.subprocess, "run", fake_run)
        monkeypatch.setattr(watcher_mod.os, "kill", fake_kill)

    def watcher(
        self,
        tmp_path: pathlib.Path,
        private_key: Ed25519PrivateKey,
        clock: list[dt.datetime],
        cutoffs: list[tuple[uuid.UUID, str]],
    ) -> EgressPolicyWatcher:
        return EgressPolicyWatcher(
            tmp_path / "policy",
            self.state_dir,
            public_key=private_key.public_key(),
            now_fn=lambda: clock[0],
            on_activate=lambda policy: _apply_runtime(policy, self.state_dir),
            cutoff=lambda policy, reason: cutoffs.append((policy.engagement_id, reason)),
        )

    def state(self) -> dict[str, object]:
        return json.loads((self.state_dir / "active.json").read_text(encoding="utf-8"))

    def hosts_map(self) -> str:
        return (self.state_dir / "allowed_hosts.map").read_text(encoding="utf-8")

    def tls_map(self) -> str:
        return (self.state_dir / "allowed_tls_upstreams.map").read_text(encoding="utf-8")


def test_dynamic_conf_disables_negative_cache_without_default_upstream() -> None:
    conf = (
        pathlib.Path(__file__).resolve().parents[2] / "egress-gateway" / "dnsmasq-dynamic.conf"
    ).read_text(encoding="utf-8")
    lines = [line.strip() for line in conf.splitlines()]
    assert "no-negcache" in lines
    assert "no-resolv" in lines
    assert not any(line.startswith("server=") for line in lines)


def test_activation_writes_fragment_after_reload_then_restarts_dnsmasq(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = RuntimeSpy(monkeypatch, tmp_path)
    clock = [NOW]
    cutoffs: list[tuple[uuid.UUID, str]] = []
    policy = make_policy(private_key, allowlist_a=["target.example.com"])
    write_current(tmp_path, policy)
    watcher = spy.watcher(tmp_path, private_key, clock, cutoffs)

    assert watcher.scan_once() == ScanOutcome.ACTIVATED

    assert spy.fragment_at_reload is False
    assert spy.fragment_at_kill is not None
    assert "server=/target.example.com/127.0.0.11" in spy.fragment_at_kill
    assert "server=/api.hackertarget.com/127.0.0.11" in spy.fragment_at_kill
    assert [call[:2] for call in spy.calls] == [["nginx", "-t"], ["nginx", "-c"]]
    assert "-s" in spy.calls[1]
    assert spy.kills == [4242]
    assert spy.state()["engagement_id"] == str(ENG)
    assert "target.example.com" in spy.hosts_map()
    assert "target.example.com" in spy.tls_map()


def test_revocation_denies_all_and_restart_clears_runtime_state(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = RuntimeSpy(monkeypatch, tmp_path)
    clock = [NOW]
    cutoffs: list[tuple[uuid.UUID, str]] = []
    write_current(tmp_path, make_policy(private_key))
    watcher = spy.watcher(tmp_path, private_key, clock, cutoffs)
    assert watcher.scan_once() == ScanOutcome.ACTIVATED

    write_current(
        tmp_path,
        make_policy(private_key, version=2, status=PolicyStatus.REVOKED),
    )
    assert watcher.scan_once() == ScanOutcome.DEACTIVATED_REVOKED

    assert cutoffs == [(ENG, "revoked")]
    assert spy.kills == [4242, 4242]
    terminal_fragment = spy.fragment.read_text(encoding="utf-8")
    assert "server=" not in terminal_fragment
    assert spy.state()["engagement_id"] is None
    assert spy.state()["policy_version"] is None
    assert spy.hosts_map() == ""
    assert spy.tls_map() == ""
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert "server=" not in spy.fragment.read_text(encoding="utf-8")


def test_expiration_denies_all_and_cannot_reactivate_expired_policy(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = RuntimeSpy(monkeypatch, tmp_path)
    clock = [NOW]
    cutoffs: list[tuple[uuid.UUID, str]] = []
    expires = NOW + dt.timedelta(seconds=30)
    write_current(tmp_path, make_policy(private_key, expires=expires))
    watcher = spy.watcher(tmp_path, private_key, clock, cutoffs)
    assert watcher.scan_once() == ScanOutcome.ACTIVATED

    clock[0] = expires
    assert watcher.scan_once() == ScanOutcome.DEACTIVATED_EXPIRED
    assert cutoffs == [(ENG, "expired")]
    assert spy.kills == [4242, 4242]
    assert "server=" not in spy.fragment.read_text(encoding="utf-8")
    assert spy.state()["engagement_id"] is None
    assert spy.hosts_map() == ""
    assert spy.tls_map() == ""
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert "server=" not in spy.fragment.read_text(encoding="utf-8")


def test_replacement_removes_old_names_and_signals_new_cache(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = RuntimeSpy(monkeypatch, tmp_path)
    clock = [NOW]
    cutoffs: list[tuple[uuid.UUID, str]] = []
    write_current(tmp_path, make_policy(private_key, allowlist_a=["old.example.com"]))
    watcher = spy.watcher(tmp_path, private_key, clock, cutoffs)
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    assert "server=/old.example.com/" in spy.fragment.read_text(encoding="utf-8")

    write_current(
        tmp_path,
        make_policy(private_key, version=2, allowlist_a=["new.example.com"]),
    )
    assert watcher.scan_once() == ScanOutcome.ACTIVATED

    fragment = spy.fragment.read_text(encoding="utf-8")
    assert "server=/old.example.com/" not in fragment
    assert "server=/new.example.com/" in fragment
    assert "old.example.com" not in spy.hosts_map()
    assert "new.example.com" in spy.hosts_map()
    assert spy.kills == [4242, 4242]


def test_revocation_then_new_policy_leaves_no_old_residue(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = RuntimeSpy(monkeypatch, tmp_path)
    clock = [NOW]
    cutoffs: list[tuple[uuid.UUID, str]] = []
    write_current(tmp_path, make_policy(private_key, allowlist_a=["old.example.com"]))
    watcher = spy.watcher(tmp_path, private_key, clock, cutoffs)
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    write_current(
        tmp_path,
        make_policy(private_key, version=2, status=PolicyStatus.REVOKED),
    )
    assert watcher.scan_once() == ScanOutcome.DEACTIVATED_REVOKED
    write_current(
        tmp_path,
        make_policy(private_key, version=3, allowlist_a=["new.example.com"]),
    )
    assert watcher.scan_once() == ScanOutcome.ACTIVATED

    fragment = spy.fragment.read_text(encoding="utf-8")
    assert "old.example.com" not in fragment
    assert "new.example.com" in fragment
    assert "old.example.com" not in spy.hosts_map()
    assert spy.hosts_map().count("\n") == len(
        {"new.example.com", *OSINT_B}
    )
    assert spy.kills == [4242, 4242, 4242]


def test_second_engagement_is_refused_without_touching_runtime_or_cache(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = RuntimeSpy(monkeypatch, tmp_path)
    clock = [NOW]
    cutoffs: list[tuple[uuid.UUID, str]] = []
    active = make_policy(private_key, allowlist_a=["target.example.com"])
    write_current(tmp_path, active)
    watcher = spy.watcher(tmp_path, private_key, clock, cutoffs)
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    fragment_before = spy.fragment.read_text(encoding="utf-8")
    kills_before = list(spy.kills)

    other = make_policy(
        private_key,
        engagement_id=ENG2,
        version=1,
        allowlist_a=["other.example.com"],
    )
    eng_dir = tmp_path / "policy" / str(ENG2)
    eng_dir.mkdir(parents=True)
    (eng_dir / "v1.yaml").write_text(other.model_dump_json(indent=2) + "\n", encoding="utf-8")
    os.symlink("v1.yaml", eng_dir / "current")

    assert watcher.scan_once() == ScanOutcome.AMBIGUOUS
    assert spy.fragment.read_text(encoding="utf-8") == fragment_before
    assert spy.kills == kills_before
    assert cutoffs == []
    assert watcher.active_policy == active
    assert "other.example.com" not in spy.hosts_map()


def test_failed_initial_activation_leaves_deny_and_retries(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = RuntimeSpy(monkeypatch, tmp_path)
    clock = [NOW]
    cutoffs: list[tuple[uuid.UUID, str]] = []
    write_current(tmp_path, make_policy(private_key))
    watcher = spy.watcher(tmp_path, private_key, clock, cutoffs)
    spy.broken_test = True

    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is None
    assert not spy.fragment.exists()
    assert spy.kills == []
    assert spy.state()["engagement_id"] is None
    assert spy.hosts_map() == ""

    spy.broken_test = False
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    assert watcher.active_policy is not None
    assert "server=/target.example.com/" in spy.fragment.read_text(encoding="utf-8")
    assert spy.kills == [4242]


@pytest.mark.parametrize("failure", ["nginx_test", "nginx_reload"])
def test_nginx_failure_preserves_active_policy_and_retries(
    tmp_path: pathlib.Path,
    private_key: Ed25519PrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    spy = RuntimeSpy(monkeypatch, tmp_path)
    clock = [NOW]
    cutoffs: list[tuple[uuid.UUID, str]] = []
    write_current(tmp_path, make_policy(private_key, allowlist_a=["old.example.com"]))
    watcher = spy.watcher(tmp_path, private_key, clock, cutoffs)
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    fragment_v1 = spy.fragment.read_text(encoding="utf-8")
    assert spy.kills == [4242]

    write_current(
        tmp_path,
        make_policy(private_key, version=2, allowlist_a=["new.example.com"]),
    )
    if failure == "nginx_test":
        spy.broken_test = True
    else:
        spy.broken_reload = True

    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 1
    assert spy.state()["policy_version"] == 1
    assert spy.fragment.read_text(encoding="utf-8") == fragment_v1
    assert "new.example.com" not in spy.hosts_map()
    assert spy.kills == [4242]

    spy.broken_test = False
    spy.broken_reload = False
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 2
    assert "server=/new.example.com/" in spy.fragment.read_text(encoding="utf-8")
    assert "old.example.com" not in spy.hosts_map()
    assert spy.kills == [4242, 4242]


def test_dnsmasq_restart_failure_rolls_back_revocation_and_retries(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = RuntimeSpy(monkeypatch, tmp_path)
    clock = [NOW]
    cutoffs: list[tuple[uuid.UUID, str]] = []
    write_current(tmp_path, make_policy(private_key, allowlist_a=["old.example.com"]))
    watcher = spy.watcher(tmp_path, private_key, clock, cutoffs)
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    fragment_v1 = spy.fragment.read_text(encoding="utf-8")
    state_v1 = spy.state()

    write_current(
        tmp_path,
        make_policy(private_key, version=2, status=PolicyStatus.REVOKED),
    )
    spy.kill_failures_remaining = 1
    assert watcher.scan_once() == ScanOutcome.REJECTED

    assert cutoffs == [(ENG, "revoked")]
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 1
    assert spy.fragment.read_text(encoding="utf-8") == fragment_v1
    assert spy.state() == state_v1
    assert "old.example.com" in spy.hosts_map()
    assert spy.kills == [4242, 4242]

    assert watcher.scan_once() == ScanOutcome.DEACTIVATED_REVOKED
    assert watcher.active_policy is None
    assert "server=" not in spy.fragment.read_text(encoding="utf-8")
    assert spy.state()["engagement_id"] is None
    assert spy.hosts_map() == ""
    assert spy.kills == [4242, 4242, 4242]


def test_state_write_failure_keeps_previous_policy_without_runtime_change(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = RuntimeSpy(monkeypatch, tmp_path)
    clock = [NOW]
    cutoffs: list[tuple[uuid.UUID, str]] = []
    write_current(tmp_path, make_policy(private_key, allowlist_a=["old.example.com"]))
    watcher = spy.watcher(tmp_path, private_key, clock, cutoffs)
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    fragment_v1 = spy.fragment.read_text(encoding="utf-8")

    original_write_state = watcher._write_state
    attempts = {"count": 0}

    def failing_write_state(policy: EgressPolicy | None) -> None:
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise OSError("disque plein")
        original_write_state(policy)

    watcher._write_state = failing_write_state  # type: ignore[method-assign]
    write_current(
        tmp_path,
        make_policy(private_key, version=2, allowlist_a=["new.example.com"]),
    )
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 1
    assert spy.state()["policy_version"] == 1
    assert spy.fragment.read_text(encoding="utf-8") == fragment_v1
    assert spy.kills == [4242]

    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 2
    assert spy.kills == [4242, 4242]
    assert "new.example.com" in spy.hosts_map()


def test_terminate_dnsmasq_uses_pgrep_fallback_when_pidfile_absent(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pidfile = tmp_path / "missing.pid"
    monkeypatch.setattr(watcher_mod, "_DNSMASQ_PIDFILE", pidfile)
    calls: list[list[str]] = []
    killed: list[tuple[int, int]] = []

    def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append(list(argv))
        return SimpleNamespace(returncode=0, stdout=b"777\n", stderr=b"")

    monkeypatch.setattr(watcher_mod.subprocess, "run", fake_run)
    monkeypatch.setattr(watcher_mod.os, "kill", lambda pid, sig: killed.append((pid, sig)))

    watcher_mod._terminate_dnsmasq()

    assert calls == [["pgrep", "-x", "dnsmasq"]]
    assert killed == [(777, watcher_mod.signal.SIGTERM)]


def test_terminate_dnsmasq_failure_raises_apply_error(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(watcher_mod, "_DNSMASQ_PIDFILE", tmp_path / "missing.pid")

    def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
        if argv[0] == "pgrep":
            return SimpleNamespace(returncode=2, stdout=b"", stderr=b"pgrep: erreur")
        raise AssertionError(f"commande inattendue: {argv}")

    monkeypatch.setattr(watcher_mod.subprocess, "run", fake_run)
    with pytest.raises(EgressApplyError):
        watcher_mod._terminate_dnsmasq()
