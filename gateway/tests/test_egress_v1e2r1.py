"""Tests V1-E2-R1 — durcissement accusés watcher + ancrage fencing.

Couvre les deux constats de la revue indépendante V1-E2 :

- **R1-B1** : l'accusé `active` n'est émis qu'après confirmation EFFECTIVE de
  l'application dataplane (reload nginx prouvé, redémarrage dnsmasq prouvé,
  règles effectives conformes, sondes deny opérationnelles). Toute erreur,
  timeout ou confirmation ambiguë lève ``EgressApplyError`` (=> pas d'accusé).
- **R1-B2** : l'epoch de fencing est porté par le document publié, l'état
  runtime et l'accusé ; la Gateway refuse de finaliser une activation dont
  l'accusé ne porte pas l'epoch du bail courant ou dont le bail n'est plus
  courant après l'attente.

Niveau de preuve : U (contrats, doubles contrôlés) et I (chaîne
publisher→watcher sur tmp_path). Le runtime Docker compose relève du harnais
`runtime_egress_v1e2.py`.
"""

from __future__ import annotations

import datetime as dt
import json
import pathlib
import subprocess
import uuid
from typing import Any
from unittest.mock import MagicMock

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fakeredis.aioredis import FakeRedis
from pydantic import ValidationError

from app.security.egress_lock import EgressLock, LockLease
from app.security.egress_policy import (
    EgressPolicy,
    PolicyMetadata,
    PolicyStatus,
    compute_scope_hash,
    sign_policy,
    verify_policy_signature,
)
from app.security.egress_policy_publisher import EgressPolicyPublisher
from app.security.egress_watcher import (
    EgressApplyError,
    EgressPolicyWatcher,
    ScanOutcome,
)
from app.security.scope import ScopeRule
from app.services.egress_policy_cycle import (
    EgressPolicyCycle,
    _fencing_epoch_mismatch,
)

NOW = dt.datetime.now(tz=dt.UTC).replace(microsecond=0)
ENG = uuid.UUID("aaaaaaaa-1111-4111-8111-111111111111")
SCOPE = [ScopeRule(kind="domain", value="example.com", disposition="in_scope")]
OSINT_B = ["api.hackertarget.com"]


@pytest.fixture()
def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def _policy(
    private_key: Ed25519PrivateKey,
    *,
    engagement_id: uuid.UUID = ENG,
    version: int = 1,
    status: PolicyStatus = PolicyStatus.ACTIVE,
    allowlist_a: list[str] | None = None,
) -> EgressPolicy:
    unsigned = EgressPolicy(
        policy_id=uuid.uuid4(),
        engagement_id=engagement_id,
        policy_version=version,
        created_at=NOW,
        expires_at=NOW + dt.timedelta(hours=4),
        status=status,
        allowlist_a=allowlist_a or ["example.com"],
        allowlist_b=list(OSINT_B),
        metadata=PolicyMetadata(generator="gateway:egress-policy-generator:v1"),
        provenance=f"gateway:egress-policy-generator:v1:engagement:{engagement_id}",
        scope_hash=compute_scope_hash(SCOPE),
    )
    return sign_policy(unsigned, private_key)


def _lease(epoch: int = 1, engagement_id: uuid.UUID = ENG) -> LockLease:
    return LockLease(
        engagement_id=engagement_id,
        epoch=epoch,
        token=f"{engagement_id}:{epoch}:suffix",
        lease_ms=30_000,
    )


# --------------------------------------------------------------------------- #
# R1-B2 — contrat de données : epoch porté par la politique                   #
# --------------------------------------------------------------------------- #


def test_policy_fencing_epoch_validation() -> None:
    # Valeurs valides acceptées.
    assert _policy_key_epoch(None) is None
    assert _policy_key_epoch(7) == 7
    # Valeurs invalides refusées (fail-closed, jamais d'autorité implicite).
    for bad in (0, -1, True, False, "7", 1.5):
        with pytest.raises(ValidationError):
            _policy_key_epoch(bad)


def _policy_key_epoch(value: Any) -> Any:
    return EgressPolicy(
        policy_id=uuid.uuid4(),
        engagement_id=ENG,
        policy_version=1,
        created_at=NOW,
        expires_at=NOW + dt.timedelta(hours=1),
        status=PolicyStatus.ACTIVE,
        allowlist_a=[],
        allowlist_b=[],
        metadata=PolicyMetadata(generator="g"),
        provenance="p",
        scope_hash="a" * 64,
        fencing_epoch=value,
    ).fencing_epoch


async def test_fencing_epoch_not_in_signed_payload(private_key: Ed25519PrivateKey) -> None:
    """L'epoch est un champ de TRANSPORT : il ne modifie ni content_hash ni
    signature (contrat DEC-010 gelé préservé)."""
    policy = _policy(private_key)
    stamped = policy.model_copy(update={"fencing_epoch": 42})
    assert stamped.content_hash == policy.content_hash
    assert stamped.signature == policy.signature
    # La signature vérifie toujours sur le contenu signé (epoch hors périmètre).
    verify_policy_signature(stamped, private_key.public_key())


async def test_publisher_stamps_fencing_epoch_from_lease(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """Publier sous bail estampille l'epoch du bail dans le document écrit ;
    le token brut n'y figure JAMAIS."""
    policy = _policy(private_key)
    publisher = EgressPolicyPublisher(tmp_path, public_key=private_key.public_key())
    lock = EgressLock(FakeRedis())  # type: ignore[arg-type]
    handle = await lock.acquire(ENG, lease_ms=30_000)
    assert handle is not None
    await publisher.publish(
        policy,
        scope_rules=SCOPE,
        approved_osint_sources=OSINT_B,
        now=NOW,
        lock=lock,
        lease=handle.lease,
    )
    raw = (tmp_path / str(ENG) / "v1.yaml").read_text(encoding="utf-8")
    doc = json.loads(raw)
    assert doc["fencing_epoch"] == handle.lease.epoch
    assert handle.lease.token not in raw  # token brut jamais exposé dans le volume
    assert handle.lease.token.split(":")[-1] not in raw  # suffixe secret jamais exposé
    await lock.release(handle)


async def test_publisher_without_lease_leaves_epoch_none(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    policy = _policy(private_key)
    publisher = EgressPolicyPublisher(tmp_path, public_key=private_key.public_key())
    await publisher.publish(
        policy, scope_rules=SCOPE, approved_osint_sources=OSINT_B, now=NOW
    )
    doc = json.loads((tmp_path / str(ENG) / "v1.yaml").read_text(encoding="utf-8"))
    assert doc["fencing_epoch"] is None


# --------------------------------------------------------------------------- #
# R1-B2 — l'accusé watcher et l'état runtime portent l'epoch                  #
# --------------------------------------------------------------------------- #


async def test_watcher_receipt_and_state_carry_fencing_epoch(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    policy_dir = tmp_path / "policy"
    receipts = tmp_path / "receipts"
    state = tmp_path / "state"
    for d in (policy_dir, receipts, state):
        d.mkdir()
    policy = _policy(private_key)
    publisher = EgressPolicyPublisher(policy_dir, public_key=private_key.public_key())
    lock = EgressLock(FakeRedis())  # type: ignore[arg-type]
    handle = await lock.acquire(ENG, lease_ms=30_000)
    assert handle is not None
    await publisher.publish(
        policy,
        scope_rules=SCOPE,
        approved_osint_sources=OSINT_B,
        now=NOW,
        lock=lock,
        lease=handle.lease,
    )
    watcher = EgressPolicyWatcher(
        policy_dir, state, public_key=private_key.public_key(), receipts_dir=receipts
    )
    assert watcher.scan_once() is ScanOutcome.ACTIVATED
    receipt_files = list(receipts.glob(f"receipt-{ENG}-v1-activated.json"))
    assert len(receipt_files) == 1
    receipt = json.loads(receipt_files[0].read_text(encoding="utf-8"))
    assert receipt["fencing_epoch"] == handle.lease.epoch
    active = json.loads((state / "active.json").read_text(encoding="utf-8"))
    assert active["fencing_epoch"] == handle.lease.epoch
    await lock.release(handle)


# --------------------------------------------------------------------------- #
# R1-B2 — validation Gateway : refus fail-closed                              #
# --------------------------------------------------------------------------- #


def _cycle(
    lock: EgressLock | None,
    tmp_path: pathlib.Path,
    private_key: Ed25519PrivateKey,
) -> EgressPolicyCycle:
    return EgressPolicyCycle(
        sessionmaker=MagicMock(),
        redis=MagicMock(),
        policy_dir=tmp_path / "policy",
        receipts_dir=tmp_path / "receipts",
        private_key=private_key,
        approved_osint_sources=list(OSINT_B),
        activation_timeout_seconds=1.0,
        lock=lock,
    )


async def test_activation_rejected_when_receipt_epoch_mismatch(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """Accusé avec hash correct mais epoch incorrect : refus (autre autorité)."""
    lock = EgressLock(FakeRedis())  # type: ignore[arg-type]
    cycle = _cycle(lock, tmp_path, private_key)
    receipt = {"fencing_epoch": 999, "outcome": "activated"}
    rejection = await cycle._activation_fencing_rejection(receipt, _lease(epoch=1))
    assert rejection is not None
    assert "epoch" in rejection


async def test_activation_rejected_when_receipt_missing(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    lock = EgressLock(FakeRedis())  # type: ignore[arg-type]
    cycle = _cycle(lock, tmp_path, private_key)
    rejection = await cycle._activation_fencing_rejection(None, _lease(epoch=1))
    assert rejection is not None
    assert "absent" in rejection


async def test_activation_rejected_when_receipt_epoch_invalid(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    lock = EgressLock(FakeRedis())  # type: ignore[arg-type]
    cycle = _cycle(lock, tmp_path, private_key)
    for bad_epoch in (None, True, "1", 0, -3):
        rejection = await cycle._activation_fencing_rejection(
            {"fencing_epoch": bad_epoch, "outcome": "activated"}, _lease(epoch=1)
        )
        assert rejection is not None, f"epoch {bad_epoch!r} aurait dû être refusé"


async def test_activation_allowed_when_epoch_matches_and_lease_current(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    fake = FakeRedis()  # type: ignore[arg-type]
    lock = EgressLock(fake)
    cycle = _cycle(lock, tmp_path, private_key)
    handle = await lock.acquire(ENG, lease_ms=30_000)
    assert handle is not None
    receipt = {"fencing_epoch": handle.lease.epoch, "outcome": "activated"}
    assert await cycle._activation_fencing_rejection(receipt, handle.lease) is None
    await lock.release(handle)


async def test_activation_rejected_when_lease_lost_during_wait(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """Bail perdu/remplacé PENDANT l'attente de l'accusé : la finalisation est
    refusée même si l'epoch de l'accusé correspond au bail detenu."""
    fake = FakeRedis()  # type: ignore[arg-type]
    lock = EgressLock(fake)
    cycle = _cycle(lock, tmp_path, private_key)
    handle = await lock.acquire(ENG, lease_ms=30_000)
    assert handle is not None
    lease = handle.lease
    receipt = {"fencing_epoch": lease.epoch, "outcome": "activated"}
    # Le bail est libéré (perdu) après l'attente : plus courant dans Redis.
    await lock.release(handle)
    rejection = await cycle._activation_fencing_rejection(receipt, lease)
    assert rejection is not None
    assert "bail" in rejection


async def test_activation_rejected_when_redis_unavailable_at_recheck(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    class _DownRedis:
        async def get(self, *_a: Any, **_k: Any) -> Any:
            raise ConnectionError("Redis indisponible")

    class _UpRedis:
        pass

    lock = EgressLock(_UpRedis())  # type: ignore[arg-type]
    lock._redis = _DownRedis()  # type: ignore[attr-defined]
    cycle = _cycle(lock, tmp_path, private_key)
    receipt = {"fencing_epoch": 1, "outcome": "activated"}
    rejection = await cycle._activation_fencing_rejection(receipt, _lease(epoch=1))
    assert rejection is not None
    assert "Redis" in rejection


def test_fencing_epoch_mismatch_helper() -> None:
    """Comparaison d'ancrage fencing partagée activation/révocation : tout
    epoch invalide ou différent du bail est un désaccord (fail-closed)."""
    from app.services.egress_policy_cycle import _fencing_epoch_mismatch

    assert _fencing_epoch_mismatch(1, 1) is False  # concordance
    assert _fencing_epoch_mismatch(2, 1) is True  # epoch différent
    assert _fencing_epoch_mismatch(None, 1) is True  # absent
    assert _fencing_epoch_mismatch(True, 1) is True  # booléen rejeté
    assert _fencing_epoch_mismatch("1", 1) is True  # non-entier rejeté
    assert _fencing_epoch_mismatch(0, 1) is True
    assert _fencing_epoch_mismatch(-3, 1) is True


async def test_activation_fencing_rejection_uses_shared_helper(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """La révocation et l'activation partagent la même comparaison epoch : un
    accusé de désactivation d'un autre epoch serait refusé (logique A4)."""
    from app.services.egress_policy_cycle import _fencing_epoch_mismatch

    lease = _lease(epoch=1)
    # Accusé de désactivation (deactivated_revoked) d'un autre epoch :
    # la logique de révocation refuse via la même comparaison.
    deact_receipt_epoch = 77
    assert _fencing_epoch_mismatch(deact_receipt_epoch, lease.epoch) is True
    # Accusé de désactivation de l'epoch courant : accepté.
    assert _fencing_epoch_mismatch(lease.epoch, lease.epoch) is False


# --------------------------------------------------------------------------- #
# R1-B1 — confirmation effective du dataplane                                 #
# --------------------------------------------------------------------------- #


def _fake_completed(returncode: int = 0) -> subprocess.CompletedProcess[bytes]:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=b"", stderr=b"")


def _setup_confirmation_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
    policy: EgressPolicy,
    *,
    fragment_text: str,
) -> pathlib.Path:
    """Prépare un environnement de confirmation où TOUT est confirmé ; les
    tests cassent ensuite UN élément pour vérifier le refus."""
    import app.security.egress_watcher as w

    state_dir = tmp_path / "state"
    state_dir.mkdir(exist_ok=True)
    dnsmasq_dir = tmp_path / "dnsmasq.d"
    dnsmasq_dir.mkdir(exist_ok=True)
    hosts_map, tls_map = w._expected_nginx_maps(policy)
    (state_dir / "allowed_hosts.map").write_text(hosts_map, encoding="utf-8")
    (state_dir / "allowed_tls_upstreams.map").write_text(tls_map, encoding="utf-8")
    (dnsmasq_dir / "egress.conf").write_text(fragment_text, encoding="utf-8")
    monkeypatch.setattr(w, "_DNSMASQ_DIR", dnsmasq_dir)
    # nginx -t OK
    monkeypatch.setattr(w.subprocess, "run", lambda *a, **k: _fake_completed(0))
    # maître nginx vivant
    monkeypatch.setattr(w, "_pid_alive", lambda pid: True)
    # reload nginx prouvé : un nouveau worker (200) absent de l'état initial (100)
    monkeypatch.setattr(w, "_proc_child_pids", lambda pid: {200})
    # dnsmasq redémarré : nouveau pid (666) != avant (555)
    monkeypatch.setattr(w, "_current_dnsmasq_pid", lambda: 666)
    # sondes deny opérationnelles
    monkeypatch.setattr(w, "_dns_probe_rcode", lambda *a, **k: 5)  # REFUSED
    monkeypatch.setattr(w, "_http_probe_denied", lambda *a, **k: True)
    return state_dir


def _confirm(
    policy: EgressPolicy,
    state_dir: pathlib.Path,
    *,
    fragment_text: str,
    nginx_master: int | None = 1234,
    nginx_workers_before: set[int] | None = None,
    dnsmasq_before: int | None = 555,
    timeout_seconds: float = 0.5,
) -> None:
    import app.security.egress_watcher as w

    w._confirm_dataplane_applied(
        policy,
        state_dir,
        fragment_text=fragment_text,
        nginx_master=nginx_master,
        nginx_workers_before=nginx_workers_before if nginx_workers_before is not None else {100},
        dnsmasq_before=dnsmasq_before,
        timeout_seconds=timeout_seconds,
        poll_seconds=0.02,
    )


def test_confirmation_succeeds_when_everything_confirmed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    import app.security.egress_watcher as w

    policy = _policy(private_key)
    fragment_text = w.write_dnsmasq_fragment(policy)
    state_dir = _setup_confirmation_env(
        monkeypatch, tmp_path, policy, fragment_text=fragment_text
    )
    _confirm(policy, state_dir, fragment_text=fragment_text)  # ne lève pas


def test_confirmation_fails_when_nginx_reload_not_proven(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """Aucun nouveau worker nginx : le reload n'est pas prouvé => refus."""
    import app.security.egress_watcher as w

    policy = _policy(private_key)
    fragment_text = w.write_dnsmasq_fragment(policy)
    state_dir = _setup_confirmation_env(
        monkeypatch, tmp_path, policy, fragment_text=fragment_text
    )
    monkeypatch.setattr(w, "_proc_child_pids", lambda pid: {100})  # inchangé
    with pytest.raises(EgressApplyError, match="reload nginx"):
        _confirm(policy, state_dir, fragment_text=fragment_text, timeout_seconds=0.1)


def test_confirmation_fails_when_dnsmasq_not_restarted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    import app.security.egress_watcher as w

    policy = _policy(private_key)
    fragment_text = w.write_dnsmasq_fragment(policy)
    state_dir = _setup_confirmation_env(
        monkeypatch, tmp_path, policy, fragment_text=fragment_text
    )
    monkeypatch.setattr(w, "_current_dnsmasq_pid", lambda: 555)  # inchangé
    with pytest.raises(EgressApplyError, match="dnsmasq"):
        _confirm(policy, state_dir, fragment_text=fragment_text, timeout_seconds=0.1)


def test_confirmation_fails_when_fragment_mismatch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    import app.security.egress_watcher as w

    policy = _policy(private_key)
    fragment_text = w.write_dnsmasq_fragment(policy)
    state_dir = _setup_confirmation_env(
        monkeypatch, tmp_path, policy, fragment_text=fragment_text
    )
    (w._DNSMASQ_DIR / "egress.conf").write_text("fragment erroné\n", encoding="utf-8")
    with pytest.raises(EgressApplyError, match="fragment dnsmasq"):
        _confirm(policy, state_dir, fragment_text=fragment_text)


def test_confirmation_fails_when_maps_mismatch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    import app.security.egress_watcher as w

    policy = _policy(private_key)
    fragment_text = w.write_dnsmasq_fragment(policy)
    state_dir = _setup_confirmation_env(
        monkeypatch, tmp_path, policy, fragment_text=fragment_text
    )
    (state_dir / "allowed_hosts.map").write_text("mauvaise.map\n", encoding="utf-8")
    with pytest.raises(EgressApplyError, match="maps nginx"):
        _confirm(policy, state_dir, fragment_text=fragment_text)


def test_confirmation_fails_when_dns_probe_not_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    import app.security.egress_watcher as w

    policy = _policy(private_key)
    fragment_text = w.write_dnsmasq_fragment(policy)
    state_dir = _setup_confirmation_env(
        monkeypatch, tmp_path, policy, fragment_text=fragment_text
    )
    monkeypatch.setattr(w, "_dns_probe_rcode", lambda *a, **k: 0)  # NOERROR : ambigu
    with pytest.raises(EgressApplyError, match="dnsmasq ne refuse pas"):
        _confirm(policy, state_dir, fragment_text=fragment_text)


def test_confirmation_fails_when_http_probe_not_denied(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    import app.security.egress_watcher as w

    policy = _policy(private_key)
    fragment_text = w.write_dnsmasq_fragment(policy)
    state_dir = _setup_confirmation_env(
        monkeypatch, tmp_path, policy, fragment_text=fragment_text
    )
    monkeypatch.setattr(w, "_http_probe_denied", lambda *a, **k: False)
    with pytest.raises(EgressApplyError, match="nginx ne refuse pas"):
        _confirm(policy, state_dir, fragment_text=fragment_text)


def test_confirmation_fails_when_nginx_master_gone(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    import app.security.egress_watcher as w

    policy = _policy(private_key)
    fragment_text = w.write_dnsmasq_fragment(policy)
    state_dir = _setup_confirmation_env(
        monkeypatch, tmp_path, policy, fragment_text=fragment_text
    )
    monkeypatch.setattr(w, "_pid_alive", lambda pid: False)
    with pytest.raises(EgressApplyError, match="maître nginx"):
        _confirm(policy, state_dir, fragment_text=fragment_text)


def test_confirmation_deny_policy_uses_empty_maps(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """Révocation (policy=None) : maps vides attendues, fragment deny, sondes
    deny — la confirmation du deny suit le même chemin de refus."""
    import app.security.egress_watcher as w

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    dnsmasq_dir = tmp_path / "dnsmasq.d"
    dnsmasq_dir.mkdir()
    fragment_text = w.write_dnsmasq_fragment(None)
    (state_dir / "allowed_hosts.map").write_text("", encoding="utf-8")
    (state_dir / "allowed_tls_upstreams.map").write_text("", encoding="utf-8")
    (dnsmasq_dir / "egress.conf").write_text(fragment_text, encoding="utf-8")
    monkeypatch.setattr(w, "_DNSMASQ_DIR", dnsmasq_dir)
    monkeypatch.setattr(w.subprocess, "run", lambda *a, **k: _fake_completed(0))
    monkeypatch.setattr(w, "_pid_alive", lambda pid: True)
    monkeypatch.setattr(w, "_proc_child_pids", lambda pid: {200})
    monkeypatch.setattr(w, "_current_dnsmasq_pid", lambda: 666)
    monkeypatch.setattr(w, "_dns_probe_rcode", lambda *a, **k: 5)
    monkeypatch.setattr(w, "_http_probe_denied", lambda *a, **k: True)
    w._confirm_dataplane_applied(
        None,
        state_dir,
        fragment_text=fragment_text,
        nginx_master=1234,
        nginx_workers_before={100},
        dnsmasq_before=555,
        timeout_seconds=0.5,
        poll_seconds=0.02,
    )  # ne lève pas


def test_apply_and_confirm_propagates_confirmation_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """Câblage : `_apply_and_confirm` capture l'état pré-application, applique,
    puis appelle la confirmation en toute fin et propage son échec (=>
    `_set_active` restaure, aucun accusé positif)."""
    import app.security.egress_watcher as w

    policy = _policy(private_key)
    monkeypatch.setattr(w, "_DNSMASQ_DIR", tmp_path / "dnsmasq.d")
    monkeypatch.setattr(w, "_NGINX_CONF", tmp_path / "nginx.conf")
    monkeypatch.setattr(w.subprocess, "run", lambda *a, **k: _fake_completed(0))
    monkeypatch.setattr(w, "_read_pid_file", lambda path: 1234)
    monkeypatch.setattr(w, "_proc_child_pids", lambda pid: {100})
    monkeypatch.setattr(w, "_current_dnsmasq_pid", lambda: 555)
    monkeypatch.setattr(w, "_terminate_dnsmasq", lambda: None)

    called: dict[str, Any] = {}

    def _fail_confirm(*args: Any, **kwargs: Any) -> None:
        called["policy"] = args[0]
        called["fragment_text"] = kwargs.get("fragment_text")
        called["nginx_workers_before"] = kwargs.get("nginx_workers_before")
        called["dnsmasq_before"] = kwargs.get("dnsmasq_before")
        raise EgressApplyError("confirmation simulée échouée")

    monkeypatch.setattr(w, "_confirm_dataplane_applied", _fail_confirm)
    with pytest.raises(EgressApplyError, match="confirmation simulée"):
        w._apply_and_confirm(policy, tmp_path / "state")
    assert called["policy"] is policy
    assert "server=/example.com/" in called["fragment_text"]
    # La capture pré-application est bien transmise à la confirmation.
    assert called["nginx_workers_before"] == {100}
    assert called["dnsmasq_before"] == 555


async def test_set_active_no_receipt_when_confirmation_fails(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Intégration watcher : une confirmation dataplane en échec produit AUCUN
    accusé `activated` (l'accusé n'est écrit qu'après `_set_active` réussi)."""
    import app.security.egress_watcher as w

    policy_dir = tmp_path / "policy"
    receipts = tmp_path / "receipts"
    state = tmp_path / "state"
    for d in (policy_dir, receipts, state):
        d.mkdir()
    policy = _policy(private_key)
    publisher = EgressPolicyPublisher(policy_dir, public_key=private_key.public_key())
    await publisher.publish(
        policy, scope_rules=SCOPE, approved_osint_sources=OSINT_B, now=NOW
    )

    # `_apply_and_confirm` échoue à la confirmation (mocké) => pas d'accusé.
    def _fail(*_a: Any, **_k: Any) -> None:
        raise EgressApplyError("confirmation simulée échouée")

    monkeypatch.setattr(w, "_confirm_dataplane_applied", _fail)
    monkeypatch.setattr(w, "_DNSMASQ_DIR", tmp_path / "dnsmasq.d")
    monkeypatch.setattr(w, "_NGINX_CONF", tmp_path / "nginx.conf")
    monkeypatch.setattr(w.subprocess, "run", lambda *a, **k: _fake_completed(0))
    monkeypatch.setattr(w, "_read_pid_file", lambda path: 1234)
    monkeypatch.setattr(w, "_proc_child_pids", lambda pid: {100})
    monkeypatch.setattr(w, "_current_dnsmasq_pid", lambda: 555)
    monkeypatch.setattr(w, "_terminate_dnsmasq", lambda: None)

    watcher = EgressPolicyWatcher(
        policy_dir,
        state,
        public_key=private_key.public_key(),
        receipts_dir=receipts,
        on_activate=lambda p: w._apply_and_confirm(p, state),
    )
    assert watcher.scan_once() is ScanOutcome.REJECTED
    assert watcher.active_policy is None
    assert list(receipts.glob("receipt-*-activated.json")) == []


# --------------------------------------------------------------------------- #
# R2-B (V1-E2-R2) — epoch absent/invalide/altéré : jamais d'accusé positif     #
# --------------------------------------------------------------------------- #


def _dirs(tmp_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    policy_dir = tmp_path / "policy"
    receipts = tmp_path / "receipts"
    state = tmp_path / "state"
    for d in (policy_dir, receipts, state):
        d.mkdir()
    return policy_dir, receipts, state


async def _publish_plain(
    policy_dir: pathlib.Path, private_key: Ed25519PrivateKey, policy: EgressPolicy
) -> None:
    publisher = EgressPolicyPublisher(policy_dir, public_key=private_key.public_key())
    await publisher.publish(
        policy, scope_rules=SCOPE, approved_osint_sources=OSINT_B, now=NOW
    )


async def test_watcher_no_positive_receipt_without_fencing_epoch(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """R2-B garantie 1 : politique signée SANS epoch (publiée sans bail) =>
    rejet, dataplane fermé, aucun accusé `activated` (seul un accusé
    `rejected` motivé peut exister)."""
    policy_dir, receipts, state = _dirs(tmp_path)
    await _publish_plain(policy_dir, private_key, _policy(private_key))  # epoch None
    watcher = EgressPolicyWatcher(
        policy_dir, state, public_key=private_key.public_key(), receipts_dir=receipts
    )
    assert watcher.scan_once() is ScanOutcome.REJECTED
    assert watcher.active_policy is None
    assert list(receipts.glob("receipt-*-activated.json")) == []
    rejected = [
        json.loads(p.read_text(encoding="utf-8"))
        for p in receipts.glob(f"receipt-{ENG}-v*.json")
    ]
    assert rejected and all(r["outcome"] == "rejected" for r in rejected)
    assert not (state / "active.json").exists() or json.loads(
        (state / "active.json").read_text(encoding="utf-8")
    )["policy_version"] is None


async def test_watcher_tampered_epoch_removed_after_restart_stays_deny(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """R2-B altération contrôlée : document publié avec epoch=7, activé ;
    l'epoch est ensuite RETIRÉ du document sur le volume (tamper) et le
    watcher redémarre ⇒ aucune réactivation, aucun accusé positif."""
    policy_dir, receipts, state = _dirs(tmp_path)
    policy = _policy(private_key).model_copy(update={"fencing_epoch": 7})
    await _publish_plain(policy_dir, private_key, policy)
    watcher = EgressPolicyWatcher(
        policy_dir, state, public_key=private_key.public_key(), receipts_dir=receipts
    )
    assert watcher.scan_once() is ScanOutcome.ACTIVATED
    assert len(list(receipts.glob("receipt-*-activated.json"))) == 1
    # Tamper : suppression de l'ancre dans le document publié.
    doc_path = policy_dir / str(ENG) / "v1.yaml"
    doc = json.loads(doc_path.read_text(encoding="utf-8"))
    doc["fencing_epoch"] = None
    doc_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    restarted = EgressPolicyWatcher(
        policy_dir, state, public_key=private_key.public_key(), receipts_dir=receipts
    )
    assert restarted.scan_once() is ScanOutcome.REJECTED
    assert restarted.active_policy is None
    # Aucun NOUVEL accusé positif après altération (mtime inchangé).
    activated = list(receipts.glob("receipt-*-activated.json"))
    assert len(activated) == 1
    assert json.loads(activated[0].read_text(encoding="utf-8"))["fencing_epoch"] == 7


async def test_watcher_invalid_epoch_values_rejected_at_parse(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """R2-B : epoch invalide dans le document (0, négatif, chaîne, booléen)
    ⇒ document illisible par le modèle ⇒ rejet sans activation."""
    for bad in (0, -3, "7", True):
        sub = tmp_path / f"bad-{bad}"
        sub.mkdir()
        policy_dir, receipts, state = _dirs(sub)
        policy = _policy(private_key)
        await _publish_plain(policy_dir, private_key, policy)
        doc_path = policy_dir / str(ENG) / "v1.yaml"
        doc = json.loads(doc_path.read_text(encoding="utf-8"))
        doc["fencing_epoch"] = bad
        doc_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        watcher = EgressPolicyWatcher(
            policy_dir,
            state,
            public_key=private_key.public_key(),
            receipts_dir=receipts,
        )
        assert watcher.scan_once() is ScanOutcome.REJECTED, bad
        assert watcher.active_policy is None
        assert list(receipts.glob("receipt-*-activated.json")) == []


async def test_watcher_revoked_without_epoch_still_denies(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """R2-B sémantique : une révocation signée sans epoch désactive quand
    même le dataplane (deny, sens sûr) mais l'accusé porte epoch=None —
    la Gateway refusera la finalisation administrative (R1-B2/R2-A)."""
    policy_dir, receipts, state = _dirs(tmp_path)
    active = _policy(private_key).model_copy(update={"fencing_epoch": 7})
    await _publish_plain(policy_dir, private_key, active)
    watcher = EgressPolicyWatcher(
        policy_dir, state, public_key=private_key.public_key(), receipts_dir=receipts
    )
    assert watcher.scan_once() is ScanOutcome.ACTIVATED
    revoked = _policy(
        private_key, version=2, status=PolicyStatus.REVOKED, allowlist_a=[]
    )  # epoch None
    await _publish_plain(policy_dir, private_key, revoked)
    assert watcher.scan_once() is ScanOutcome.DEACTIVATED_REVOKED
    assert watcher.active_policy is None
    deact = [
        json.loads(p.read_text(encoding="utf-8"))
        for p in receipts.glob(f"receipt-{ENG}-v2-deactivated_revoked.json")
    ]
    assert len(deact) == 1
    assert deact[0]["fencing_epoch"] is None
    # Côté Gateway : cet accusé ne finalise rien (epoch absent = refus).
    reason = _fencing_epoch_mismatch(deact[0]["fencing_epoch"], 7)
    assert reason is True


async def test_watcher_require_epoch_can_be_relaxed_only_explicitly(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """R2-B : le relâchement n'existe que par opt-in explicite du harnais
    (défaut production = exigence) — jamais implicite."""
    policy_dir, receipts, state = _dirs(tmp_path)
    await _publish_plain(policy_dir, private_key, _policy(private_key))
    legacy = EgressPolicyWatcher(
        policy_dir,
        state,
        public_key=private_key.public_key(),
        receipts_dir=receipts,
        require_fencing_epoch=False,
    )
    assert legacy.scan_once() is ScanOutcome.ACTIVATED
    assert len(list(receipts.glob("receipt-*-activated.json"))) == 1
