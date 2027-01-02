"""Tests du watcher Egress (B5.2.1.4, DEC-010) sur fichiers réellement publiés.

Le publisher réel écrit dans un tmp_path ; le watcher lit ce même
répertoire. Fault injection par modification de fichiers publiés.
Aucun test Docker/runtime nginx : l'activation testée est l'état du
processus watcher (artefacts locaux d'état), pas un rechargement nginx.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.security.egress_policy import (
    EgressPolicy,
    PolicyMetadata,
    PolicyStatus,
    compute_scope_hash,
    sign_policy,
)
from app.security.egress_policy_publisher import EgressPolicyPublisher
from app.security.egress_watcher import (
    EgressPolicyWatcher,
    ScanOutcome,
    WatcherConfigError,
    load_public_key,
)
from app.security.scope import ScopeRule

NOW = dt.datetime(2026, 12, 24, 10, 0, tzinfo=dt.UTC)
ENG = uuid.UUID("11111111-1111-4111-8111-111111111111")
ENG2 = uuid.UUID("33333333-3333-4333-8333-333333333333")
SCOPE = [ScopeRule(kind="domain", value="example.com", disposition="in_scope")]
OSINT_B = ["api.hackertarget.com"]
Clock = list[dt.datetime]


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
        allowlist_a=allowlist_a or ["example.com"],
        allowlist_b=list(OSINT_B),
        metadata=PolicyMetadata(generator="gateway:egress-policy-generator:v1"),
        provenance=f"gateway:egress-policy-generator:v1:engagement:{engagement_id}",
        scope_hash=compute_scope_hash(SCOPE),
        # R2-B : policies de test ancrées (epoch positif) — le watcher
        # exige désormais l'ancre d'autorité pour activer.
        fencing_epoch=7,
    )
    return sign_policy(unsigned, private_key)


async def publish(
    policy_dir: pathlib.Path, private_key: Ed25519PrivateKey, policy: EgressPolicy
) -> None:
    publisher = EgressPolicyPublisher(policy_dir, public_key=private_key.public_key())
    await publisher.publish(
        policy, scope_rules=SCOPE, approved_osint_sources=OSINT_B, now=NOW
    )


def make_watcher(
    tmp_path: pathlib.Path,
    private_key: Ed25519PrivateKey,
    clock: Clock | None = None,
    activated: list[EgressPolicy | None] | None = None,
    cutoff: object = None,
) -> EgressPolicyWatcher:
    return EgressPolicyWatcher(
        tmp_path / "policy",
        tmp_path / "state",
        public_key=private_key.public_key(),
        now_fn=(lambda: clock[0]) if clock is not None else (lambda: NOW),
        on_activate=(activated.append if activated is not None else None),
        cutoff=cutoff,  # type: ignore[arg-type]
    )


def _write_current_file(
    tmp_path: pathlib.Path, policy: EgressPolicy, *, version_name: str | None = None
) -> pathlib.Path:
    eng_dir = tmp_path / "policy" / str(policy.engagement_id)
    eng_dir.mkdir(parents=True, exist_ok=True)
    target_name = version_name or f"v{policy.policy_version}.yaml"
    path = eng_dir / target_name
    path.write_text(policy.model_dump_json(indent=2) + "\n", encoding="utf-8")
    current = eng_dir / "current"
    if current.exists() or current.is_symlink():
        current.unlink()
    os.symlink(target_name, current)
    return eng_dir


# ---------------------------------------------------------------- nominal

async def test_valid_policy_activated(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    policy = make_policy(private_key)
    await publish(tmp_path / "policy", private_key, policy)
    activated: list[EgressPolicy | None] = []
    watcher = make_watcher(tmp_path, private_key, activated=activated)
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_id == policy.policy_id
    assert activated == [policy]
    state = json.loads((tmp_path / "state" / "active.json").read_text(encoding="utf-8"))
    assert state["engagement_id"] == str(ENG)
    assert state["policy_version"] == 1
    maps = (tmp_path / "state" / "allowed_hosts.map").read_text(encoding="utf-8")
    assert "example.com 1;" in maps and "api.hackertarget.com 1;" in maps
    # Scan dupliqué : idempotent.
    assert watcher.scan_once() == ScanOutcome.UNCHANGED


async def test_next_version_activated(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = make_watcher(tmp_path, private_key)
    await publish(tmp_path / "policy", private_key, make_policy(private_key, version=1))
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    await publish(
        tmp_path / "policy", private_key,
        make_policy(private_key, version=2, allowlist_a=["api.example.com"]),
    )
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 2


# ---------------------------------------------------------------- rejets

async def _activated_v1(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> EgressPolicyWatcher:
    watcher = make_watcher(tmp_path, private_key)
    await publish(tmp_path / "policy", private_key, make_policy(private_key, version=1))
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    return watcher


async def test_bad_signature_rejected_active_preserved(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = await _activated_v1(tmp_path, private_key)
    forged = make_policy(Ed25519PrivateKey.generate(), version=2)
    _write_current_file(tmp_path, forged)
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 1


async def test_tampered_published_file_rejected(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = await _activated_v1(tmp_path, private_key)
    eng_dir = tmp_path / "policy" / str(ENG)
    data = json.loads((eng_dir / "v1.yaml").read_text(encoding="utf-8"))
    data["allowlist_a"] = ["evil.example.com"]
    (eng_dir / "v2.yaml").write_text(json.dumps(data), encoding="utf-8")
    (eng_dir / "current").unlink()
    os.symlink("v2.yaml", eng_dir / "current")
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 1


async def test_version_mismatch_filename_rejected(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = await _activated_v1(tmp_path, private_key)
    policy_v2 = make_policy(private_key, version=2)
    _write_current_file(tmp_path, policy_v2, version_name="v9.yaml")
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 1


async def test_wrong_engagement_dir_rejected(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = await _activated_v1(tmp_path, private_key)
    policy = make_policy(private_key, engagement_id=ENG2, version=5)
    eng_dir = tmp_path / "policy" / str(ENG)
    (eng_dir / "v5.yaml").write_text(
        policy.model_dump_json(indent=2) + "\n", encoding="utf-8"
    )
    (eng_dir / "current").unlink()
    os.symlink("v5.yaml", eng_dir / "current")
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is not None
    assert watcher.active_policy.engagement_id == ENG


async def test_expired_candidate_rejected(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    clock: Clock = [NOW]
    watcher = make_watcher(tmp_path, private_key, clock=clock)
    await publish(tmp_path / "policy", private_key, make_policy(private_key, version=1))
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    # v2 expire à NOW+1h ; à NOW+2h elle est déjà expirée à la publication lue.
    _write_current_file(
        tmp_path,
        make_policy(private_key, version=2, expires=NOW + dt.timedelta(hours=1)),
    )
    clock[0] = NOW + dt.timedelta(hours=2)
    assert watcher.scan_once() == ScanOutcome.REJECTED
    # v1 (expiration +4h) reste active, inchangée.
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 1


async def test_revoked_status_rejected_and_deactivates(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = await _activated_v1(tmp_path, private_key)
    _write_current_file(
        tmp_path, make_policy(private_key, version=2, status=PolicyStatus.REVOKED)
    )
    assert watcher.scan_once() == ScanOutcome.DEACTIVATED_REVOKED
    assert watcher.active_policy is None
    state = json.loads((tmp_path / "state" / "active.json").read_text(encoding="utf-8"))
    assert state["engagement_id"] is None


async def test_equal_and_lower_version_replay_rejected(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = await _activated_v1(tmp_path, private_key)
    await publish(
        tmp_path / "policy", private_key,
        make_policy(private_key, version=2, allowlist_a=["api.example.com"]),
    )
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    # Rejeu : current ramené à v1 (valide en soi, mais inférieure au plancher).
    eng_dir = tmp_path / "policy" / str(ENG)
    (eng_dir / "current").unlink()
    os.symlink("v1.yaml", eng_dir / "current")
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 2
    # Même version, contenu différent : rejeté aussi.
    _write_current_file(
        tmp_path, make_policy(private_key, version=2, allowlist_a=["example.com"])
    )
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is not None
    assert watcher.active_policy.allowlist_a == ["api.example.com"]


async def test_second_engagement_ambiguous_while_active(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = await _activated_v1(tmp_path, private_key)
    await publish(
        tmp_path / "policy", private_key,
        make_policy(private_key, engagement_id=ENG2, version=1),
    )
    assert watcher.scan_once() == ScanOutcome.AMBIGUOUS
    assert watcher.active_policy is not None
    assert watcher.active_policy.engagement_id == ENG


async def test_second_engagement_activates_after_signed_revocation(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    """B5.2.1.9 : après révocation signée de A, B (engagement suivant,
    verrou libéré) peut activer sa politique sans attendre l'expiration
    du plancher anti-rejeu de A — sinon la séquentialité A→B est bloquée
    jusqu'au TTL (le verrou Redis, lui, est déjà libre)."""
    watcher = await _activated_v1(tmp_path, private_key)
    _write_current_file(
        tmp_path, make_policy(private_key, version=2, status=PolicyStatus.REVOKED)
    )
    assert watcher.scan_once() == ScanOutcome.DEACTIVATED_REVOKED
    _write_current_file(
        tmp_path,
        make_policy(private_key, engagement_id=ENG2, version=1, allowlist_a=["example.com"]),
    )
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    assert watcher.active_policy is not None
    assert watcher.active_policy.engagement_id == ENG2


async def test_dns_fragment_rebind_ok_only_when_configured(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    from app.security.egress_watcher import write_dnsmasq_fragment

    policy = make_policy(private_key)
    strict = write_dnsmasq_fragment(policy)
    assert "rebind-domain-ok" not in strict
    relaxed = write_dnsmasq_fragment(policy, rebind_ok=("target.test",))
    assert "rebind-domain-ok=/target.test/" in relaxed
    assert "server=/target.test/9.9.9.9" not in relaxed  # target.test ∉ politique ici


async def test_out_of_order_events_resilient(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = make_watcher(tmp_path, private_key)
    # v3 publiée et activée d'abord (current -> v3), puis événement v2 en retard.
    _write_current_file(tmp_path, make_policy(private_key, version=3))
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    _write_current_file(tmp_path, make_policy(private_key, version=2))
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 3


async def test_invalid_current_pointer_preserves_active(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = await _activated_v1(tmp_path, private_key)
    eng_dir = tmp_path / "policy" / str(ENG)
    (eng_dir / "current").unlink()
    os.symlink("../../etc/passwd", eng_dir / "current")
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 1


async def test_missing_file_preserves_active(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = await _activated_v1(tmp_path, private_key)
    eng_dir = tmp_path / "policy" / str(ENG)
    (eng_dir / "current").unlink()
    os.symlink("v99.yaml", eng_dir / "current")
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 1


async def test_symlink_engagement_dir_ignored(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = await _activated_v1(tmp_path, private_key)
    outside = tmp_path / "outside"
    outside.mkdir()
    real = tmp_path / "policy" / str(ENG2)
    os.symlink(outside, real)
    assert watcher.scan_once() == ScanOutcome.UNCHANGED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 1


async def test_incomplete_temp_and_junk_files_ignored(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = await _activated_v1(tmp_path, private_key)
    eng_dir = tmp_path / "policy" / str(ENG)
    (eng_dir / ".v2.yaml.deadbeef.tmp").write_text("{incomplet", encoding="utf-8")
    (eng_dir / "junk.txt").write_text("junk", encoding="utf-8")
    not_a_uuid = tmp_path / "policy" / "pas-un-engagement"
    not_a_uuid.mkdir()
    assert watcher.scan_once() == ScanOutcome.UNCHANGED
    assert watcher.active_policy is not None


async def test_expiry_deactivates_active_policy(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    clock: Clock = [NOW]
    watcher = make_watcher(tmp_path, private_key, clock=clock)
    await publish(tmp_path / "policy", private_key, make_policy(private_key, version=1))
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    clock[0] = NOW + dt.timedelta(hours=5)
    assert watcher.scan_once() == ScanOutcome.DEACTIVATED_EXPIRED
    assert watcher.active_policy is None
    maps = (tmp_path / "state" / "allowed_hosts.map").read_text(encoding="utf-8")
    assert maps == ""


async def test_restart_restores_same_active_after_revalidation(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = await _activated_v1(tmp_path, private_key)
    assert watcher.active_policy is not None
    restarted = make_watcher(tmp_path, private_key)
    assert restarted.scan_once() == ScanOutcome.ACTIVATED
    assert restarted.active_policy is not None
    assert restarted.active_policy.policy_version == 1


async def test_restart_with_tampered_current_stays_deny_closed(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    await _activated_v1(tmp_path, private_key)
    eng_dir = tmp_path / "policy" / str(ENG)
    data = json.loads((eng_dir / "v1.yaml").read_text(encoding="utf-8"))
    data["allowlist_b"] = ["evil.example.com"]
    (eng_dir / "v1.yaml").write_text(json.dumps(data), encoding="utf-8")
    restarted = make_watcher(tmp_path, private_key)
    assert restarted.scan_once() == ScanOutcome.REJECTED
    assert restarted.active_policy is None


def test_public_key_loading_and_fail_closed(tmp_path: pathlib.Path) -> None:
    key = Ed25519PrivateKey.generate()
    pem_path = tmp_path / "egress-pub.pem"
    pem_path.write_bytes(
        key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )
    loaded = load_public_key(pem_path)
    assert loaded.public_bytes_raw() == key.public_key().public_bytes_raw()
    with pytest.raises(WatcherConfigError):
        load_public_key(tmp_path / "absente.pem")
    bad = tmp_path / "bad.pem"
    bad.write_text("pas une clé", encoding="utf-8")
    with pytest.raises(WatcherConfigError):
        load_public_key(bad)


# ---------------------------------------------------------- B5.2.1.5 cycle de vie


async def test_forged_revocation_does_not_deactivate(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    cuts: list[tuple] = []
    watcher = make_watcher(tmp_path, private_key, cutoff=lambda p, r: cuts.append((p, r)))
    await publish(tmp_path / "policy", private_key, make_policy(private_key, version=1))
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    forged = make_policy(
        Ed25519PrivateKey.generate(), version=2, status=PolicyStatus.REVOKED
    )
    _write_current_file(tmp_path, forged)
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert cuts == []
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 1


async def test_signed_revocation_deactivates_and_cuts(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    cuts: list[tuple] = []
    watcher = make_watcher(tmp_path, private_key, cutoff=lambda p, r: cuts.append((p, r)))
    await publish(tmp_path / "policy", private_key, make_policy(private_key, version=1))
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    await publish(
        tmp_path / "policy", private_key,
        make_policy(private_key, version=2, status=PolicyStatus.REVOKED),
    )
    assert watcher.scan_once() == ScanOutcome.DEACTIVATED_REVOKED
    assert watcher.active_policy is None
    assert len(cuts) == 1
    assert cuts[0][1] == "revoked"
    assert cuts[0][0].policy_version == 1


async def test_clock_failure_fail_closed(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    clock: Clock = [NOW]
    cuts: list[tuple] = []
    watcher = make_watcher(
        tmp_path, private_key, clock=clock, cutoff=lambda p, r: cuts.append((p, r))
    )
    await publish(tmp_path / "policy", private_key, make_policy(private_key, version=1))
    assert watcher.scan_once() == ScanOutcome.ACTIVATED

    def broken_clock() -> dt.datetime:
        raise OSError("horloge indisponible simulée")

    watcher._now_fn = broken_clock  # type: ignore[method-assign]
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is None
    assert cuts and cuts[0][1] == "clock_error"


async def test_naive_clock_fail_closed(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    watcher = await _activated_v1(tmp_path, private_key)
    watcher._now_fn = lambda: dt.datetime(2026, 12, 24, 11, 0)  # type: ignore[method-assign]
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is None


async def test_cutoff_failure_still_denies_new_connections(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    clock: Clock = [NOW]

    def failing_cutoff(policy: EgressPolicy, reason: str) -> None:
        raise RuntimeError("ss absent simulé")

    watcher = make_watcher(tmp_path, private_key, clock=clock, cutoff=failing_cutoff)
    await publish(tmp_path / "policy", private_key, make_policy(private_key, version=1))
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    clock[0] = NOW + dt.timedelta(hours=5)
    assert watcher.scan_once() == ScanOutcome.DEACTIVATED_EXPIRED
    assert watcher.active_policy is None
    assert (tmp_path / "state" / "allowed_hosts.map").read_text(encoding="utf-8") == ""


async def test_restart_with_expired_current_activates_nothing(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    await publish(
        tmp_path / "policy", private_key,
        make_policy(private_key, version=1, expires=NOW + dt.timedelta(hours=1)),
    )
    clock: Clock = [NOW + dt.timedelta(hours=2)]
    watcher = make_watcher(tmp_path, private_key, clock=clock)
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is None


async def test_rollback_new_version_activates_prior_content(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    from app.security.egress_policy_generator import build_rollback_policy

    watcher = make_watcher(tmp_path, private_key)
    v1 = make_policy(private_key, version=1)
    await publish(tmp_path / "policy", private_key, v1)
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    await publish(
        tmp_path / "policy", private_key,
        make_policy(private_key, version=2, allowlist_a=["api.example.com"]),
    )
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    rollback = build_rollback_policy(v1, new_version=3, private_key=private_key, now=NOW)
    await publish(tmp_path / "policy", private_key, rollback)
    assert watcher.scan_once() == ScanOutcome.ACTIVATED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 3
    assert watcher.active_policy.allowlist_a == v1.allowlist_a
    # Rejeu direct vers v1 : toujours rejeté.
    eng_dir = tmp_path / "policy" / str(ENG)
    (eng_dir / "current").unlink()
    os.symlink("v1.yaml", eng_dir / "current")
    assert watcher.scan_once() == ScanOutcome.REJECTED
    assert watcher.active_policy is not None
    assert watcher.active_policy.policy_version == 3


def test_sskill_cutoff_kills_real_local_socket(
    private_key: Ed25519PrivateKey,
) -> None:
    """Preuve locale réelle : ss -K détruit un socket TCP 127.0.0.1 établi."""
    import socket
    import threading

    from app.security.egress_watcher import SsKillCutoff

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    accepted: list[socket.socket] = []

    def _accept() -> None:
        conn, _ = listener.accept()
        accepted.append(conn)

    thread = threading.Thread(target=_accept, daemon=True)
    thread.start()
    client = socket.create_connection(("127.0.0.1", port), timeout=5)
    thread.join(timeout=5)
    assert accepted, "connexion locale non établie"
    policy = make_policy(private_key, allowlist_a=["127.0.0.1"])
    SsKillCutoff()(policy, "test")
    client.settimeout(2)
    broken = False
    try:
        client.sendall(b"ping")
        data = client.recv(1024)
        broken = data == b""
    except OSError:
        broken = True
    assert broken, "ss -K n'a pas interrompu le socket local établi"
    client.close()
    accepted[0].close()
    listener.close()
