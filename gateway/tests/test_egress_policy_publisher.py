"""Tests de publication atomique des politiques Egress (B5.2.1.3, DEC-010).

Système de fichiers temporaire réel (tmp_path) + fault injection par
monkeypatch des primitives os.*. Chaque cas d'échec vérifie l'état réel :
pointeur current, intégrité de l'ancienne politique, absence de version
partiellement publiée. Aucun test Docker/runtime egress ici.
"""

from __future__ import annotations

import datetime as dt
import os
import pathlib
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tables import Engagement, User
from app.security.egress_policy import (
    EgressPolicy,
    PolicyMetadata,
    PolicyStatus,
    compute_scope_hash,
    sign_policy,
    validate_policy,
)
from app.security.egress_policy_publisher import (
    EgressPolicyPublicationError,
    EgressPolicyPublisher,
    PublicationUncertainError,
)
from app.security.scope import ScopeRule

NOW = dt.datetime(2026, 12, 24, 10, 0, tzinfo=dt.UTC)
ENGAGEMENT_ID = uuid.UUID("11111111-1111-4111-8111-111111111111")
ENGAGEMENT_2 = uuid.UUID("33333333-3333-4333-8333-333333333333")
SCOPE_RULES = [ScopeRule(kind="domain", value="example.com", disposition="in_scope")]
OSINT_B = ["api.hackertarget.com"]


@pytest.fixture()
def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def make_policy(
    private_key: Ed25519PrivateKey,
    *,
    engagement_id: uuid.UUID = ENGAGEMENT_ID,
    version: int = 1,
    allowlist_a: list[str] | None = None,
) -> EgressPolicy:
    unsigned = EgressPolicy(
        policy_id=uuid.uuid4(),
        engagement_id=engagement_id,
        policy_version=version,
        created_at=NOW,
        expires_at=NOW + dt.timedelta(hours=4),
        status=PolicyStatus.ACTIVE,
        allowlist_a=allowlist_a or ["example.com"],
        allowlist_b=list(OSINT_B),
        metadata=PolicyMetadata(generator="gateway:egress-policy-generator:v1"),
        provenance=f"gateway:egress-policy-generator:v1:engagement:{engagement_id}",
        scope_hash=compute_scope_hash(SCOPE_RULES),
    )
    return sign_policy(unsigned, private_key)


def make_publisher(
    base: pathlib.Path, private_key: Ed25519PrivateKey
) -> EgressPolicyPublisher:
    return EgressPolicyPublisher(base, public_key=private_key.public_key())


async def _publish(
    publisher: EgressPolicyPublisher, policy: EgressPolicy, **kwargs: object
) -> object:
    return await publisher.publish(
        policy,
        scope_rules=SCOPE_RULES,
        approved_osint_sources=OSINT_B,
        now=NOW,
        **kwargs,  # type: ignore[arg-type]
    )


# ---------------------------------------------------------------- nominal

async def test_first_publication_and_current_resolution(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    publisher = make_publisher(tmp_path / "policy", private_key)
    policy = make_policy(private_key)
    result = await _publish(publisher, policy)
    eng_dir = tmp_path / "policy" / str(ENGAGEMENT_ID)
    assert (eng_dir / "v1.yaml").is_file()
    assert not (eng_dir / "v1.yaml").is_symlink()
    assert os.readlink(eng_dir / "current") == "v1.yaml"
    published = publisher.load_published(ENGAGEMENT_ID)
    assert published.policy_id == policy.policy_id
    assert published.content_hash == policy.content_hash
    assert published.signature == policy.signature
    validate_policy(
        published, scope_rules=SCOPE_RULES, approved_osint_sources=OSINT_B,
        now=NOW, public_key=private_key.public_key(),
    )
    assert result.policy_version == 1  # type: ignore[attr-defined]


async def test_next_version_keeps_old_versions(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    publisher = make_publisher(tmp_path / "policy", private_key)
    await _publish(publisher, make_policy(private_key, version=1))
    await _publish(
        publisher,
        make_policy(private_key, version=2, allowlist_a=["api.example.com"]),
    )
    eng_dir = tmp_path / "policy" / str(ENGAGEMENT_ID)
    assert (eng_dir / "v1.yaml").is_file()
    assert (eng_dir / "v2.yaml").is_file()
    assert os.readlink(eng_dir / "current") == "v2.yaml"
    assert publisher.load_published(ENGAGEMENT_ID).policy_version == 2
    assert publisher.load_published(ENGAGEMENT_ID, version=1).policy_version == 1


async def test_two_engagements_distinct_paths(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    publisher = make_publisher(tmp_path / "policy", private_key)
    await _publish(publisher, make_policy(private_key))
    await _publish(publisher, make_policy(private_key, engagement_id=ENGAGEMENT_2))
    assert (tmp_path / "policy" / str(ENGAGEMENT_ID) / "current").exists()
    assert (tmp_path / "policy" / str(ENGAGEMENT_2) / "current").exists()
    assert publisher.load_published(ENGAGEMENT_2).engagement_id == ENGAGEMENT_2


async def test_overwrite_existing_version_refused(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    publisher = make_publisher(tmp_path / "policy", private_key)
    first = make_policy(private_key, version=1)
    await _publish(publisher, first)
    twin = make_policy(private_key, version=1, allowlist_a=["api.example.com"])
    with pytest.raises(EgressPolicyPublicationError, match="déjà publiée"):
        await _publish(publisher, twin)
    eng_dir = tmp_path / "policy" / str(ENGAGEMENT_ID)
    assert os.readlink(eng_dir / "current") == "v1.yaml"
    assert publisher.load_published(ENGAGEMENT_ID).policy_id == first.policy_id


# ---------------------------------------------------------------- sécurité

async def test_invalid_signature_refused_before_write(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    publisher = make_publisher(tmp_path / "policy", private_key)
    other = Ed25519PrivateKey.generate()
    forged = make_policy(other)
    with pytest.raises(EgressPolicyPublicationError, match="refusée avant publication"):
        await _publish(publisher, forged)
    assert not (tmp_path / "policy").exists() or not list(
        (tmp_path / "policy").glob("*/*")
    )


async def test_tampered_content_refused(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    publisher = make_publisher(tmp_path / "policy", private_key)
    signed = make_policy(private_key)
    tampered = signed.model_copy(update={"allowlist_a": ["evil.example.com"]})
    with pytest.raises(EgressPolicyPublicationError):
        await _publish(publisher, tampered)
    assert not (tmp_path / "policy" / str(ENGAGEMENT_ID) / "current").exists()


async def test_symlink_engagement_dir_refused(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    base = tmp_path / "policy"
    base.mkdir()
    target = tmp_path / "outside"
    target.mkdir()
    os.symlink(target, base / str(ENGAGEMENT_ID))
    publisher = make_publisher(base, private_key)
    with pytest.raises(EgressPolicyPublicationError):
        await _publish(publisher, make_policy(private_key))
    assert list(target.iterdir()) == []


async def test_unexpected_existing_version_file_refused(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    eng_dir = tmp_path / "policy" / str(ENGAGEMENT_ID)
    eng_dir.mkdir(parents=True)
    (eng_dir / "v1.yaml").write_text("junk-not-a-policy", encoding="utf-8")
    publisher = make_publisher(tmp_path / "policy", private_key)
    with pytest.raises(EgressPolicyPublicationError, match="déjà publiée"):
        await _publish(publisher, make_policy(private_key))
    assert (eng_dir / "v1.yaml").read_text(encoding="utf-8") == "junk-not-a-policy"
    assert not (eng_dir / "current").exists()


def test_load_published_rejects_tampered_current_target(
    tmp_path: pathlib.Path,
) -> None:
    eng_dir = tmp_path / "policy" / str(ENGAGEMENT_ID)
    eng_dir.mkdir(parents=True)
    os.symlink("../v1.yaml", eng_dir / "current")
    publisher = EgressPolicyPublisher(
        tmp_path / "policy", public_key=Ed25519PrivateKey.generate().public_key()
    )
    with pytest.raises(EgressPolicyPublicationError, match="non conforme"):
        publisher.load_published(ENGAGEMENT_ID)


# ---------------------------------------------------------------- échecs

async def _seed_v1(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> tuple[EgressPolicyPublisher, EgressPolicy]:
    publisher = make_publisher(tmp_path / "policy", private_key)
    v1 = make_policy(private_key, version=1)
    await _publish(publisher, v1)
    return publisher, v1


def _assert_v1_intact(
    tmp_path: pathlib.Path, publisher: EgressPolicyPublisher, v1: EgressPolicy
) -> None:
    eng_dir = tmp_path / "policy" / str(ENGAGEMENT_ID)
    assert os.readlink(eng_dir / "current") == "v1.yaml"
    published = publisher.load_published(ENGAGEMENT_ID)
    assert published.policy_id == v1.policy_id
    assert published.content_hash == v1.content_hash
    # Aucun temporaire résiduel.
    assert [p.name for p in eng_dir.iterdir() if p.name.startswith(".")] == []


async def test_write_error_preserves_current(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    publisher, v1 = await _seed_v1(tmp_path, private_key)
    real_write = os.write

    def boom(fd: int, data: bytes) -> int:
        raise OSError("disque plein simulé")

    monkeypatch.setattr(os, "write", boom)
    with pytest.raises(EgressPolicyPublicationError):
        await _publish(publisher, make_policy(private_key, version=2))
    monkeypatch.setattr(os, "write", real_write)
    _assert_v1_intact(tmp_path, publisher, v1)
    assert not (tmp_path / "policy" / str(ENGAGEMENT_ID) / "v2.yaml").exists()


async def test_file_fsync_error_preserves_current(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    publisher, v1 = await _seed_v1(tmp_path, private_key)
    calls = {"n": 0}

    def flaky_fsync(fd: int) -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("fsync fichier simulé")

    monkeypatch.setattr(os, "fsync", flaky_fsync)
    with pytest.raises(EgressPolicyPublicationError):
        await _publish(publisher, make_policy(private_key, version=2))
    monkeypatch.undo()
    _assert_v1_intact(tmp_path, publisher, v1)
    assert not (tmp_path / "policy" / str(ENGAGEMENT_ID) / "v2.yaml").exists()


async def test_link_error_preserves_current(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    publisher, v1 = await _seed_v1(tmp_path, private_key)

    def boom_link(*args: object, **kwargs: object) -> None:
        raise OSError("link simulé impossible")

    monkeypatch.setattr(os, "link", boom_link)
    with pytest.raises(EgressPolicyPublicationError):
        await _publish(publisher, make_policy(private_key, version=2))
    monkeypatch.undo()
    _assert_v1_intact(tmp_path, publisher, v1)
    assert not (tmp_path / "policy" / str(ENGAGEMENT_ID) / "v2.yaml").exists()


async def test_symlink_creation_error_preserves_current(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    publisher, v1 = await _seed_v1(tmp_path, private_key)
    real_symlink = os.symlink

    def boom_symlink(*args: object, **kwargs: object) -> None:
        raise OSError("symlink simulé impossible")

    monkeypatch.setattr(os, "symlink", boom_symlink)
    with pytest.raises(EgressPolicyPublicationError):
        await _publish(publisher, make_policy(private_key, version=2))
    monkeypatch.setattr(os, "symlink", real_symlink)
    _assert_v1_intact(tmp_path, publisher, v1)
    # La version v2 a été liée (étape précédente) mais current n'a pas basculé :
    # l'état réel est vérifié explicitement, pas masqué.
    assert (tmp_path / "policy" / str(ENGAGEMENT_ID) / "v2.yaml").is_file()


async def test_current_rename_error_preserves_current(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    publisher, v1 = await _seed_v1(tmp_path, private_key)
    real_rename = os.rename

    def boom_rename(*args: object, **kwargs: object) -> None:
        raise OSError("rename current simulé impossible")

    monkeypatch.setattr(os, "rename", boom_rename)
    with pytest.raises(EgressPolicyPublicationError):
        await _publish(publisher, make_policy(private_key, version=2))
    monkeypatch.setattr(os, "rename", real_rename)
    _assert_v1_intact(tmp_path, publisher, v1)


async def test_dir_fsync_after_current_is_uncertain(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    publisher, v1 = await _seed_v1(tmp_path, private_key)
    real_fsync = os.fsync
    calls = {"n": 0}

    def flaky_fsync(fd: int) -> None:
        calls["n"] += 1
        # fsync n°1 = fichier tmp, n°2 = répertoire après link, n°3 = répertoire après current.
        if calls["n"] == 3:
            raise OSError("fsync répertoire après current simulé")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", flaky_fsync)
    with pytest.raises(PublicationUncertainError):
        await _publish(publisher, make_policy(private_key, version=2))
    monkeypatch.setattr(os, "fsync", real_fsync)
    eng_dir = tmp_path / "policy" / str(ENGAGEMENT_ID)
    # État réel : current a basculé vers v2, mais le succès n'a pas été annoncé.
    assert os.readlink(eng_dir / "current") == "v2.yaml"
    assert publisher.load_published(ENGAGEMENT_ID).policy_version == 2
    assert v1.policy_version == 1


async def test_interruption_before_current_preserves_current(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    publisher, v1 = await _seed_v1(tmp_path, private_key)

    def interrupt(*args: object, **kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "rename", interrupt)
    with pytest.raises(KeyboardInterrupt):
        await _publish(publisher, make_policy(private_key, version=2))
    monkeypatch.undo()
    _assert_v1_intact(tmp_path, publisher, v1)


async def test_symlink_base_component_refused(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    # Précontrôle B5.2.1.4 : un composant intermédiaire de base_path en
    # symlink ne doit jamais être suivi (ni création à la cible).
    outside = tmp_path / "outside"
    outside.mkdir()
    link = tmp_path / "linkbase"
    os.symlink(outside, link)
    publisher = make_publisher(link / "policy", private_key)
    with pytest.raises(EgressPolicyPublicationError):
        await _publish(publisher, make_policy(private_key))
    assert list(outside.iterdir()) == []


async def test_symlink_final_base_refused(
    tmp_path: pathlib.Path, private_key: Ed25519PrivateKey
) -> None:
    outside = tmp_path / "outside2"
    outside.mkdir()
    link = tmp_path / "policy-link"
    os.symlink(outside, link)
    publisher = make_publisher(link, private_key)
    with pytest.raises(EgressPolicyPublicationError):
        await _publish(publisher, make_policy(private_key))
    assert list(outside.iterdir()) == []


async def test_audit_row_written_on_success_and_failure(
    tmp_path: pathlib.Path,
    private_key: Ed25519PrivateKey,
    session: AsyncSession,
) -> None:
    user = User(
        email=f"pub-{uuid.uuid4().hex[:8]}@test.local", password_hash="x",
        totp_secret=b"x", role="lead",
    )
    session.add(user)
    await session.flush()
    engagement = Engagement(
        name="pub-test", mode="pentest", schema_name=f"eng_{uuid.uuid4().hex}",
        status="active", owner_id=user.id,
    )
    session.add(engagement)
    await session.commit()

    publisher = make_publisher(tmp_path / "policy", private_key)
    policy = make_policy(private_key)
    await _publish(publisher, policy, audit_session=session)
    with pytest.raises(EgressPolicyPublicationError):
        await _publish(publisher, make_policy(private_key, version=1), audit_session=session)
    await session.commit()
    from sqlalchemy import select

    from app.models.tables import AuditLog

    rows = (
        await session.scalars(
            select(AuditLog).where(AuditLog.action == "egress.policy.published")
        )
    ).all()
    outcomes = sorted(r.params_json["outcome"] for r in rows if r.params_json)
    assert outcomes == ["failed", "published"]
