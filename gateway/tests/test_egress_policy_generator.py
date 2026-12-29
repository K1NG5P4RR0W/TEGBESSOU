"""Tests du générateur Gateway de politiques Egress (B5.2.1.2, DEC-010).

Les tests `generate_for_engagement` chargent de vraies lignes
`engagements`/`scope_entries` en PostgreSQL de test (fixture `session`
de conftest) — pas de génération simulée sans données métier.
Clés Ed25519 éphémères de test uniquement.
"""

from __future__ import annotations

import datetime as dt
import pathlib
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.tables import Engagement, ScopeEntry, User
from app.security.egress_policy import (
    canonical_signed_bytes,
    compute_scope_hash,
    validate_policy,
    verify_policy_signature,
)
from app.security.egress_policy_generator import (
    EgressPolicyGenerationError,
    EgressPolicyGenerator,
    build_allowlist_a,
    load_approved_osint_sources,
    load_ed25519_private_key,
    private_key_from_settings,
)
from app.security.scope import ScopeRule

NOW = dt.datetime(2026, 12, 24, 10, 0, tzinfo=dt.UTC)
REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
OSINT_CONF = REPO_ROOT / "egress-gateway" / "policy" / "allowlist-osint.conf"
EXPECTED_OSINT = {
    "api.hackertarget.com",
    "rapiddns.io",
    "anubisdb.com",
    "www.sitedossier.com",
    "web.archive.org",
    "certificatedetails.com",
    "index.commoncrawl.org",
    "api.sub.md",
}


@pytest.fixture()
def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


async def _insert_engagement(
    session: AsyncSession,
    *,
    status: str = "active",
    scope: list[tuple[str, str, str]] | None = None,
) -> Engagement:
    user = User(
        email=f"gen-{uuid.uuid4().hex[:8]}@test.local",
        password_hash="x",
        totp_secret=b"x",
        role="lead",
    )
    session.add(user)
    await session.flush()
    engagement = Engagement(
        name="gen-test",
        mode="pentest",
        schema_name=f"eng_{uuid.uuid4().hex}",
        status=status,
        owner_id=user.id,
    )
    session.add(engagement)
    await session.flush()
    for kind, value, disposition in scope or []:
        session.add(
            ScopeEntry(
                engagement_id=engagement.id, kind=kind, value=value, disposition=disposition
            )
        )
    await session.commit()
    return engagement


def _generator(
    session: AsyncSession, private_key: Ed25519PrivateKey | None, **kwargs: object
) -> EgressPolicyGenerator:
    return EgressPolicyGenerator(
        session,
        approved_osint_sources=kwargs.pop("approved_osint_sources", list(EXPECTED_OSINT)),
        private_key=private_key,
        **kwargs,  # type: ignore[arg-type]
    )


async def test_generate_from_real_engagement(
    session: AsyncSession, private_key: Ed25519PrivateKey
) -> None:
    eng = await _insert_engagement(
        session,
        scope=[
            ("domain", "EXAMPLE.com.", "in_scope"),
            ("domain", "*.wild.example.com", "in_scope"),
            ("domain", "blocked.example.com", "exclusion"),
        ],
    )
    policy = await _generator(session, private_key).generate_for_engagement(
        eng.id, policy_version=1, ttl=dt.timedelta(hours=4), now=NOW
    )
    # Normalisation + wildcard + séparation A/B sur données réelles chargées.
    assert policy.allowlist_a == ["*.wild.example.com", "example.com"]
    assert set(policy.allowlist_b) == EXPECTED_OSINT
    assert set(policy.allowlist_a).isdisjoint(policy.allowlist_b)
    assert "blocked.example.com" not in policy.allowlist_a
    assert policy.engagement_id == eng.id
    assert policy.policy_version == 1
    assert policy.expires_at - policy.created_at == dt.timedelta(hours=4)
    rules = [
        ScopeRule(kind="domain", value="EXAMPLE.com.", disposition="in_scope"),
        ScopeRule(kind="domain", value="*.wild.example.com", disposition="in_scope"),
        ScopeRule(kind="domain", value="blocked.example.com", disposition="exclusion"),
    ]
    assert policy.scope_hash == compute_scope_hash(rules)
    assert policy.signature
    verify_policy_signature(policy, private_key.public_key())
    validate_policy(
        policy, scope_rules=rules, approved_osint_sources=list(EXPECTED_OSINT),
        now=NOW, public_key=private_key.public_key(),
    )


async def test_unknown_engagement_refused(
    session: AsyncSession, private_key: Ed25519PrivateKey
) -> None:
    with pytest.raises(EgressPolicyGenerationError, match="introuvable"):
        await _generator(session, private_key).generate_for_engagement(
            uuid.uuid4(), policy_version=1, now=NOW
        )


async def test_draft_engagement_refused(
    session: AsyncSession, private_key: Ed25519PrivateKey
) -> None:
    eng = await _insert_engagement(
        session, status="draft", scope=[("domain", "example.com", "in_scope")]
    )
    with pytest.raises(EgressPolicyGenerationError, match="non actif"):
        await _generator(session, private_key).generate_for_engagement(
            eng.id, policy_version=1, now=NOW
        )


async def test_empty_scope_refused(
    session: AsyncSession, private_key: Ed25519PrivateKey
) -> None:
    eng = await _insert_engagement(session, scope=[])
    with pytest.raises(EgressPolicyGenerationError, match="sans règle in_scope"):
        await _generator(session, private_key).generate_for_engagement(
            eng.id, policy_version=1, now=NOW
        )
    eng2 = await _insert_engagement(
        session, scope=[("domain", "example.com", "exclusion")]
    )
    with pytest.raises(EgressPolicyGenerationError, match="sans règle in_scope"):
        await _generator(session, private_key).generate_for_engagement(
            eng2.id, policy_version=1, now=NOW
        )


async def test_invalid_scope_entry_refused(
    session: AsyncSession, private_key: Ed25519PrivateKey
) -> None:
    eng = await _insert_engagement(
        session,
        scope=[
            ("domain", "example.com", "in_scope"),
            ("domain", "http://pas-un-domaine", "in_scope"),
        ],
    )
    with pytest.raises(EgressPolicyGenerationError, match="non interprétable"):
        await _generator(session, private_key).generate_for_engagement(
            eng.id, policy_version=1, now=NOW
        )


async def test_scope_change_between_generations(
    session: AsyncSession, private_key: Ed25519PrivateKey
) -> None:
    eng = await _insert_engagement(
        session, scope=[("domain", "example.com", "in_scope")]
    )
    gen = _generator(session, private_key)
    p1 = await gen.generate_for_engagement(eng.id, policy_version=1, now=NOW)
    session.add(
        ScopeEntry(
            engagement_id=eng.id, kind="domain", value="api.example.com",
            disposition="in_scope",
        )
    )
    await session.commit()
    p2 = await gen.generate_for_engagement(eng.id, policy_version=2, now=NOW)
    assert p1.scope_hash != p2.scope_hash
    assert p1.allowlist_a != p2.allowlist_a
    assert "api.example.com" in p2.allowlist_a


async def test_generate_auto_allocates_monotonic_policy_version(
    session: AsyncSession, private_key: Ed25519PrivateKey
) -> None:
    """`policy_version` non fourni : alloué par la séquence PostgreSQL par
    engagement (monotone, persistante). Chemin corrigé en M1 (les helpers
    d'allocation étaient synchrones sur une `AsyncSession` — code mort
    plantant à l'exécution, détecté par mypy strict)."""
    eng = await _insert_engagement(
        session, scope=[("domain", "example.com", "in_scope")]
    )
    gen = _generator(session, private_key)
    p1 = await gen.generate_for_engagement(eng.id, now=NOW)
    p2 = await gen.generate_for_engagement(eng.id, now=NOW)
    assert p1.policy_version == 1
    assert p2.policy_version == 2
    # Séquence par engagement : un autre engagement repart de 1.
    eng2 = await _insert_engagement(
        session, scope=[("domain", "other.example.com", "in_scope")]
    )
    p3 = await gen.generate_for_engagement(eng2.id, now=NOW)
    assert p3.policy_version == 1


async def test_no_approved_osint_sources_refused(
    session: AsyncSession, private_key: Ed25519PrivateKey
) -> None:
    eng = await _insert_engagement(
        session, scope=[("domain", "example.com", "in_scope")]
    )
    gen = _generator(session, private_key, approved_osint_sources=[])
    with pytest.raises(EgressPolicyGenerationError, match="aucune source OSINT"):
        await gen.generate_for_engagement(eng.id, policy_version=1, now=NOW)


async def test_ab_overlap_refused(
    session: AsyncSession, private_key: Ed25519PrivateKey
) -> None:
    eng = await _insert_engagement(
        session, scope=[("domain", "rapiddns.io", "in_scope")]
    )
    with pytest.raises(EgressPolicyGenerationError, match="confusion A/B"):
        await _generator(session, private_key).generate_for_engagement(
            eng.id, policy_version=1, now=NOW
        )


async def test_ttl_bounds_enforced(
    session: AsyncSession, private_key: Ed25519PrivateKey
) -> None:
    eng = await _insert_engagement(
        session, scope=[("domain", "example.com", "in_scope")]
    )
    gen = _generator(session, private_key)
    with pytest.raises(EgressPolicyGenerationError):
        await gen.generate_for_engagement(
            eng.id, policy_version=1, ttl=dt.timedelta(days=8), now=NOW
        )
    with pytest.raises(EgressPolicyGenerationError):
        await gen.generate_for_engagement(eng.id, policy_version=0, now=NOW)


async def test_deterministic_generation(
    session: AsyncSession, private_key: Ed25519PrivateKey
) -> None:
    eng = await _insert_engagement(
        session, scope=[("domain", "example.com", "in_scope")]
    )
    policy_id = uuid.uuid4()
    gen = _generator(session, private_key)
    p1 = await gen.generate_for_engagement(
        eng.id, policy_version=3, now=NOW, policy_id=policy_id
    )
    p2 = await gen.generate_for_engagement(
        eng.id, policy_version=3, now=NOW, policy_id=policy_id
    )
    assert canonical_signed_bytes(p1) == canonical_signed_bytes(p2)
    assert p1.content_hash == p2.content_hash
    assert p1.signature == p2.signature


async def test_generation_refused_without_signing_configuration(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = await _insert_engagement(
        session, scope=[("domain", "example.com", "in_scope")]
    )
    monkeypatch.setattr(settings, "egress_policy_private_key_path", "")
    gen = _generator(session, private_key=None)
    with pytest.raises(EgressPolicyGenerationError, match="configuration cryptographique"):
        await gen.generate_for_engagement(eng.id, policy_version=1, now=NOW)


def test_signing_key_loaded_from_pem_file(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    key_path = tmp_path / "egress-signing.pem"
    key_path.write_bytes(pem)
    loaded = load_ed25519_private_key(pem)
    assert loaded.public_key().public_bytes_raw() == key.public_key().public_bytes_raw()
    monkeypatch.setattr(settings, "egress_policy_private_key_path", str(key_path))
    from_settings = private_key_from_settings()
    assert from_settings is not None
    assert from_settings.public_key().public_bytes_raw() == key.public_key().public_bytes_raw()
    with pytest.raises(EgressPolicyGenerationError):
        load_ed25519_private_key(b"not a pem")


def test_no_signing_key_in_settings_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "egress_policy_private_key_path", "")
    assert private_key_from_settings() is None


def test_load_approved_osint_sources_from_curated_file() -> None:
    sources = load_approved_osint_sources(OSINT_CONF)
    assert set(sources) == EXPECTED_OSINT
    assert len(sources) == 8
    assert all("*" not in s for s in sources)


def test_build_allowlist_a_deny_wins() -> None:
    rules = [
        ScopeRule(kind="domain", value="other.example.org", disposition="in_scope"),
        ScopeRule(kind="domain", value="other.example.org", disposition="exclusion"),
    ]
    # evaluate() refuse la candidate (exclusion gagne) : rien n'entre en A.
    assert build_allowlist_a(rules) == []


async def test_generate_signed_revocation(
    session: AsyncSession, private_key: Ed25519PrivateKey
) -> None:
    from app.security.egress_policy import PolicyStatus

    eng = await _insert_engagement(
        session, scope=[("domain", "example.com", "in_scope")]
    )
    gen = _generator(session, private_key)
    revocation = await gen.generate_revocation(eng.id, policy_version=7, now=NOW)
    assert revocation.status == PolicyStatus.REVOKED
    assert revocation.allowlist_a == [] and revocation.allowlist_b == []
    assert revocation.scope_hash
    verify_policy_signature(revocation, private_key.public_key())
    validate_policy(
        revocation, scope_rules=[
            ScopeRule(kind="domain", value="example.com", disposition="in_scope")
        ],
        now=NOW, public_key=private_key.public_key(), allow_inactive_status=True,
    )


def test_build_rollback_policy_rules(private_key: Ed25519PrivateKey) -> None:
    from app.security.egress_policy import PolicyStatus, sign_policy
    from app.security.egress_policy_generator import build_rollback_policy

    v1 = sign_policy(make_policy_for_rollback(), private_key)
    rollback = build_rollback_policy(v1, new_version=3, private_key=private_key, now=NOW)
    assert rollback.policy_version == 3
    assert rollback.allowlist_a == v1.allowlist_a
    assert rollback.allowlist_b == v1.allowlist_b
    assert "rollback_of" in rollback.provenance
    verify_policy_signature(rollback, private_key.public_key())
    with pytest.raises(EgressPolicyGenerationError):
        build_rollback_policy(v1, new_version=1, private_key=private_key, now=NOW)
    expired_prior = v1.model_copy(update={"expires_at": NOW - dt.timedelta(hours=1)})
    with pytest.raises(EgressPolicyGenerationError, match="expirée"):
        build_rollback_policy(expired_prior, new_version=9, private_key=private_key, now=NOW)
    revoked_prior = v1.model_copy(update={"status": PolicyStatus.REVOKED})
    with pytest.raises(EgressPolicyGenerationError, match="rollback impossible"):
        build_rollback_policy(revoked_prior, new_version=9, private_key=private_key, now=NOW)


def make_policy_for_rollback() -> object:
    from app.security.egress_policy import EgressPolicy, PolicyMetadata, PolicyStatus
    from app.security.egress_policy import compute_scope_hash as _csh

    return EgressPolicy(
        policy_id=uuid.uuid4(), engagement_id=uuid.uuid4(), policy_version=1,
        created_at=NOW, expires_at=NOW + dt.timedelta(hours=4),
        status=PolicyStatus.ACTIVE, allowlist_a=["example.com"],
        allowlist_b=["api.hackertarget.com"],
        metadata=PolicyMetadata(generator="gateway:egress-policy-generator:v1"),
        provenance="test", scope_hash=_csh(_generator_scope()),
    )


def _generator_scope() -> list[ScopeRule]:
    return [ScopeRule(kind="domain", value="example.com", disposition="in_scope")]


def test_build_allowlist_a_never_widens_scope() -> None:
    rules = [
        ScopeRule(kind="domain", value="api.example.com", disposition="in_scope"),
        ScopeRule(kind="cidr", value="192.0.2.0/24", disposition="in_scope"),
        ScopeRule(kind="contract", value="0x" + "ab" * 20, disposition="in_scope"),
    ]
    # Seul le domaine in_scope produit une entrée ; cidr/contract jamais
    # convertis en autorisation par nom.
    assert build_allowlist_a(rules) == ["api.example.com"]
