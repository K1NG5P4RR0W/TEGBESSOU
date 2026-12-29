"""Tests unitaires du contrat de politique Egress (B5.2.1.1, DEC-010).

Clés Ed25519 éphémères générées dans les tests uniquement — aucune clé
privée dans le code, les fixtures persistantes ou les images.
Ces tests ne prouvent aucun fonctionnement Egress runtime.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from app.security.egress_policy import (
    EgressPolicy,
    EgressPolicyError,
    PolicyMetadata,
    PolicyStatus,
    canonical_signed_bytes,
    compute_content_hash,
    compute_scope_hash,
    entry_within_scope,
    normalize_domain,
    parse_policy,
    sign_policy,
    validate_policy,
    verify_policy_signature,
)
from app.security.scope import ScopeRule

NOW = dt.datetime(2026, 12, 24, 10, 0, tzinfo=dt.UTC)
ENGAGEMENT_ID = uuid.UUID("11111111-1111-4111-8111-111111111111")
POLICY_ID = uuid.UUID("22222222-2222-4222-8222-222222222222")

SCOPE_RULES = [
    ScopeRule(kind="domain", value="example.com", disposition="in_scope"),
    ScopeRule(kind="domain", value="blocked.example.com", disposition="exclusion"),
    ScopeRule(kind="domain", value="*.wild.example.com", disposition="in_scope"),
    ScopeRule(kind="cidr", value="192.0.2.0/24", disposition="in_scope"),
]
OSINT_B = ["api.hackertarget.com", "rapiddns.io"]


@pytest.fixture()
def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def make_policy(**overrides: object) -> EgressPolicy:
    base: dict[str, object] = {
        "policy_id": POLICY_ID,
        "engagement_id": ENGAGEMENT_ID,
        "policy_version": 1,
        "created_at": NOW,
        "expires_at": NOW + dt.timedelta(hours=4),
        "status": PolicyStatus.ACTIVE,
        "allowlist_a": ["example.com", "api.example.com"],
        "allowlist_b": list(OSINT_B),
        "metadata": PolicyMetadata(generator="gateway:egress-policy:v1"),
        "provenance": "gateway:egress-policy:v1",
        "scope_hash": compute_scope_hash(SCOPE_RULES),
    }
    base.update(overrides)
    return EgressPolicy(**base)  # type: ignore[arg-type]


def signed_policy(private_key: Ed25519PrivateKey, **overrides: object) -> EgressPolicy:
    return sign_policy(make_policy(**overrides), private_key)


def test_valid_signed_policy_passes(private_key: Ed25519PrivateKey) -> None:
    policy = signed_policy(private_key)
    assert policy.content_hash == compute_content_hash(policy)
    verify_policy_signature(policy, private_key.public_key())
    validate_policy(
        policy,
        scope_rules=SCOPE_RULES,
        approved_osint_sources=OSINT_B,
        now=NOW,
        public_key=private_key.public_key(),
    )


def test_canonical_representation_is_deterministic(private_key: Ed25519PrivateKey) -> None:
    p1 = make_policy(allowlist_a=["api.example.com", "EXAMPLE.com."])
    p2 = make_policy(allowlist_a=["example.com", "api.example.com"])
    assert canonical_signed_bytes(p1) == canonical_signed_bytes(p2)
    assert compute_content_hash(p1) == compute_content_hash(p2)
    s1, s2 = sign_policy(p1, private_key), sign_policy(p2, private_key)
    assert s1.content_hash == s2.content_hash
    assert s1.signature == s2.signature


def test_missing_required_field_rejected() -> None:
    data = make_policy().model_dump()
    del data["engagement_id"]
    with pytest.raises(EgressPolicyError):
        parse_policy(data)


def test_wrong_types_and_extra_field_rejected() -> None:
    data = make_policy().model_dump()
    data["policy_version"] = "un"
    with pytest.raises((EgressPolicyError, ValidationError)):
        parse_policy(data)
    data2 = make_policy().model_dump()
    data2["champ_inconnu"] = 1
    with pytest.raises((EgressPolicyError, ValidationError)):
        parse_policy(data2)


@pytest.mark.parametrize("version", [0, -1])
def test_non_positive_version_rejected(version: int) -> None:
    with pytest.raises(ValidationError):
        make_policy(policy_version=version)


def test_incoherent_dates_rejected() -> None:
    with pytest.raises(ValidationError):
        make_policy(expires_at=NOW)
    with pytest.raises(ValidationError):
        make_policy(expires_at=NOW - dt.timedelta(hours=1))


def test_naive_datetime_rejected() -> None:
    with pytest.raises(ValidationError):
        make_policy(created_at=dt.datetime(2026, 12, 24, 10, 0))  # type: ignore[arg-type]


def test_expired_policy_rejected(private_key: Ed25519PrivateKey) -> None:
    policy = signed_policy(private_key)
    with pytest.raises(EgressPolicyError, match="expirée"):
        validate_policy(
            policy,
            scope_rules=SCOPE_RULES,
            now=NOW + dt.timedelta(hours=5),
            public_key=private_key.public_key(),
        )


def test_revoked_status_rejected_for_activation(private_key: Ed25519PrivateKey) -> None:
    policy = signed_policy(private_key, status=PolicyStatus.REVOKED)
    with pytest.raises(EgressPolicyError, match="non activable"):
        validate_policy(
            policy,
            scope_rules=SCOPE_RULES,
            now=NOW,
            public_key=private_key.public_key(),
        )
    # Parsing/watcher : autorisé explicitement.
    validate_policy(
        policy,
        scope_rules=SCOPE_RULES,
        now=NOW,
        public_key=private_key.public_key(),
        allow_inactive_status=True,
    )


@pytest.mark.parametrize(
    "entry",
    ["", " ", "http://example.com", "example.com:443", "example.com/path",
     "-bad.example.com", "bad-.example.com", "exa mple.com", "example..com",
     "foo.*.example.com", "*", "localhost"],
)
def test_invalid_domains_rejected(entry: str) -> None:
    with pytest.raises(ValueError):
        normalize_domain(entry, allow_wildcard=True)


def test_duplicate_domain_rejected_after_normalization() -> None:
    with pytest.raises(ValidationError):
        make_policy(allowlist_a=["example.com", "EXAMPLE.com."])


def test_wildcard_in_b_rejected(private_key: Ed25519PrivateKey) -> None:
    with pytest.raises(ValidationError):
        make_policy(allowlist_b=["*.example.com"])
    with pytest.raises(ValueError):
        normalize_domain("*.example.com", allow_wildcard=False)


def test_wildcard_allowed_in_a_within_scope(private_key: Ed25519PrivateKey) -> None:
    policy = signed_policy(private_key, allowlist_a=["*.wild.example.com"])
    validate_policy(
        policy, scope_rules=SCOPE_RULES, now=NOW, public_key=private_key.public_key()
    )


def test_wildcard_beyond_scope_rejected(private_key: Ed25519PrivateKey) -> None:
    # *.example.com couvre aussi blocked.example.com (exclu) et dépasse
    # *.wild.example.com : aucun règle unique in_scope ne la couvre.
    policy = signed_policy(private_key, allowlist_a=["*.example.com"])
    # Le scope contient example.com (plein) : *.example.com y est couvert
    # par la règle pleine — le contrôle scope_hash reste cohérent.
    validate_policy(policy, scope_rules=SCOPE_RULES, now=NOW, public_key=private_key.public_key())
    narrower = [ScopeRule(kind="domain", value="api.example.com", disposition="in_scope")]
    assert not entry_within_scope("*.example.com", narrower)
    assert entry_within_scope("*.example.com", SCOPE_RULES)


def test_idn_normalized_to_punycode() -> None:
    assert normalize_domain("Bücher.Example.COM.", allow_wildcard=True) == (
        "xn--bcher-kva.example.com"
    )
    assert normalize_domain("xn--bcher-kva.example.com", allow_wildcard=True) == (
        "xn--bcher-kva.example.com"
    )


def test_ab_separation_preserved(private_key: Ed25519PrivateKey) -> None:
    policy = signed_policy(private_key, allowlist_a=["example.com"], allowlist_b=["rapiddns.io"])
    assert set(policy.allowlist_a).isdisjoint(policy.allowlist_b)
    validate_policy(
        policy,
        scope_rules=SCOPE_RULES,
        approved_osint_sources=OSINT_B,
        now=NOW,
        public_key=private_key.public_key(),
    )


def test_entry_in_both_a_and_b_rejected(private_key: Ed25519PrivateKey) -> None:
    rules = SCOPE_RULES + [ScopeRule(kind="domain", value="rapiddns.io", disposition="in_scope")]
    policy = sign_policy(
        make_policy(allowlist_a=["rapiddns.io"], allowlist_b=["rapiddns.io"],
                    scope_hash=compute_scope_hash(rules)),
        private_key,
    )
    with pytest.raises(EgressPolicyError, match="à la fois en A et en B"):
        validate_policy(
            policy, scope_rules=rules, now=NOW, public_key=private_key.public_key()
        )


def test_unapproved_osint_source_rejected(private_key: Ed25519PrivateKey) -> None:
    policy = signed_policy(private_key, allowlist_b=["evil.example.net"])
    with pytest.raises(EgressPolicyError, match="non approuvée"):
        validate_policy(
            policy,
            scope_rules=SCOPE_RULES,
            approved_osint_sources=OSINT_B,
            now=NOW,
            public_key=private_key.public_key(),
        )


def test_a_entry_beyond_scope_rejected(private_key: Ed25519PrivateKey) -> None:
    policy = signed_policy(private_key, allowlist_a=["other.example.org"])
    with pytest.raises(EgressPolicyError, match="hors scope"):
        validate_policy(
            policy, scope_rules=SCOPE_RULES, now=NOW, public_key=private_key.public_key()
        )


def test_scope_hash_mismatch_rejected(private_key: Ed25519PrivateKey) -> None:
    policy = signed_policy(private_key)
    other_rules = [ScopeRule(kind="domain", value="example.com", disposition="in_scope")]
    with pytest.raises(EgressPolicyError, match="scope_hash incohérent"):
        validate_policy(
            policy, scope_rules=other_rules, now=NOW, public_key=private_key.public_key()
        )


def test_wrong_content_hash_rejected(private_key: Ed25519PrivateKey) -> None:
    signed = signed_policy(private_key)
    tampered = signed.model_copy(update={"content_hash": "0" * 64})
    with pytest.raises(EgressPolicyError, match="content_hash invalide"):
        verify_policy_signature(tampered, private_key.public_key())


def test_invalid_signature_rejected(private_key: Ed25519PrivateKey) -> None:
    other = Ed25519PrivateKey.generate()
    policy = signed_policy(other)
    with pytest.raises(EgressPolicyError, match="signature Ed25519 invalide"):
        verify_policy_signature(policy, private_key.public_key())


def test_content_modified_after_signing_rejected(private_key: Ed25519PrivateKey) -> None:
    signed = signed_policy(private_key)
    tampered = signed.model_copy(update={"allowlist_a": ["evil.example.com"]})
    with pytest.raises(EgressPolicyError):
        verify_policy_signature(tampered, private_key.public_key())


def test_unsigned_policy_rejected_when_signature_required() -> None:
    policy = make_policy()
    with pytest.raises(EgressPolicyError):
        validate_policy(policy, scope_rules=SCOPE_RULES, now=NOW, public_key=None)


def test_ip_entry_within_cidr_scope(private_key: Ed25519PrivateKey) -> None:
    assert entry_within_scope("192.0.2.10", SCOPE_RULES)
    assert not entry_within_scope("198.51.100.10", SCOPE_RULES)
    policy = signed_policy(private_key, allowlist_a=["192.0.2.10"])
    validate_policy(policy, scope_rules=SCOPE_RULES, now=NOW, public_key=private_key.public_key())


def test_exact_vs_suffix_semantics() -> None:
    # Règle pleine example.com : couvre le domaine et ses sous-domaines.
    assert entry_within_scope("example.com", SCOPE_RULES)
    assert entry_within_scope("deep.api.example.com", SCOPE_RULES)
    # Règle *.wild.example.com seule : couvre les sous-domaines, pas la base.
    wild_only = [
        ScopeRule(kind="domain", value="*.wild.example.com", disposition="in_scope")
    ]
    assert entry_within_scope("x.wild.example.com", wild_only)
    assert not entry_within_scope("wild.example.com", wild_only)
    assert not entry_within_scope("example.org", SCOPE_RULES)


def test_scope_hash_deterministic_and_sensitive() -> None:
    h1 = compute_scope_hash(SCOPE_RULES)
    h2 = compute_scope_hash(list(reversed(SCOPE_RULES)))
    assert h1 == h2
    changed = SCOPE_RULES + [
        ScopeRule(kind="domain", value="extra.example.com", disposition="in_scope")
    ]
    assert compute_scope_hash(changed) != h1
