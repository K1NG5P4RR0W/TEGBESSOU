"""Contrat de politique Egress dynamique (B5.2.1.1, DEC-010).

Modèle strict, sérialisation canonique déterministe, intégrité par
``content_hash`` (SHA-256) et authenticité par signature Ed25519 de la
Gateway. Ce module ne génère, ne publie et n'active rien : il définit le
contrat consommé par les lots ultérieurs (générateur Gateway, publication
atomique, watcher Egress Gateway).

Données signées vs métadonnées de transport
-------------------------------------------
Champs signés (inclus dans la représentation canonique signée) :
``policy_id``, ``engagement_id``, ``policy_version``, ``created_at``,
``expires_at``, ``status``, ``allowlist_a``, ``allowlist_b``,
``metadata``, ``provenance``, ``scope_hash``.

Champs de transport (dérivés, jamais inclus dans le contenu signé) :
``content_hash`` = SHA-256 des octets canoniques signés ;
``signature`` = Ed25519 (base64) sur ces mêmes octets canoniques.
La vérification recalcule les octets canoniques depuis les champs signés,
compare ``content_hash`` puis vérifie la signature : toute modification
d'un champ signé, du hash ou de la signature est détectée.

Séparation A/B : ``allowlist_a`` = cibles du scope de l'engagement
(trafic actif), sous-ensemble strict du scope autorisé ;
``allowlist_b`` = sources OSINT approuvées (trafic passif), jamais des
cibles. Aucune entrée ne doit élargir implicitement le scope.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import ipaddress
import json
import re
import uuid
from collections.abc import Sequence
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

if TYPE_CHECKING:
    # Import de type uniquement : permet d'embarquer ce module dans l'image
    # Egress slim (watcher) sans la chaîne SQLAlchemy de scope.py. Les
    # fonctions n'accèdent aux règles que par attributs (duck typing).
    from app.security.scope import ScopeRule

MAX_POLICY_TTL = dt.timedelta(days=7)
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class EgressPolicyError(Exception):
    """Politique Egress invalide, corrompue ou non authentique (fail-closed)."""


class PolicyStatus(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"
    EXPIRED = "expired"


def _utc_iso(value: dt.datetime) -> str:
    return value.astimezone(dt.UTC).isoformat().replace("+00:00", "Z")


def classify_entry(entry: str) -> str:
    """Retourne `wildcard`, `domain` ou `ip` pour une entrée normalisée."""
    if entry.startswith("*."):
        return "wildcard"
    try:
        ipaddress.ip_address(entry)
    except ValueError:
        return "domain"
    return "ip"


def normalize_domain(entry: str, *, allow_wildcard: bool) -> str:
    """Normalise une entrée d'allowlist (domaine, wildcard ou IP littérale).

    Règles : minuscules, point final retiré, IDN converti en punycode,
    validation syntaxique stricte. Lève ``ValueError`` si invalide.
    Un wildcard n'est accepté que si ``allow_wildcard`` et seulement en
    préfixe ``*.`` unique.
    """
    if not isinstance(entry, str):
        raise ValueError("entrée d'allowlist invalide : chaîne attendue")
    raw = entry.strip()
    if not raw or any(c.isspace() for c in raw):
        raise ValueError(f"entrée d'allowlist invalide : {entry!r}")
    if "://" in raw or "/" in raw or ":" in raw or "@" in raw:
        raise ValueError(f"entrée d'allowlist invalide (scheme/port/chemin) : {entry!r}")

    # Adresse IP littérale : forme restreinte mais valide.
    try:
        return ipaddress.ip_address(raw).compressed.lower()
    except ValueError:
        pass

    wildcard = raw.startswith("*.")
    if wildcard:
        if not allow_wildcard:
            raise ValueError(f"wildcard non autorisé ici : {entry!r}")
        raw = raw[2:]
    elif "*" in raw:
        raise ValueError(f"wildcard mal formé : {entry!r}")

    name = raw.lower().rstrip(".")
    if not name or name.endswith(".") or ".." in name or len(name) > 253:
        raise ValueError(f"domaine invalide : {entry!r}")

    labels: list[str] = []
    for label in name.split("."):
        if not label or len(label) > 63:
            raise ValueError(f"domaine invalide (label) : {entry!r}")
        try:
            ascii_label = label.encode("idna").decode("ascii")
        except (UnicodeError, ValueError) as exc:
            raise ValueError(f"domaine IDN invalide : {entry!r}") from exc
        ascii_label = ascii_label.lower()
        if not _LABEL_RE.match(ascii_label):
            raise ValueError(f"domaine invalide (label) : {entry!r}")
        labels.append(ascii_label)

    if len(labels) < 2:
        raise ValueError(f"domaine invalide (TLD requis) : {entry!r}")
    tld = labels[-1]
    if tld.isdigit() or (len(tld) < 2 and not tld.startswith("xn--")):
        raise ValueError(f"domaine invalide (TLD) : {entry!r}")

    normalized = ".".join(labels)
    return f"*.{normalized}" if wildcard else normalized


def _normalize_list(values: Sequence[str], *, allow_wildcard: bool) -> list[str]:
    # Tri déterministe sans déduplication silencieuse : un doublon
    # explicite (y compris après normalisation) est rejeté plus bas.
    return sorted(normalize_domain(v, allow_wildcard=allow_wildcard) for v in values)


class PolicyMetadata(BaseModel):
    """Métadonnées de provenance/transport, hors autorisations."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True, frozen=True)

    generator: str = Field(min_length=1, max_length=128)
    notes: str | None = Field(default=None, max_length=512)


class EgressPolicy(BaseModel):
    """Politique Egress d'un engagement (DEC-010, contrat gelé)."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True, frozen=True)

    policy_id: uuid.UUID
    engagement_id: uuid.UUID
    policy_version: int = Field(gt=0)
    created_at: dt.datetime
    expires_at: dt.datetime
    status: PolicyStatus
    allowlist_a: list[str] = Field(default_factory=list)
    allowlist_b: list[str] = Field(default_factory=list)
    metadata: PolicyMetadata
    provenance: str = Field(min_length=1, max_length=256)
    scope_hash: str
    # Identifiant NON secret de l'autorité ayant publié la politique :
    # l'epoch du bail de fencing Redis (DEC-010/DEC-013) qui a autorisé la
    # publication. Champ de TRANSPORT (jamais dans la représentation signée :
    # il ne modifie ni ``content_hash`` ni la signature — contrat DEC-010
    # gelé préservé). Le token brut n'est JAMAIS porté. Le watcher le recopie
    # dans l'accusé et l'état runtime ; la Gateway le recroupe avec l'epoch du
    # bail courant avant de finaliser une activation (V1-E2-R1, R1-B2).
    fencing_epoch: int | None = None
    content_hash: str = ""
    signature: str = ""

    @field_validator("allowlist_a", mode="before")
    @classmethod
    def _normalize_a(cls, value: Any) -> Any:
        if isinstance(value, list | tuple):
            return _normalize_list([str(v) for v in value], allow_wildcard=True)
        return value

    @field_validator("allowlist_b", mode="before")
    @classmethod
    def _normalize_b(cls, value: Any) -> Any:
        if isinstance(value, list | tuple):
            return _normalize_list([str(v) for v in value], allow_wildcard=False)
        return value

    @field_validator("created_at", "expires_at")
    @classmethod
    def _require_tz(cls, value: Any) -> Any:
        if isinstance(value, dt.datetime):
            if value.tzinfo is None:
                raise ValueError("date sans fuseau horaire refusée")
            return value.astimezone(dt.UTC)
        return value

    @field_validator("provenance")
    @classmethod
    def _clean_provenance(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("provenance vide refusée")
        return cleaned

    @field_validator("scope_hash", "content_hash")
    @classmethod
    def _check_hash_format(cls, value: str, info: Any) -> str:
        if info.field_name == "scope_hash" and value == "":
            return value
        if not _HASH_RE.match(value or ""):
            raise ValueError("empreinte SHA-256 invalide (64 hex minuscules attendus)")
        return value

    @field_validator("fencing_epoch", mode="before")
    @classmethod
    def _check_fencing_epoch(cls, value: Any) -> Any:
        # Epoch de fencing : entier positif (les epochs Redis démarrent à 1)
        # ou None (politique publiée sans bail — cas test/harnais uniquement).
        # Validateur `before` : un booléen (`True`) est rejeté AVANT la
        # coercion pydantic bool→int, et jamais <= 0 — une epoch invalide est
        # un refus (jamais une autorité implicite).
        if value is None:
            return value
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(
                "fencing_epoch doit être un entier positif (epoch de fencing) ou None"
            )
        return value

    @field_validator("signature")
    @classmethod
    def _check_signature_format(cls, value: str) -> str:
        if value == "":
            return value
        try:
            decoded = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("signature Ed25519 invalide (base64 attendu)") from exc
        if len(decoded) != 64:
            raise ValueError("signature Ed25519 invalide (64 octets attendus)")
        return value

    @model_validator(mode="after")
    def _validate_coherence(self) -> EgressPolicy:
        if self.expires_at <= self.created_at:
            raise ValueError("expires_at doit être postérieur à created_at")
        if self.expires_at - self.created_at > MAX_POLICY_TTL:
            raise ValueError("durée de validité de la politique excessive")
        for name, values in (
            ("allowlist_a", self.allowlist_a),
            ("allowlist_b", self.allowlist_b),
        ):
            if len(values) != len(set(values)):
                raise ValueError(f"{name} contient des doublons")
        return self


def _signed_payload(policy: EgressPolicy) -> dict[str, Any]:
    """Champs signés uniquement (jamais content_hash ni signature)."""
    return {
        "policy_id": str(policy.policy_id),
        "engagement_id": str(policy.engagement_id),
        "policy_version": policy.policy_version,
        "created_at": _utc_iso(policy.created_at),
        "expires_at": _utc_iso(policy.expires_at),
        "status": policy.status.value,
        "allowlist_a": list(policy.allowlist_a),
        "allowlist_b": list(policy.allowlist_b),
        "metadata": policy.metadata.model_dump(),
        "provenance": policy.provenance,
        "scope_hash": policy.scope_hash,
    }


def canonical_signed_bytes(policy: EgressPolicy) -> bytes:
    """Représentation canonique déterministe des champs signés."""
    return json.dumps(
        _signed_payload(policy), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def compute_content_hash(policy: EgressPolicy) -> str:
    """SHA-256 des octets canoniques signés."""
    return hashlib.sha256(canonical_signed_bytes(policy)).hexdigest()


def compute_scope_hash(scope_rules: Sequence[ScopeRule]) -> str:
    """SHA-256 canonique des règles de scope sources (provenance/audit)."""
    canonical: list[dict[str, Any]] = []
    for rule in scope_rules:
        value = rule.value.strip()
        if rule.kind == "domain":
            try:
                value = normalize_domain(value, allow_wildcard=True)
            except ValueError:
                value = value.lower()
        canonical.append(
            {
                "kind": rule.kind,
                "value": value,
                "disposition": rule.disposition,
                "chain": rule.chain,
            }
        )
    canonical.sort(key=lambda item: json.dumps(item, sort_keys=True))
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def sign_policy(policy: EgressPolicy, private_key: Ed25519PrivateKey) -> EgressPolicy:
    """Retourne une copie signée (content_hash + signature Ed25519 base64)."""
    blob = canonical_signed_bytes(policy)
    signature = base64.b64encode(private_key.sign(blob)).decode("ascii")
    return policy.model_copy(
        update={
            "content_hash": hashlib.sha256(blob).hexdigest(),
            "signature": signature,
        }
    )


def verify_policy_signature(policy: EgressPolicy, public_key: Ed25519PublicKey) -> None:
    """Vérifie content_hash puis signature Ed25519. Lève EgressPolicyError."""
    blob = canonical_signed_bytes(policy)
    expected_hash = hashlib.sha256(blob).hexdigest()
    if not policy.content_hash or policy.content_hash != expected_hash:
        raise EgressPolicyError("content_hash invalide : contenu modifié ou non signé")
    if not policy.signature:
        raise EgressPolicyError("politique non signée")
    try:
        signature = base64.b64decode(policy.signature, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EgressPolicyError("signature illisible") from exc
    try:
        public_key.verify(signature, blob)
    except InvalidSignature as exc:
        raise EgressPolicyError("signature Ed25519 invalide") from exc


def _domain_rule_covers(rule_value: str, entry: str) -> bool:
    """Vrai si la règle de scope `rule_value` couvre l'entrée normalisée.

    Sémantique alignée sur `security.scope._domain_matches` : une règle
    pleine `d` couvre `d` et tous ses sous-domaines ; une règle `*.d`
    couvre les sous-domaines de `d` (pas `d` lui-même). Pour une entrée
    wildcard `*.a`, la couverture exige qu'un seul règle couvre tous les
    sous-domaines de `a`.
    """
    entry_kind = classify_entry(entry)
    if rule_value.startswith("*."):
        base = rule_value[2:]
        if entry_kind == "wildcard":
            sub = entry[2:]
            return sub == base or sub.endswith("." + base)
        return entry.endswith("." + base)
    if entry_kind == "wildcard":
        sub = entry[2:]
        return sub == rule_value or sub.endswith("." + rule_value)
    return entry == rule_value or entry.endswith("." + rule_value)


def entry_within_scope(entry: str, scope_rules: Sequence[ScopeRule]) -> bool:
    """Vrai si une entrée A est couverte par une règle in_scope du scope."""
    for rule in scope_rules:
        if rule.disposition != "in_scope":
            continue
        if rule.kind == "domain":
            try:
                rule_value = normalize_domain(rule.value, allow_wildcard=True)
            except ValueError:
                continue
            if classify_entry(entry) == "ip":
                continue
            if _domain_rule_covers(rule_value, entry):
                return True
        elif rule.kind == "ip" and classify_entry(entry) == "ip":
            if rule.value.strip() == entry:
                return True
        elif rule.kind == "cidr" and classify_entry(entry) == "ip":
            try:
                if ipaddress.ip_address(entry) in ipaddress.ip_network(
                    rule.value.strip(), strict=False
                ):
                    return True
            except ValueError:
                continue
    return False


def validate_policy(
    policy: EgressPolicy,
    *,
    scope_rules: Sequence[ScopeRule],
    approved_osint_sources: Sequence[str] | None = None,
    now: dt.datetime | None = None,
    public_key: Ed25519PublicKey | None = None,
    require_signature: bool = True,
    allow_inactive_status: bool = False,
) -> None:
    """Valide une politique Egress de façon fail-closed. Lève EgressPolicyError.

    Contrôles : champs (via le modèle), doublons, dates/expiration, statut,
    séparation A/B, ``allowlist_a ⊆ scope`` (règles in_scope uniquement),
    sources B approuvées si la liste est fournie, ``scope_hash`` cohérent
    avec les règles fournies, intégrité et signature si exigées.
    ``allow_inactive_status=True`` autorise les statuts revoked/expired
    (parsing/watcher) ; sinon ils sont rejetés pour activation.
    """
    # Doublons sur les listes brutes déjà normalisées/triées par le modèle :
    # un doublon exact resterait détectable avant déduplication via l'entrée
    # utilisateur ; le modèle ayant dédupliqué, on revérifie l'unicité.
    for name, values in (("allowlist_a", policy.allowlist_a), ("allowlist_b", policy.allowlist_b)):
        if len(values) != len(set(values)):
            raise EgressPolicyError(f"{name} contient des doublons")
    overlap = set(policy.allowlist_a) & set(policy.allowlist_b)
    if overlap:
        raise EgressPolicyError(f"entrées présentes à la fois en A et en B : {sorted(overlap)}")
    for entry in policy.allowlist_b:
        if classify_entry(entry) == "wildcard":
            raise EgressPolicyError(f"wildcard interdit en allowlist B : {entry!r}")

    if policy.status != PolicyStatus.ACTIVE and not allow_inactive_status:
        raise EgressPolicyError(f"statut de politique non activable : {policy.status.value}")

    moment = now.astimezone(dt.UTC) if now is not None else dt.datetime.now(tz=dt.UTC)
    if moment.tzinfo is None:
        raise EgressPolicyError("horloge de validation sans fuseau horaire")
    if policy.expires_at <= moment and not allow_inactive_status:
        raise EgressPolicyError("politique expirée")
    if policy.created_at > moment and not allow_inactive_status:
        raise EgressPolicyError("politique datée dans le futur")

    if policy.scope_hash != compute_scope_hash(scope_rules):
        raise EgressPolicyError("scope_hash incohérent avec les règles de scope fournies")

    for entry in policy.allowlist_a:
        if not entry_within_scope(entry, scope_rules):
            raise EgressPolicyError(f"entrée A hors scope (élargissement interdit) : {entry!r}")

    if approved_osint_sources is not None:
        approved = {
            normalize_domain(s, allow_wildcard=False) for s in approved_osint_sources
        }
        for entry in policy.allowlist_b:
            if entry not in approved:
                raise EgressPolicyError(f"source OSINT B non approuvée : {entry!r}")

    if require_signature:
        if public_key is None:
            raise EgressPolicyError("vérification de signature exigée sans clé publique")
        verify_policy_signature(policy, public_key)
    elif policy.content_hash or policy.signature:
        # Si l'appelant renonce à exiger la signature, un hash présent
        # mais faux reste un rejet (intégrité minimale).
        if policy.content_hash != compute_content_hash(policy):
            raise EgressPolicyError("content_hash invalide")


def parse_policy(data: dict[str, Any]) -> EgressPolicy:
    """Parse un dict brut en EgressPolicy. Lève EgressPolicyError si invalide."""
    try:
        return EgressPolicy.model_validate(data)
    except ValidationError as exc:
        raise EgressPolicyError(f"politique invalide : {exc}") from exc
