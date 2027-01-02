"""Générateur Gateway de politiques Egress (B5.2.1.2, DEC-010).

Construit une ``EgressPolicy`` signée depuis les données réelles d'un
engagement : allowlist A issue des ``ScopeEntry`` in_scope chargées en
PostgreSQL (via ``AgentTaskGate.load_scope_rules``, aucune logique de
scope dupliquée), allowlist B issue des sources OSINT approuvées
fournies explicitement (chargées depuis le fichier curé existant
``egress-gateway/policy/allowlist-osint.conf`` côté appelant).

Ce lot ne publie rien, ne verrouille rien et n'active rien sur le sas :
il produit et valide un objet politique signé, prêt pour B5.2.1.3+.

Signature : la clé privée Ed25519 est **injectée** (jamais générée ici,
jamais lue depuis la clé JWT). À défaut de clé explicite, le générateur
tente le réglage ``EGRESS_POLICY_PRIVATE_KEY_PATH`` ; si aucune clé
fiable n'est disponible, il refuse explicitement plutôt que de produire
une politique prétendument signée.
"""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Sequence
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.execution.agent_task_gate import AgentTaskGate
from app.models.tables import Engagement
from app.security.audit import append_audit
from app.security.egress_policy import (
    MAX_POLICY_TTL,
    EgressPolicy,
    PolicyMetadata,
    PolicyStatus,
    classify_entry,
    compute_scope_hash,
    entry_within_scope,
    normalize_domain,
    sign_policy,
    validate_policy,
)
from app.security.scope import ScopeRule, coerce_scope_rules, evaluate


def _engagement_policy_seq_name(engagement_id: uuid.UUID) -> str:
    """Return the sequence name for an engagement's policy_version allocation.

    Contraintes PostgreSQL sur l'identifiant (détectées par le test M1
    `test_generate_auto_allocates_monotonic_policy_version`) :
    - ≤ 63 octets (NAMEDATALEN-1) : l'ancien suffixe `_policy_version_seq`
      portait le nom à 66 (NameTooLongError) ;
    - pas de tiret : l'UUID est rendu en `.hex` (32 caractères, représentation
      bijective, identifiant non quoté valide).
    Nom final : `engagement_` (11) + hex (32) + `_policy_seq` (11) = 54.
    """
    return f"engagement_{engagement_id.hex}_policy_seq"


async def _ensure_policy_seq_available(
    session: AsyncSession, engagement_id: uuid.UUID
) -> None:
    """Ensure the policy_version sequence exists for the engagement; create if missing."""
    seq_name = _engagement_policy_seq_name(engagement_id)
    result = (
        await session.execute(
            text(
                "SELECT 1 FROM pg_sequences WHERE schemaname = 'public' "
                "AND sequencename = :name"
            ),
            {"name": seq_name},
        )
    ).fetchone()
    if result is None:
        # `seq_name` dérive exclusivement d'un `uuid.UUID` (identifiant sûr,
        # aucune entrée externe) : interpolation directe acceptée pour un
        # nom d'objet SQL (non paramétrable par bind).
        await session.execute(
            text(
                f"CREATE SEQUENCE IF NOT EXISTS {seq_name} "
                "START 1 INCREMENT 1 NO MAXVALUE NO CYCLE"
            )
        )
        # Advance past 0 so nextval starts at 1
        await session.execute(text(f"SELECT SETVAL('{seq_name}', 1, false)"))


async def _get_next_policy_version(session: AsyncSession, engagement_id: uuid.UUID) -> int:
    """Allocate the next policy_version atomically via the engagement sequence."""
    seq_name = _engagement_policy_seq_name(engagement_id)
    result = (await session.execute(text(f"SELECT nextval('{seq_name}')"))).scalar_one()
    return int(result)

DEFAULT_POLICY_TTL = dt.timedelta(hours=8)
GENERATOR_ID = "gateway:egress-policy-generator:v1"


class EgressPolicyGenerationError(Exception):
    """Génération refusée : données absentes/invalides ou configuration insuffisante."""


def load_ed25519_private_key(pem: bytes) -> Ed25519PrivateKey:
    """Charge une clé privée Ed25519 PEM. Lève EgressPolicyGenerationError sinon."""
    try:
        loaded = load_pem_private_key(pem, password=None)
    except Exception as exc:
        raise EgressPolicyGenerationError(f"clé de signature Egress illisible : {exc}") from exc
    if not isinstance(loaded, Ed25519PrivateKey):
        raise EgressPolicyGenerationError("clé de signature Egress non Ed25519 refusée")
    return loaded


def private_key_from_settings() -> Ed25519PrivateKey | None:
    """Clé de signature depuis EGRESS_POLICY_PRIVATE_KEY_PATH, sinon None.

    Aucun repli automatique : ni clé JWT réutilisée, ni clé éphémère.
    Le provisioning du fichier (montage, rotation) relève d'un lot ultérieur.
    """
    pem = settings.egress_policy_private_key_pem
    if not pem:
        return None
    return load_ed25519_private_key(pem.encode("utf-8"))


def load_approved_osint_sources(path: Path) -> list[str]:
    """Charge les sources OSINT approuvées depuis un fichier curé existant.

    Format : un hôte par ligne, ``#`` en commentaire (celui de
    ``egress-gateway/policy/allowlist-osint.conf``). Aucune source
    implicite n'est ajoutée.
    """
    if not path.is_file():
        raise EgressPolicyGenerationError(f"configuration OSINT introuvable : {path}")
    sources: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        host = line.split("#", 1)[0].strip()
        if host:
            sources.append(normalize_domain(host, allow_wildcard=False))
    if not sources:
        raise EgressPolicyGenerationError(f"aucune source OSINT approuvée dans {path}")
    return sorted(set(sources))


def build_allowlist_a(scope_rules: Sequence[ScopeRule]) -> list[str]:
    """Construit A depuis les règles in_scope, sans jamais élargir le scope.

    Seules les règles `domain` (noms/wildcards) et `ip` produisent des
    entrées de politique par nom. Les règles `cidr`/`contract` ne sont
    pas représentables en allowlist par nom v1 : elles restent dans le
    `scope_hash` mais ne produisent aucune entrée (jamais d'autorisation
    par IP de substitution). Chaque candidate est en outre revérifiée
    contre `evaluate()` (deny-wins : exclusions/out_of_scope l'emportent).
    """
    rules = coerce_scope_rules(list(scope_rules))
    candidates: list[str] = []
    for rule in rules:
        if rule.disposition != "in_scope":
            continue
        if rule.kind == "domain":
            try:
                candidates.append(normalize_domain(rule.value, allow_wildcard=True))
            except ValueError as exc:
                raise EgressPolicyGenerationError(
                    f"règle de scope in_scope non interprétable : {rule.value!r}"
                ) from exc
        elif rule.kind == "ip":
            candidates.append(normalize_domain(rule.value, allow_wildcard=False))
        # cidr / contract : non représentables en politique par nom (voir docstring).

    allowed: list[str] = []
    for entry in candidates:
        representative = f"probe.{entry[2:]}" if classify_entry(entry) == "wildcard" else entry
        if not evaluate(representative, rules).allowed:
            continue
        if not entry_within_scope(entry, rules):
            raise EgressPolicyGenerationError(
                f"entrée A hors scope détectée à la génération : {entry!r}"
            )
        allowed.append(entry)
    return sorted(set(allowed))


def build_rollback_policy(
    prior: EgressPolicy,
    *,
    new_version: int,
    private_key: Ed25519PrivateKey,
    now: dt.datetime | None = None,
    ttl: dt.timedelta = DEFAULT_POLICY_TTL,
    policy_id: uuid.UUID | None = None,
) -> EgressPolicy:
    """Rollback DEC-010 : **nouvelle version signée** reprenant le contenu antérieur.

    Jamais un repointage de `current` vers l'ancienne version (le plancher
    anti-rejeu du watcher le rejetterait, à juste titre). La version de
    rollback est strictement supérieure à celle de la politique d'origine,
    l'origine doit être active et non expirée à l'instant `now`, et le
    validateur/publisher revérifiera A ⊆ scope courant avant publication.
    """

    moment = (now or dt.datetime.now(tz=dt.UTC)).astimezone(dt.UTC)
    if prior.status != PolicyStatus.ACTIVE:
        raise EgressPolicyGenerationError(
            f"rollback impossible depuis une politique {prior.status.value}"
        )
    if prior.expires_at <= moment:
        raise EgressPolicyGenerationError("rollback impossible : politique d'origine expirée")
    if new_version <= prior.policy_version:
        raise EgressPolicyGenerationError(
            "rollback : la nouvelle version doit dépasser la version d'origine"
        )
    if ttl <= dt.timedelta(0) or ttl > MAX_POLICY_TTL:
        raise EgressPolicyGenerationError("durée de validité hors limites autorisées")
    expires_at = moment + ttl
    if expires_at <= moment:
        raise EgressPolicyGenerationError("rollback : expiration incohérente")
    unsigned = EgressPolicy(
        policy_id=policy_id or uuid.uuid4(),
        engagement_id=prior.engagement_id,
        policy_version=new_version,
        created_at=moment,
        expires_at=expires_at,
        status=PolicyStatus.ACTIVE,
        allowlist_a=list(prior.allowlist_a),
        allowlist_b=list(prior.allowlist_b),
        metadata=PolicyMetadata(generator=GENERATOR_ID),
        provenance=(
            f"{GENERATOR_ID}:rollback_of:{prior.policy_id}@v{prior.policy_version}"
        ),
        scope_hash=prior.scope_hash,
        # R2-B : le rollback reprend l'ancre d'autorité de l'origine (le
        # publisher la restampe à l'epoch du bail courant s'il publie sous
        # fencing) — jamais une politique sans epoch publié sous bail.
        fencing_epoch=prior.fencing_epoch,
    )
    return sign_policy(unsigned, private_key)


class EgressPolicyGenerator:
    """Génère des politiques Egress signées pour un engagement donné."""

    def __init__(
        self,
        session: AsyncSession,
        *,
        approved_osint_sources: Sequence[str],
        private_key: Ed25519PrivateKey | None = None,
    ) -> None:
        self._session = session
        self._approved_osint_sources = tuple(approved_osint_sources)
        self._private_key = private_key
        self._gate = AgentTaskGate(session)

    def _signing_key(self) -> Ed25519PrivateKey:
        if self._private_key is not None:
            return self._private_key
        key = private_key_from_settings()
        if key is None:
            raise EgressPolicyGenerationError(
                "configuration cryptographique fiable absente : aucune clé privée "
                "Ed25519 de signature Egress (injection directe ou "
                "EGRESS_POLICY_PRIVATE_KEY_PATH requis)"
            )
        return key

    async def generate_for_engagement(
        self,
        engagement_id: uuid.UUID,
        *,
        policy_version: int | None = None,
        ttl: dt.timedelta = DEFAULT_POLICY_TTL,
        now: dt.datetime | None = None,
        policy_id: uuid.UUID | None = None,
    ) -> EgressPolicy:
        """Génère et valide une politique signée pour un engagement actif.

        ``policy_version`` est alloué de manière monotone et persistante par
        la séquence PostgreSQL par engagement (B5.2.1.2, Correction #2). Si
        non fourni, la séquence engendre la prochaine valeur ; l'appelant peut
        aussi le fournir explicitement pour un contrôle fin.

        Refuse tout engagement inexistant/non actif, scope vide ou ininterprétable,
        absence de sources OSINT approuvées, ou absence de clé de signature fiable.
        """
        if policy_version is not None and policy_version <= 0:
            raise EgressPolicyGenerationError("policy_version doit être positive")
        if ttl <= dt.timedelta(0) or ttl > MAX_POLICY_TTL:
            raise EgressPolicyGenerationError("durée de validité hors limites autorisées")

        engagement = await self._session.get(Engagement, engagement_id)
        if engagement is None:
            raise EgressPolicyGenerationError(f"engagement introuvable : {engagement_id}")
        if engagement.status != "active":
            raise EgressPolicyGenerationError(
                f"engagement non actif, génération refusée : status={engagement.status}"
            )

        # Allocation atomique de policy_version si non fourni
        if policy_version is None:
            await _ensure_policy_seq_available(self._session, engagement.id)
            policy_version = await _get_next_policy_version(self._session, engagement.id)

        scope_rules = await self._gate.load_scope_rules(engagement_id)
        return await self._generate(
            engagement_id=engagement.id,
            scope_rules=scope_rules,
            policy_version=policy_version,
            ttl=ttl,
            now=now,
            policy_id=policy_id,
            audit=True,
        )

    async def generate_revocation(
        self,
        engagement_id: uuid.UUID,
        *,
        policy_version: int | None = None,
        ttl: dt.timedelta = DEFAULT_POLICY_TTL,
        now: dt.datetime | None = None,
        policy_id: uuid.UUID | None = None,
    ) -> EgressPolicy:
        """Produit une révocation **signée** (statut revoked, aucune autorisation).

        Mécanisme contractuel DEC-010 : la révocation est une politique
        signée comme une autre, avec une version strictement supérieure,
        des allowlists vides et le scope_hash courant. Le watcher ne
        l'honore que si la signature Ed25519 vérifie (B5.2.1.5).

        L'allocation de ``policy_version`` suit le même mécanisme atomique
        que ``generate_for_engagement`` (séquence par engagement) lorsqu'elle
        n'est pas fournie explicitement.
        """
        if ttl <= dt.timedelta(0) or ttl > MAX_POLICY_TTL:
            raise EgressPolicyGenerationError("durée de validité hors limites autorisées")
        engagement = await self._session.get(Engagement, engagement_id)
        if engagement is None:
            raise EgressPolicyGenerationError(f"engagement introuvable : {engagement_id}")

        scope_rules = await self._gate.load_scope_rules(engagement_id)

        # Allocation atomique de policy_version si non fournie
        if policy_version is None:
            await _ensure_policy_seq_available(self._session, engagement.id)
            policy_version = await _get_next_policy_version(self._session, engagement.id)

        rules = coerce_scope_rules(scope_rules)
        created_at = (now or dt.datetime.now(tz=dt.UTC)).astimezone(dt.UTC)
        unsigned = EgressPolicy(
            policy_id=policy_id or uuid.uuid4(),
            engagement_id=engagement_id,
            policy_version=policy_version,
            created_at=created_at,
            expires_at=created_at + ttl,
            status=PolicyStatus.REVOKED,
            allowlist_a=[],
            allowlist_b=[],
            metadata=PolicyMetadata(generator=GENERATOR_ID),
            provenance=f"{GENERATOR_ID}:revocation:engagement:{engagement_id}",
            scope_hash=compute_scope_hash(rules),
        )
        private_key = self._signing_key()
        signed = sign_policy(unsigned, private_key)
        validate_policy(
            signed,
            scope_rules=rules,
            approved_osint_sources=self._approved_osint_sources,
            now=created_at,
            public_key=private_key.public_key(),
            allow_inactive_status=True,
        )
        await append_audit(
            self._session,
            action="egress.policy.revocation_generated",
            engagement_id=engagement_id,
            target=str(signed.policy_id),
            params={
                "policy_version": signed.policy_version,
                "content_hash": signed.content_hash,
            },
        )
        await self._session.flush()
        return signed

    async def _generate(
        self,
        *,
        engagement_id: uuid.UUID,
        scope_rules: Sequence[ScopeRule],
        policy_version: int,
        ttl: dt.timedelta,
        now: dt.datetime | None,
        policy_id: uuid.UUID | None,
        audit: bool,
    ) -> EgressPolicy:
        rules = coerce_scope_rules(list(scope_rules))
        if not rules or not any(r.disposition == "in_scope" for r in rules):
            raise EgressPolicyGenerationError("scope absent ou sans règle in_scope")

        allowlist_a = build_allowlist_a(rules)
        if not allowlist_a:
            raise EgressPolicyGenerationError(
                "aucune cible A représentable depuis le scope (domain/ip in_scope requis)"
            )

        if not self._approved_osint_sources:
            raise EgressPolicyGenerationError(
                "aucune source OSINT approuvée configurée : génération refusée "
                "(charger la liste curée, ex. allowlist-osint.conf)"
            )
        allowlist_b = sorted(
            {normalize_domain(s, allow_wildcard=False) for s in self._approved_osint_sources}
        )
        overlap = set(allowlist_a) & set(allowlist_b)
        if overlap:
            raise EgressPolicyGenerationError(
                f"confusion A/B détectée à la génération : {sorted(overlap)}"
            )

        created_at = (now or dt.datetime.now(tz=dt.UTC)).astimezone(dt.UTC)
        unsigned = EgressPolicy(
            policy_id=policy_id or uuid.uuid4(),
            engagement_id=engagement_id,
            policy_version=policy_version,
            created_at=created_at,
            expires_at=created_at + ttl,
            status=PolicyStatus.ACTIVE,
            allowlist_a=allowlist_a,
            allowlist_b=allowlist_b,
            metadata=PolicyMetadata(generator=GENERATOR_ID),
            provenance=f"{GENERATOR_ID}:engagement:{engagement_id}",
            scope_hash=compute_scope_hash(rules),
        )

        private_key = self._signing_key()
        signed = sign_policy(unsigned, private_key)
        validate_policy(
            signed,
            scope_rules=rules,
            approved_osint_sources=allowlist_b,
            now=created_at,
            public_key=private_key.public_key(),
        )

        if audit:
            await append_audit(
                self._session,
                action="egress.policy.generated",
                engagement_id=engagement_id,
                target=str(signed.policy_id),
                params={
                    "policy_version": signed.policy_version,
                    "scope_hash": signed.scope_hash,
                    "content_hash": signed.content_hash,
                    "allowlist_a_count": len(allowlist_a),
                    "allowlist_b_count": len(allowlist_b),
                },
            )
            await self._session.flush()
        return signed
