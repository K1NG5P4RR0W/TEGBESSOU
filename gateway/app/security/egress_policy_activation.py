"""Cohérence politique active vue du Worker (P1a.5.3, conception §9.4, C3).

Complément STRICTEMENT informatif du fencing : la clé Redis
``egress:policy:active:<engagement_id>`` est posée par la Gateway après
accusé d'activation du watcher (preuve volume §9.2) et supprimée à la
révocation/désactivation prouvée. Elle n'est JAMAIS une autorité de
sécurité : les seules autorités sont la politique signée Ed25519 validée
par le watcher et le fencing Redis (``fencing_current``).

Règles (§9.4) :
- la clé existe ET ses champs (``policy_version``, ``content_hash``,
  ``epoch``) correspondent au contexte de tâche => cohérent ;
- clé absente / Redis indisponible => refus fail-closed
  ``policy_activation_unconfirmed`` (l'absence refuse, jamais n'autorise) ;
- incohérence de champs => refus fail-closed ``policy_context_mismatch``.

Portée : jobs fencés porteurs d'un contexte politique (chemin PhaseRunner
avec cycle câblé). Un job fencé SANS contexte politique (harnais, chemin
direct) conserve le comportement fencing seul de DEC-013 — limite
documentée, le parcours de production stroke toujours le contexte.
"""

from __future__ import annotations

import json
from typing import Any

POLICY_ACTIVE_KEY_PREFIX = "egress:policy:active:"

#: Marge TTL de la clé informative au-delà de l'expiration de la politique
#: (§9.4) : la clé ne doit pas survivre longtemps à la politique qu'elle
#: dérive — la révocation la supprime de toute façon.
POLICY_INFO_KEY_MARGIN_SECONDS = 60


def policy_active_key(engagement_id: str) -> str:
    return f"{POLICY_ACTIVE_KEY_PREFIX}{engagement_id}"


def valid_policy_context(policy_context: object) -> bool:
    """Vrai si `policy_context` est un contexte de tâche exploitable :
    dict non vide avec engagement_id (str non vide), policy_version (int
    non-bool > 0) et content_hash (str non vide). Toute autre forme est
    invalide => traitée comme absente côté appelant (refus fail-closed)."""
    if not isinstance(policy_context, dict):
        return False
    engagement = policy_context.get("engagement_id")
    version = policy_context.get("policy_version")
    content_hash = policy_context.get("content_hash")
    if not isinstance(engagement, str) or not engagement:
        return False
    if isinstance(version, bool) or not isinstance(version, int) or version <= 0:
        return False
    if not isinstance(content_hash, str) or not content_hash:
        return False
    return True


async def check_policy_activation(
    redis_client: object,
    *,
    fencing: object,
    policy_context: object,
) -> tuple[bool, str | None]:
    """Vérifie existence + cohérence de la clé informative par rapport au
    contexte de tâche et au fencing courant. Retourne ``(True, None)`` si
    cohérent, sinon ``(False, raison)`` avec :
    - ``policy_activation_unconfirmed`` : clé absente, illisible ou Redis
      indisponible (l'absence refuse, jamais n'autorise) ;
    - ``policy_context_mismatch`` : clé présente mais champs incohérents
      avec le contexte de tâche / le fencing.

    Précondition d'appel : `fencing` déjà vérifié courant par
    ``fencing_current`` (autorité, inchangée) et `policy_context` valide.
    """
    if not isinstance(fencing, dict):
        return False, "policy_context_mismatch"
    engagement = fencing.get("engagement_id")
    epoch = fencing.get("epoch")
    if not isinstance(engagement, str) or not engagement:
        return False, "policy_context_mismatch"
    key = policy_active_key(engagement)
    try:
        raw = await redis_client.get(key)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 — Redis indisponible = refus, jamais ouverture
        return False, "policy_activation_unconfirmed"
    if raw is None:
        return False, "policy_activation_unconfirmed"
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    try:
        data: Any = json.loads(raw)
    except (ValueError, TypeError):
        return False, "policy_context_mismatch"
    if not isinstance(data, dict):
        return False, "policy_context_mismatch"
    if data.get("engagement_id") != engagement:
        return False, "policy_context_mismatch"
    if not isinstance(policy_context, dict):
        return False, "policy_context_mismatch"
    if data.get("policy_version") != policy_context.get("policy_version"):
        return False, "policy_context_mismatch"
    if data.get("content_hash") != policy_context.get("content_hash"):
        return False, "policy_context_mismatch"
    if data.get("epoch") != epoch:
        return False, "policy_context_mismatch"
    return True, None
