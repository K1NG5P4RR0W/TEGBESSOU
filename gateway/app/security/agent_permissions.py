"""Permissions effectives des agents (P1b.12, DEC-008).

Le Gateway est l'unique autorité de décision. Les permissions déclarées dans
`AgentSpec.permissions` sont normalisées, bornées par le scope de l'engagement,
puis validées au démarrage d'une `AgentTask`. La configuration effective est
injectée dans `args_json` ; le worker n'a aucune logique de permission.
"""

from __future__ import annotations

import copy
import json
import math
import uuid
from collections.abc import Mapping, Sequence
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from app.security.audit import append_audit
from app.security.scope import ScopeRule, classify, evaluate, extract_host

_DEFAULT_PROVIDERS = ("anthropic", "openai", "ollama")
_EXACT_KEYS = (
    "scope_read",
    "scope_write",
    "egress_targets",
    "egress_osint_sources",
    "egress_deny_by_default",
    "db_read_engagement",
    "db_write_engagement",
    "db_read_knowledge",
    "db_write_knowledge",
    "fs_read_vault",
    "fs_write_vault",
    "allowed_tools",
    "llm_budget_usd",
    "llm_provider_allowlist",
    "llm_gateway_allowlist",
)
_EXACT_STRUCTURAL_KEYS = tuple(
    key
    for key in _EXACT_KEYS
    if key not in ("llm_budget_usd", "llm_provider_allowlist")
)
_TARGET_KEYS = ("target", "targets", "url", "urls", "host", "hosts", "domain", "domains")
_TOOL_KEYS = ("tool", "tools")
GLOBAL_KILL_SWITCH_KEY = "system:kill_switch"


class AgentPermissionError(Exception):
    """Refus de permission agent fail-closed."""

    code = "agent_permission_denied"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        self.code = code or self.code
        super().__init__(message)


class KillSwitchActiveError(AgentPermissionError):
    code = "kill_switch_active"


class AgentDisabledError(AgentPermissionError):
    code = "agent_disabled"


class AgentIdentityError(AgentPermissionError):
    code = "agent_identity_mismatch"


class ScopePermissionError(AgentPermissionError):
    code = "scope_denied"


class EgressPermissionError(AgentPermissionError):
    code = "egress_denied"


class ToolPermissionError(AgentPermissionError):
    code = "tool_denied"


class LLMPermissionError(AgentPermissionError):
    code = "llm_denied"


def _clean_unique(values: Sequence[str], *, lower: bool) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in values:
        if not isinstance(raw, str):
            raise ValueError("les éléments doivent être des chaînes")
        value = raw.strip()
        if not value:
            raise ValueError("les éléments ne peuvent pas être vides")
        if lower:
            value = value.lower()
        if value not in seen:
            seen.add(value)
            cleaned.append(value)
    return cleaned


class AgentPermissions(BaseModel):
    """Modèle effectif DEC-008 (scope, egress, DB, FS, outils, LLM)."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    scope_read: bool = True
    scope_write: bool = False

    egress_targets: list[str] = Field(default_factory=list)
    egress_osint_sources: list[str] = Field(default_factory=list)
    egress_deny_by_default: bool = True

    db_read_engagement: bool = True
    db_write_engagement: bool = False
    db_read_knowledge: bool = True
    db_write_knowledge: bool = False

    fs_read_vault: bool = False
    fs_write_vault: bool = False

    allowed_tools: list[str] = Field(default_factory=list)

    llm_budget_usd: float = Field(default=10.0, ge=0.0)
    llm_provider_allowlist: list[str] = Field(
        default_factory=lambda: list(_DEFAULT_PROVIDERS)
    )
    llm_gateway_allowlist: list[str] = Field(default_factory=list)

    @field_validator("egress_targets", "egress_osint_sources", "allowed_tools")
    @classmethod
    def _validate_text_list(cls, value: list[str]) -> list[str]:
        cleaned = _clean_unique(value, lower=False)
        if len(cleaned) != len(value):
            raise ValueError("les éléments doivent être uniques")
        return cleaned

    @field_validator("llm_provider_allowlist", "llm_gateway_allowlist")
    @classmethod
    def _validate_lower_list(cls, value: list[str]) -> list[str]:
        cleaned = _clean_unique(value, lower=True)
        if len(cleaned) != len(value):
            raise ValueError("les éléments doivent être uniques")
        return cleaned

    @field_validator("llm_budget_usd")
    @classmethod
    def _validate_budget(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("llm_budget_usd doit être fini")
        return value

    @model_validator(mode="after")
    def _validate_invariants(self) -> AgentPermissions:
        if self.scope_write and not self.scope_read:
            raise ValueError("scope_write exige scope_read")
        if not self.egress_deny_by_default:
            raise ValueError("egress_deny_by_default doit rester vrai (fail-closed)")
        return self

    def context_permissions(self) -> dict[str, Any]:
        """Permissions à placer dans `AgentContext.permissions` (P1b.11)."""
        data = self.model_dump()
        if not self.llm_gateway_allowlist:
            data.pop("llm_gateway_allowlist", None)
        return data

    def worker_permissions(self) -> dict[str, Any]:
        """Configuration effective injectée dans `args_json` pour le worker."""
        return self.context_permissions()


def _mapping(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return dict(value)
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        return dict(dump())
    raise AgentPermissionError("format de permissions invalide")


def _has_exact_permissions(declared: Mapping[str, Any]) -> bool:
    return any(declared.get(key) is not None for key in _EXACT_STRUCTURAL_KEYS)


def _normalize_source(value: str) -> str:
    raw = value.strip().lower()
    if "://" in raw:
        return extract_host(raw)
    return raw.split("/", 1)[0]


def _target_in_list(target: str, allowed: Sequence[str]) -> bool:
    if not allowed:
        return False
    rules: list[ScopeRule] = []
    for value in allowed:
        host = extract_host(value) if "://" in value or "/" in value else value.strip().lower()
        if not host:
            continue
        if "/" in host and host.count(":") == 1:
            host = host.split(":", 1)[0]
        kind = classify(host, None)
        rules.append(ScopeRule(kind=kind, value=host, disposition="in_scope"))
    return evaluate(target, rules).allowed


def _parse_db(declared: Mapping[str, Any]) -> dict[str, bool]:
    result = {
        "db_read_engagement": False,
        "db_write_engagement": False,
        "db_read_knowledge": False,
        "db_write_knowledge": False,
    }
    raw = declared.get("db", "none")
    if raw is None:
        return result
    entries = [entry.strip().lower() for entry in str(raw).split(",") if entry.strip()]
    for entry in entries:
        if entry in ("none", "read", "write"):
            if entry == "none":
                continue
            if entry == "read":
                result["db_read_engagement"] = True
                result["db_read_knowledge"] = True
            if entry == "write":
                result["db_write_engagement"] = True
                result["db_write_knowledge"] = True
        elif entry == "read_engagement":
            result["db_read_engagement"] = True
        elif entry == "read_knowledge":
            result["db_read_knowledge"] = True
        elif entry == "write_engagement":
            result["db_read_engagement"] = True
            result["db_write_engagement"] = True
        elif entry == "write_knowledge":
            result["db_read_knowledge"] = True
            result["db_write_knowledge"] = True
        else:
            raise AgentPermissionError(f"permission DB inconnue: {raw!r}")
    return result


def _parse_fs(declared: Mapping[str, Any]) -> tuple[bool, bool]:
    raw = str(declared.get("fs", "none")).strip().lower()
    if raw in ("none", "read_vault", "write_vault"):
        return raw != "none", raw == "write_vault"
    raise AgentPermissionError(f"permission FS inconnue: {raw!r}")


def _intersect(values: Sequence[str], declared: Any, *, lower: bool = False) -> list[str]:
    if declared is None:
        return _clean_unique(values, lower=lower)
    declared_list = _clean_unique([str(v) for v in declared], lower=lower)
    if not declared_list:
        return []
    allowed = set(_clean_unique(values, lower=lower))
    return [value for value in declared_list if value in allowed]


def resolve_agent_permissions(
    declared: Any,
    *,
    scope_rules: Sequence[ScopeRule],
    approved_osint_sources: Sequence[str] = (),
    provenance: str = "native",
    llm_config: Any = None,
    tools_mcp: Sequence[str] | None = None,
) -> AgentPermissions:
    """Résout les permissions déclaratives en permissions effectives bornées."""
    raw = _mapping(declared)
    llm = _mapping(llm_config)
    exact = _has_exact_permissions(raw)
    inherit_scope_targets = False

    if exact:
        values = {key: raw[key] for key in _EXACT_KEYS if raw.get(key) is not None}
        try:
            permissions = AgentPermissions.model_validate(values)
        except ValidationError as exc:
            raise AgentPermissionError(f"permissions agent invalides: {exc}") from exc
        inherit_scope_targets = permissions.scope_read and not permissions.egress_targets
        providers_declared = raw.get("llm_provider_allowlist")
        gateways_declared = raw.get("llm_gateway_allowlist")
        budget_declared = raw.get("llm_budget_usd")
        osint_requested = list(permissions.egress_osint_sources)
    else:
        scope = str(raw.get("scope", "read")).strip().lower()
        if scope not in ("none", "read", "write"):
            raise AgentPermissionError(f"scope déclaré inconnu: {scope!r}")
        profile = str(raw.get("egress", "none")).strip().lower()
        profiles = {
            "none",
            "allowlist_osint",
            "allowlist_scan",
            "allowlist_exploit",
            "allowlist_intel",
        }
        if profile not in profiles:
            raise AgentPermissionError(f"profil egress inconnu: {profile!r}")
        db = _parse_db(raw)
        fs_read, fs_write = _parse_fs(raw)
        tools = raw.get("allowed_tools", raw.get("tools_mcp", [])) or []
        providers_declared = raw.get(
            "llm_provider_allowlist",
            raw.get("allowed_providers", llm.get("allowed_providers")),
        )
        gateways_declared = raw.get(
            "llm_gateway_allowlist",
            raw.get("allowed_gateways", llm.get("allowed_gateways")),
        )
        budget_declared = raw.get("llm_budget_usd")
        if budget_declared is None:
            budget_declared = llm.get("budget_cap_usd")
        if budget_declared is None:
            budget_declared = 10.0
        explicit_targets = raw.get("egress_targets") or []
        explicit_osint = raw.get("egress_osint_sources")
        if explicit_osint is None and profile == "allowlist_osint":
            osint_requested = list(approved_osint_sources)
        else:
            osint_requested = list(explicit_osint or [])
        inherit_scope_targets = (
            profile != "none" and scope != "none" and not explicit_targets
        )
        values = {
            "scope_read": scope != "none",
            "scope_write": scope == "write",
            "egress_targets": list(explicit_targets),
            "egress_osint_sources": osint_requested,
            "egress_deny_by_default": True,
            "db_read_engagement": db["db_read_engagement"],
            "db_write_engagement": db["db_write_engagement"],
            "db_read_knowledge": db["db_read_knowledge"],
            "db_write_knowledge": db["db_write_knowledge"],
            "fs_read_vault": fs_read,
            "fs_write_vault": fs_write,
            "allowed_tools": list(tools),
            "llm_budget_usd": budget_declared,
            "llm_provider_allowlist": list(providers_declared or _DEFAULT_PROVIDERS),
            "llm_gateway_allowlist": list(gateways_declared or []),
        }
        try:
            permissions = AgentPermissions.model_validate(values)
        except ValidationError as exc:
            raise AgentPermissionError(f"permissions agent invalides: {exc}") from exc

    if permissions.scope_write and not permissions.scope_read:
        raise AgentPermissionError("scope_write exige scope_read")

    if provenance != "native":
        if permissions.scope_write:
            raise ScopePermissionError("un agent externe n'a jamais le droit scope_write")
        if (
            permissions.db_write_engagement
            or permissions.db_write_knowledge
            or permissions.fs_write_vault
        ):
            raise AgentPermissionError(
                "un agent externe ne peut pas écrire DB/FS directement via le worker"
            )

    in_scope_values = [rule.value for rule in scope_rules if rule.disposition == "in_scope"]
    if permissions.scope_read and inherit_scope_targets:
        effective_targets = _clean_unique(in_scope_values, lower=False)
    elif permissions.egress_targets:
        effective_targets = list(permissions.egress_targets)
    else:
        effective_targets = []

    if not permissions.scope_read:
        effective_targets = []

    for target in effective_targets:
        decision = evaluate(target, scope_rules)
        if not decision.allowed:
            raise EgressPermissionError(
                f"cible egress hors du scope engagement: {target!r} ({decision.reason})"
            )

    approved = _clean_unique(
        [_normalize_source(source) for source in approved_osint_sources], lower=True
    )
    approved_map = {item: item for item in approved}
    effective_osint: list[str] = []
    for source in osint_requested:
        normalized = _normalize_source(source)
        if normalized not in approved_map:
            raise EgressPermissionError(
                f"source OSINT non approuvée pour cet engagement: {source!r}"
            )
        if normalized not in effective_osint:
            effective_osint.append(normalized)

    allowed_tools = list(permissions.allowed_tools)
    if tools_mcp is not None:
        declared_tools = set(allowed_tools)
        spec_tools = _clean_unique(list(tools_mcp), lower=False)
        if declared_tools:
            allowed_tools = [tool for tool in spec_tools if tool in declared_tools]
        else:
            allowed_tools = []

    providers = list(permissions.llm_provider_allowlist)
    llm_providers = llm.get("allowed_providers")
    if llm_providers:
        providers = _intersect(providers, llm_providers, lower=True)
    if not providers:
        raise LLMPermissionError("aucun provider LLM autorisé après intersection")

    gateways = list(permissions.llm_gateway_allowlist)
    llm_gateways = llm.get("allowed_gateways")
    if llm_gateways:
        gateways = _intersect(gateways, llm_gateways, lower=True) if gateways else _clean_unique(
            [str(v) for v in llm_gateways], lower=True
        )

    budget = permissions.llm_budget_usd
    cap = llm.get("budget_cap_usd")
    if isinstance(cap, (int, float)) and not isinstance(cap, bool) and cap >= 0:
        if not exact and "llm_budget_usd" not in raw:
            budget = min(budget, float(cap))
        else:
            budget = min(budget, float(cap))

    result = {
        **permissions.model_dump(),
        "egress_targets": effective_targets,
        "egress_osint_sources": effective_osint,
        "allowed_tools": allowed_tools,
        "llm_provider_allowlist": providers,
        "llm_gateway_allowlist": gateways,
        "llm_budget_usd": budget,
        "egress_deny_by_default": True,
    }
    try:
        return AgentPermissions.model_validate(result)
    except ValidationError as exc:
        raise AgentPermissionError(f"permissions effectives invalides: {exc}") from exc


def _extract_values(source: Any, keys: Sequence[str]) -> list[str]:
    found: list[str] = []

    def visit(value: Any, key: str | None = None) -> None:
        if isinstance(value, Mapping):
            for child_key, child in value.items():
                visit(child, str(child_key))
        elif isinstance(value, (list, tuple)):
            if key in keys:
                for item in value:
                    visit(item, key)
            else:
                for item in value:
                    visit(item, None)
        elif isinstance(value, str) and key in keys:
            if value.strip():
                found.append(value.strip())

    visit(source)
    return _clean_unique(found, lower=False)


def _extract_targets(task: Any) -> list[str]:
    return _extract_values(
        {
            "input": getattr(task, "input", {}),
            "metadata": getattr(task, "metadata", {}),
        },
        _TARGET_KEYS,
    )


def _extract_tools(task: Any) -> list[str]:
    return _extract_values(
        {
            "input": getattr(task, "input", {}),
            "metadata": getattr(task, "metadata", {}),
        },
        _TOOL_KEYS,
    )


def authorize_agent_task(
    task: Any,
    agent_spec: Any,
    *,
    scope_rules: Sequence[ScopeRule],
    approved_osint_sources: Sequence[str] = (),
    kill_switch: bool = False,
    expected_engagement_id: uuid.UUID | None = None,
) -> AgentPermissions:
    """Valide les permissions agent au démarrage d'une AgentTask."""
    if kill_switch:
        raise KillSwitchActiveError("kill switch global actif : démarrage agent refusé")

    if not scope_rules or not any(rule.disposition == "in_scope" for rule in scope_rules):
        raise ScopePermissionError("scope de l'engagement absent ou sans règle in_scope")

    spec_data = _mapping(agent_spec) if isinstance(agent_spec, Mapping) else {}
    spec_id = spec_data.get("id", getattr(agent_spec, "id", None))
    if spec_id != getattr(task, "agent_id", None):
        raise AgentIdentityError(
            f"agent_spec {spec_id!r} incompatible avec la tâche {getattr(task, 'agent_id', None)!r}"
        )

    status = spec_data.get("status", getattr(agent_spec, "status", "active"))
    if status != "active":
        raise AgentDisabledError(f"agent {spec_id!r} non actif: {status!r}")

    task_engagement = getattr(task, "engagement_id", None)
    if expected_engagement_id is not None and task_engagement != expected_engagement_id:
        raise ScopePermissionError("engagement de la tâche non conforme au scope fourni")
    if getattr(task, "correlation_id", None) is not None and task_engagement is None:
        raise ScopePermissionError("AgentTask sans engagement_id")

    declared = spec_data.get("permissions", getattr(agent_spec, "permissions", {}))
    llm_config = spec_data.get("llm_config", getattr(agent_spec, "llm_config", {}))
    provenance = spec_data.get("provenance", getattr(agent_spec, "provenance", "native"))
    tools_mcp = spec_data.get("tools_mcp", getattr(agent_spec, "tools_mcp", []))

    permissions = resolve_agent_permissions(
        declared,
        scope_rules=scope_rules,
        approved_osint_sources=approved_osint_sources,
        provenance=str(provenance),
        llm_config=llm_config,
        tools_mcp=tools_mcp,
    )

    targets = _extract_targets(task)
    if not targets:
        raise ScopePermissionError("AgentTask sans cible vérifiable dans le scope")
    for target in targets:
        if not permissions.scope_read:
            raise ScopePermissionError(f"lecture du scope refusée pour la cible {target!r}")
        if not permissions.egress_targets:
            raise EgressPermissionError(f"egress refusé pour la cible {target!r}")
        if not _target_in_list(target, permissions.egress_targets):
            raise EgressPermissionError(
                f"cible {target!r} hors de l'allowlist egress de l'agent"
            )
        decision = evaluate(target, scope_rules)
        if not decision.allowed:
            raise ScopePermissionError(f"cible {target!r} hors scope: {decision.reason}")

    requested_tools = _extract_tools(task)
    for tool in requested_tools:
        if tool not in permissions.allowed_tools:
            raise ToolPermissionError(f"outil MCP non autorisé pour cet agent: {tool!r}")

    return permissions


def target_allowed_by_permissions(target: str, permissions: AgentPermissions) -> bool:
    """Vérifie qu'une cible reste dans l'allowlist egress effective."""
    if not permissions.scope_read or not permissions.egress_targets:
        return False
    return _target_in_list(target, permissions.egress_targets)


def inject_permissions_into_args(
    args_json: Mapping[str, Any], permissions: AgentPermissions
) -> dict[str, Any]:
    """Injecte les permissions effectives dans `args_json` sans écrasement client."""
    if not isinstance(args_json, Mapping):
        raise AgentPermissionError("args_json doit être un objet")
    try:
        json.dumps(dict(args_json))
    except (TypeError, ValueError) as exc:
        raise AgentPermissionError(f"args_json non sérialisable: {exc}") from exc
    safe = copy.deepcopy(dict(args_json))
    safe["permissions"] = permissions.worker_permissions()
    return safe


async def read_global_kill_switch(redis: Any, *, key: str = GLOBAL_KILL_SWITCH_KEY) -> bool:
    """Lit le kill switch global ; fail-closed si Redis est indisponible."""
    try:
        value = await redis.get(key)
    except Exception:
        return True
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    return bool(value)


async def authorize_agent_task_with_audit(
    session: Any,
    task: Any,
    agent_spec: Any,
    *,
    scope_rules: Sequence[ScopeRule],
    approved_osint_sources: Sequence[str] = (),
    kill_switch: bool = False,
    expected_engagement_id: uuid.UUID | None = None,
) -> AgentPermissions:
    """Valide la tâche et écrit une entrée d'audit chaînée `agent:<id>`."""
    action = f"agent:{getattr(task, 'agent_id', 'unknown')}"
    targets = _extract_targets(task)
    target = targets[0] if targets else None
    base_params = {
        "agent_id": getattr(task, "agent_id", None),
        "task_id": str(getattr(task, "id", "")),
        "phase": getattr(task, "phase", None),
        "module_id": getattr(task, "module_id", None),
        "attempt": getattr(task, "attempt", None),
    }
    try:
        permissions = authorize_agent_task(
            task,
            agent_spec,
            scope_rules=scope_rules,
            approved_osint_sources=approved_osint_sources,
            kill_switch=kill_switch,
            expected_engagement_id=expected_engagement_id,
        )
    except AgentPermissionError as exc:
        await append_audit(
            session,
            action=action,
            engagement_id=getattr(task, "engagement_id", None),
            target=target,
            params={**base_params, "outcome": "denied", "code": exc.code},
        )
        await session.flush()
        raise

    summary = permissions.context_permissions()
    await append_audit(
        session,
        action=action,
        engagement_id=getattr(task, "engagement_id", None),
        target=target,
        params={
            **base_params,
            "outcome": "granted",
            "permissions": {
                "egress_targets": summary["egress_targets"],
                "egress_osint_sources": summary["egress_osint_sources"],
                "allowed_tools": summary["allowed_tools"],
                "llm_provider_allowlist": summary["llm_provider_allowlist"],
                "llm_budget_usd": summary["llm_budget_usd"],
            },
        },
    )
    await session.flush()
    return permissions
