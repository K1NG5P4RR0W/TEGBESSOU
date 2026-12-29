"""Tests des permissions agent DEC-008 (P1b.12)."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.contracts import AgentTask
from app.agents.schemas import AgentSpecYAML
from app.execution.agent_registry import AgentSpec
from app.models.tables import AuditLog
from app.security.agent_permissions import (
    AgentDisabledError,
    AgentIdentityError,
    AgentPermissionError,
    AgentPermissions,
    EgressPermissionError,
    KillSwitchActiveError,
    LLMPermissionError,
    ScopePermissionError,
    ToolPermissionError,
    authorize_agent_task,
    authorize_agent_task_with_audit,
    inject_permissions_into_args,
    read_global_kill_switch,
    resolve_agent_permissions,
)
from app.security.audit import verify_chain
from app.security.scope import ScopeRule


def _rules() -> list[ScopeRule]:
    return [
        ScopeRule(kind="domain", value="*.target.test", disposition="in_scope"),
        ScopeRule(kind="domain", value="admin.target.test", disposition="exclusion"),
    ]


def _task(engagement_id: uuid.UUID, **overrides: Any) -> AgentTask:
    values: dict[str, Any] = {
        "engagement_id": engagement_id,
        "agent_id": "recon",
        "phase": "recon",
        "module_id": "recon.m02_subdomains",
        "context_ref": f"agentctx:{engagement_id}:recon:adhoc",
        "input": {"target": "api.target.test", "tool": "subfinder"},
    }
    values.update(overrides)
    return AgentTask(**values)


def _spec(**overrides: Any) -> AgentSpec:
    values: dict[str, Any] = {
        "id": "recon",
        "version": "1.0.0",
        "agent_type": "recon",
        "title": "RECON",
        "description": None,
        "prompt_system": "prompt",
        "modules": ["recon.m02_subdomains"],
        "tools_mcp": ["subfinder"],
        "permissions": {
            "scope": "read",
            "egress": "allowlist_osint",
            "db": "read_engagement",
            "fs": "none",
            "tools_mcp": ["subfinder"],
            "llm_budget_usd": 5.0,
        },
        "depends_on": [],
        "provenance": "native",
        "llm_config": {},
        "config_schema": {},
        "status": "active",
        "is_native": True,
    }
    values.update(overrides)
    return AgentSpec(**values)


def test_agent_permissions_defaults_and_fail_closed_invariants() -> None:
    permissions = AgentPermissions()
    assert permissions.scope_read is True
    assert permissions.scope_write is False
    assert permissions.egress_deny_by_default is True
    assert permissions.allowed_tools == []
    assert permissions.llm_provider_allowlist == ["anthropic", "openai", "ollama"]

    with pytest.raises(ValidationError):
        AgentPermissions(egress_deny_by_default=False)
    with pytest.raises(ValidationError):
        AgentPermissions(scope_read=False, scope_write=True)
    with pytest.raises(ValidationError):
        AgentPermissions(llm_budget_usd=-1)
    with pytest.raises(ValidationError):
        AgentPermissions(allowed_tools=["subfinder", "subfinder"])


def test_resolve_legacy_declarative_permissions() -> None:
    permissions = resolve_agent_permissions(
        {
            "scope": "read",
            "egress": "allowlist_osint",
            "db": "read_engagement",
            "fs": "none",
            "tools_mcp": ["subfinder"],
            "llm_budget_usd": 5.0,
        },
        scope_rules=_rules(),
        approved_osint_sources=["crt.sh", "shodan"],
        tools_mcp=["subfinder"],
    )
    assert permissions.scope_read is True
    assert permissions.scope_write is False
    assert permissions.egress_targets == ["*.target.test"]
    assert permissions.egress_osint_sources == ["crt.sh", "shodan"]
    assert permissions.egress_deny_by_default is True
    assert permissions.db_read_engagement is True
    assert permissions.db_read_knowledge is False
    assert permissions.fs_read_vault is False
    assert permissions.allowed_tools == ["subfinder"]


def test_resolve_exact_permissions_intersects_scope_and_osint() -> None:
    declared = {
        "scope_read": True,
        "scope_write": False,
        "egress_targets": [],
        "egress_osint_sources": ["crt.sh"],
        "egress_deny_by_default": True,
        "db_read_engagement": True,
        "db_write_engagement": False,
        "db_read_knowledge": False,
        "db_write_knowledge": False,
        "fs_read_vault": True,
        "fs_write_vault": False,
        "allowed_tools": ["subfinder"],
        "llm_budget_usd": 15.0,
        "llm_provider_allowlist": ["anthropic"],
    }
    permissions = resolve_agent_permissions(
        declared,
        scope_rules=_rules(),
        approved_osint_sources=["crt.sh"],
        tools_mcp=["subfinder", "httpx"],
        llm_config={"budget_cap_usd": 10.0},
    )
    assert permissions.egress_targets == ["*.target.test"]
    assert permissions.egress_osint_sources == ["crt.sh"]
    assert permissions.allowed_tools == ["subfinder"]
    assert permissions.llm_provider_allowlist == ["anthropic"]
    assert permissions.llm_budget_usd == 10.0


def test_resolve_rejects_unapproved_source_external_write_and_bad_target() -> None:
    with pytest.raises(EgressPermissionError):
        resolve_agent_permissions(
            {"scope_read": True, "egress_osint_sources": ["evil.example"]},
            scope_rules=_rules(),
            approved_osint_sources=["crt.sh"],
        )
    with pytest.raises(ScopePermissionError):
        resolve_agent_permissions(
            {"scope": "write", "egress": "allowlist_scan"},
            scope_rules=_rules(),
            provenance="external",
        )
    with pytest.raises(EgressPermissionError):
        resolve_agent_permissions(
            {
                "scope_read": True,
                "egress_targets": ["admin.target.test"],
            },
            scope_rules=_rules(),
        )
    with pytest.raises(LLMPermissionError):
        resolve_agent_permissions(
            {
                "scope_read": True,
                "egress_targets": [],
                "llm_provider_allowlist": ["anthropic"],
            },
            scope_rules=_rules(),
            llm_config={"allowed_providers": ["ollama"]},
        )


def test_authorize_agent_task_success_and_worker_injection() -> None:
    engagement_id = uuid.uuid4()
    task = _task(engagement_id)
    permissions = authorize_agent_task(
        task,
        _spec(),
        scope_rules=_rules(),
        approved_osint_sources=["crt.sh"],
        expected_engagement_id=engagement_id,
    )
    assert permissions.egress_osint_sources == ["crt.sh"]
    context = permissions.context_permissions()
    assert context["llm_provider_allowlist"] == ["anthropic", "openai", "ollama"]
    assert "llm_gateway_allowlist" not in context

    original = {"args": ["subfinder"], "permissions": {"allowed_tools": ["evil"]}}
    merged = inject_permissions_into_args(original, permissions)
    assert merged["permissions"]["allowed_tools"] == ["subfinder"]
    assert merged["permissions"]["llm_budget_usd"] == 5.0
    assert original["permissions"] == {"allowed_tools": ["evil"]}


def test_authorize_agent_task_denies_kill_switch_disabled_identity_tools_targets() -> None:
    engagement_id = uuid.uuid4()
    task = _task(engagement_id)
    with pytest.raises(KillSwitchActiveError):
        authorize_agent_task(
            task, _spec(), scope_rules=_rules(), kill_switch=True
        )
    with pytest.raises(AgentDisabledError):
        authorize_agent_task(
            task, _spec(status="disabled"), scope_rules=_rules()
        )
    with pytest.raises(AgentIdentityError):
        authorize_agent_task(
            task, _spec(id="scan"), scope_rules=_rules()
        )
    with pytest.raises(ToolPermissionError):
        authorize_agent_task(
            _task(engagement_id, input={"target": "api.target.test", "tool": "nuclei"}),
            _spec(),
            scope_rules=_rules(),
        )
    with pytest.raises(EgressPermissionError):
        authorize_agent_task(
            _task(engagement_id, input={"target": "api.target.test", "tool": "subfinder"}),
            _spec(
                permissions={
                    "scope": "read",
                    "egress": "allowlist_osint",
                    "tools_mcp": ["subfinder"],
                    "egress_targets": ["other.target.test"],
                    "llm_budget_usd": 5.0,
                }
            ),
            scope_rules=_rules(),
        )
    with pytest.raises(ScopePermissionError):
        authorize_agent_task(
            _task(
                engagement_id,
                input={"target": "admin.target.test", "tool": "subfinder"},
            ),
            _spec(),
            scope_rules=_rules(),
        )


def test_authorize_agent_task_rejects_scope_profile_none_for_target() -> None:
    engagement_id = uuid.uuid4()
    spec = _spec(
        permissions={
            "scope": "read",
            "egress": "none",
            "tools_mcp": ["subfinder"],
            "llm_budget_usd": 5.0,
        }
    )
    with pytest.raises(EgressPermissionError):
        authorize_agent_task(_task(engagement_id), spec, scope_rules=_rules())


async def test_audit_agent_task_authorization_is_chained(session: AsyncSession) -> None:
    engagement_id = uuid.uuid4()
    task = _task(engagement_id)
    with pytest.raises(ToolPermissionError):
        await authorize_agent_task_with_audit(
            session,
            _task(engagement_id, input={"target": "api.target.test", "tool": "nuclei"}),
            _spec(),
            scope_rules=_rules(),
        )
    permissions = await authorize_agent_task_with_audit(
        session,
        task,
        _spec(),
        scope_rules=_rules(),
        approved_osint_sources=["crt.sh"],
    )
    assert permissions.allowed_tools == ["subfinder"]
    await session.commit()
    rows = (await session.scalars(select(AuditLog).order_by(AuditLog.id))).all()
    assert [row.action for row in rows] == ["agent:recon", "agent:recon"]
    assert rows[0].params_json is not None
    assert rows[0].params_json["outcome"] == "denied"
    assert rows[0].params_json["code"] == "tool_denied"
    assert rows[1].params_json is not None
    assert rows[1].params_json["outcome"] == "granted"
    assert await verify_chain(session) is True


async def test_global_kill_switch_fail_closed() -> None:
    class Redis:
        async def get(self, key: str) -> bytes:
            return b"1"

    class BrokenRedis:
        async def get(self, key: str) -> bytes:
            raise RuntimeError("redis down")

    class IdleRedis:
        async def get(self, key: str) -> None:
            return None

    assert await read_global_kill_switch(Redis()) is True
    assert await read_global_kill_switch(BrokenRedis()) is True
    assert await read_global_kill_switch(IdleRedis()) is False


def test_agent_spec_yaml_accepts_exact_dec008_permissions() -> None:
    spec = AgentSpecYAML(
        id="custom",
        version="1.0.0",
        agent_type="recon",
        title="Custom",
        prompt_system="prompt",
        tools_mcp=["subfinder"],
        permissions={
            "scope_read": True,
            "scope_write": False,
            "egress_targets": [],
            "egress_osint_sources": ["crt.sh"],
            "egress_deny_by_default": True,
            "db_read_engagement": True,
            "db_write_engagement": False,
            "db_read_knowledge": False,
            "db_write_knowledge": False,
            "fs_read_vault": False,
            "fs_write_vault": False,
            "allowed_tools": ["subfinder"],
            "llm_budget_usd": 15.0,
            "llm_provider_allowlist": ["anthropic", "openai", "ollama"],
        },
    )
    permissions = resolve_agent_permissions(
        spec.permissions,
        scope_rules=_rules(),
        approved_osint_sources=["crt.sh"],
        tools_mcp=spec.tools_mcp,
    )
    assert permissions.allowed_tools == ["subfinder"]
    assert permissions.egress_targets == ["*.target.test"]
    assert permissions.llm_budget_usd == 15.0
    assert permissions.db_read_knowledge is False


def test_agent_permissions_reject_unknown_permission_key() -> None:
    with pytest.raises(ValidationError):
        AgentPermissions(unknown=True)
    with pytest.raises(AgentPermissionError):
        resolve_agent_permissions(
            {"scope": "admin", "egress": "none"},
            scope_rules=_rules(),
        )


async def _engagement_scope(session: AsyncSession) -> uuid.UUID:
    from app.models.tables import Engagement, ScopeEntry, User

    owner = User(
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        password_hash="x",
        totp_secret=b"\x00",
        role="lead",
    )
    session.add(owner)
    await session.flush()
    engagement = Engagement(
        name="P1b12",
        mode="pentest",
        schema_name=f"eng_{uuid.uuid4().hex[:8]}",
        owner_id=owner.id,
    )
    session.add(engagement)
    await session.flush()
    session.add_all(
        [
            ScopeEntry(
                engagement_id=engagement.id,
                kind="domain",
                value="*.target.test",
                disposition="in_scope",
            ),
            ScopeEntry(
                engagement_id=engagement.id,
                kind="domain",
                value="admin.target.test",
                disposition="exclusion",
            ),
        ]
    )
    await session.commit()
    return engagement.id


async def test_agent_task_gate_loads_scope_audits_and_injects(session: AsyncSession) -> None:
    from app.execution.agent_task_gate import AgentTaskGate

    engagement_id = await _engagement_scope(session)

    class Registry:
        async def get(self, agent_id: str, version: str | None = None) -> AgentSpec:
            assert agent_id == "recon"
            assert version is None
            return _spec()

    gate = AgentTaskGate(session, Registry(), approved_osint_sources=["crt.sh"])
    rules = await gate.load_scope_rules(engagement_id)
    assert [rule.value for rule in rules] == ["*.target.test", "admin.target.test"]

    task = _task(engagement_id)
    merged = await gate.prepare_worker_args(task, {"args": ["subfinder"]})
    assert merged["permissions"]["allowed_tools"] == ["subfinder"]
    assert merged["permissions"]["egress_targets"] == ["*.target.test"]
    await session.commit()
    rows = (await session.scalars(select(AuditLog).order_by(AuditLog.id))).all()
    assert [row.action for row in rows] == ["agent:recon"]
    assert await verify_chain(session) is True


async def test_agent_task_gate_denies_out_of_scope_and_audits(session: AsyncSession) -> None:
    from app.execution.agent_task_gate import AgentTaskGate

    engagement_id = await _engagement_scope(session)

    class Registry:
        async def get(self, agent_id: str, version: str | None = None) -> AgentSpec:
            return _spec()

    gate = AgentTaskGate(session, Registry())
    task = _task(engagement_id, input={"target": "evil.test", "tool": "subfinder"})
    with pytest.raises(EgressPermissionError):
        await gate.authorize(task)
    await session.commit()
    rows = (await session.scalars(select(AuditLog).order_by(AuditLog.id))).all()
    assert rows[0].action == "agent:recon"
    assert rows[0].params_json is not None
    assert rows[0].params_json["outcome"] == "denied"
    assert await verify_chain(session) is True
