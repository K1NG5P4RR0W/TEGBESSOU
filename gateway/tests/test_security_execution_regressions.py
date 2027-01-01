"""Régressions de sécurité des chemins d'exécution M1/M2 et PhaseRunner."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.agents.contracts import AgentResult, AgentResultStatus
from app.execution.agent_task_gate import AgentTaskGate
from app.execution.inmemory_adapter import InMemoryAdapter
from app.execution.module_registry import ModuleSpec
from app.execution.phase_runner import PhaseRunner, PhaseRunnerError
from app.modules.recon_m1_osint import OSINTModule
from app.modules.recon_m2_subdomains import SubdomainModule
from app.security.agent_permissions import (
    AgentPermissionError,
    AgentPermissions,
    EgressPermissionError,
    ScopePermissionError,
    inject_permissions_into_args,
)
from app.security.egress_lock import LockLease
from app.security.scope import ScopeRule


def _lease() -> LockLease:
    # DEC-013 : module réseau (m02) sous cycle déclaré => bail pré-acquis requis.
    return LockLease(
        engagement_id=ENGAGEMENT_ID,
        epoch=1,
        token=f"{ENGAGEMENT_ID}:1:test-lease",
        lease_ms=30_000,
    )

ENGAGEMENT_ID = uuid.uuid4()
SCOPE_RULES = [
    {"kind": "domain", "value": "example.com", "disposition": "in_scope"},
]


class SpyGate(AgentTaskGate):
    """Gate de test qui compte chaque appel et retourne des permissions contrôlées."""

    def __init__(
        self,
        *,
        error: Exception | None = None,
        egress_targets: Sequence[str] = ("example.com",),
        allow_task_tools: bool = True,
    ) -> None:
        self.error = error
        self.egress_targets = list(egress_targets)
        self.allow_task_tools = allow_task_tools
        self.authorize_calls = 0
        self.prepare_calls = 0
        self.tasks: list[Any] = []

    async def authorize(self, task: Any, **_: Any) -> AgentPermissions:
        self.authorize_calls += 1
        self.tasks.append(task)
        if self.error is not None:
            raise self.error
        tools: list[str] = []
        if self.allow_task_tools:
            raw_input = task.input or {}
            if isinstance(raw_input.get("tool"), str):
                tools.append(raw_input["tool"])
            if isinstance(raw_input.get("tools"), list):
                tools.extend(str(tool) for tool in raw_input["tools"])
        return AgentPermissions(
            egress_targets=self.egress_targets,
            allowed_tools=list(dict.fromkeys(tools)),
        )

    async def prepare_worker_args(
        self, task: Any, args_json: dict[str, Any]
    ) -> dict[str, Any]:
        self.prepare_calls += 1
        permissions = await self.authorize(task)
        return inject_permissions_into_args(args_json, permissions)

    async def load_scope_rules(self, engagement_id: uuid.UUID) -> list[ScopeRule]:
        assert engagement_id == ENGAGEMENT_ID
        return [ScopeRule(**rule) for rule in SCOPE_RULES]


def _module(kind: str, adapter: InMemoryAdapter, gate: Any) -> Any:
    if kind == "m1":
        return OSINTModule(adapter, agent_task_gate=gate)
    return SubdomainModule(adapter, agent_task_gate=gate)


def _config(kind: str, **overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "target": "example.com",
        "tools": ["whois"] if kind == "m1" else ["subfinder"],
    }
    base.update(overrides)
    return base


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["m1", "m2"])
@pytest.mark.parametrize(
    ("target", "rules"),
    [
        ("example.com", []),
        ("example.com", "example.com"),
        ("example.com", [{"kind": "domain", "value": "", "disposition": "in_scope"}]),
        (
            "example.com",
            [{"kind": "unknown", "value": "example.com", "disposition": "in_scope"}],
        ),
        (
            "example.com",
            [
                {"kind": "domain", "value": "example.com", "disposition": "in_scope"},
                {"kind": "domain", "value": "example.com", "disposition": "exclusion"},
            ],
        ),
        (
            "sub.example.com",
            [
                {"kind": "domain", "value": "example.com", "disposition": "in_scope"},
                {"kind": "domain", "value": "*.example.com", "disposition": "exclusion"},
            ],
        ),
    ],
)
async def test_modules_reject_absent_invalid_or_ambiguous_scope_before_gate(
    kind: str, target: str, rules: Sequence[Any]
) -> None:
    adapter = InMemoryAdapter()
    gate = SpyGate()
    module = _module(kind, adapter, gate)

    with pytest.raises(ValueError, match="hors scope"):
        await module.run(str(ENGAGEMENT_ID), rules, _config(kind, target=target))

    assert gate.authorize_calls == 0
    assert adapter._jobs == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["m1", "m2"])
@pytest.mark.parametrize("engagement_id", ["", "eng-1", "not-a-uuid"])
async def test_modules_reject_invalid_engagement_before_gate(
    kind: str, engagement_id: str
) -> None:
    adapter = InMemoryAdapter()
    gate = SpyGate()
    module = _module(kind, adapter, gate)

    with pytest.raises(ValueError, match="engagement_id invalide"):
        await module.run(engagement_id, SCOPE_RULES, _config(kind))

    assert gate.authorize_calls == 0
    assert adapter._jobs == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["m1", "m2"])
async def test_modules_require_gate_before_enqueue(kind: str) -> None:
    adapter = InMemoryAdapter()
    module = _module(kind, adapter, None)

    with pytest.raises(AgentPermissionError, match="AgentTaskGate requis"):
        await module.run(str(ENGAGEMENT_ID), SCOPE_RULES, _config(kind))

    assert adapter._jobs == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["m1", "m2"])
async def test_modules_propagate_gate_refusal_without_enqueue(kind: str) -> None:
    adapter = InMemoryAdapter()
    gate = SpyGate(error=ScopePermissionError("scope refusé"))
    module = _module(kind, adapter, gate)

    with pytest.raises(ScopePermissionError):
        await module.run(str(ENGAGEMENT_ID), SCOPE_RULES, _config(kind))

    assert gate.authorize_calls == 1
    assert adapter._jobs == {}


@pytest.mark.asyncio
async def test_m2_active_refused_before_any_passive_or_active_enqueue() -> None:
    adapter = InMemoryAdapter()
    gate = SpyGate(error=EgressPermissionError("egress refusé"))
    module = SubdomainModule(adapter, agent_task_gate=gate)

    with pytest.raises(AgentPermissionError, match="actives non autorisées"):
        await module.run(
            str(ENGAGEMENT_ID),
            SCOPE_RULES,
            _config("m2", passive_only=False),
        )

    assert gate.authorize_calls == 1
    assert adapter._jobs == {}


@pytest.mark.asyncio
async def test_m2_active_refused_when_tool_missing_from_permissions() -> None:
    adapter = InMemoryAdapter()
    gate = SpyGate(allow_task_tools=False)
    module = SubdomainModule(adapter, agent_task_gate=gate)

    with pytest.raises(AgentPermissionError, match="actives non autorisées"):
        await module.run(
            str(ENGAGEMENT_ID),
            SCOPE_RULES,
            _config("m2", passive_only=False),
        )

    assert gate.authorize_calls == 1
    assert adapter._jobs == {}


def _module_spec() -> ModuleSpec:
    return ModuleSpec(
        id="recon.m02_subdomains",
        agent="recon",
        title="Sous-domaines",
        ordering=20,
        version="2026.08",
        status="active",
        enabled_by_default=True,
        config_json={"tools": ["subfinder"], "depends_on": []},
    )


@pytest.mark.asyncio
async def test_phase_runner_legacy_path_requires_explicit_opt_in() -> None:
    adapter = MagicMock()
    adapter.enqueue = AsyncMock()
    runner = PhaseRunner(MagicMock(), adapter, MagicMock())

    with pytest.raises(PhaseRunnerError, match="legacy JobSpec désactivé"):
        await runner._execute_module(
            engagement_id=ENGAGEMENT_ID,
            phase_name="recon",
            module=_module_spec(),
            workflow_execution_id=uuid.uuid4(),
        )

    adapter.enqueue.assert_not_called()


@pytest.mark.asyncio
async def test_phase_runner_gate_refusal_prevents_enqueue() -> None:
    adapter = MagicMock()
    adapter.enqueue_agent_task = AsyncMock()
    adapter.store_agent_context = AsyncMock()
    gate = SpyGate(error=ScopePermissionError("scope refusé"))
    # S5/R1 : mécanique d'autorisation simulée sur module réseau — cycle
    # explicitement déclaré pour ce runner de test.
    runner = PhaseRunner(
        MagicMock(),
        adapter,
        MagicMock(),
        agent_task_gate=gate,
        egress_policy_cycle_available=True,
        egress_lease=_lease(),
    )

    with pytest.raises(ScopePermissionError):
        await runner._execute_module_as_agent_task(
            engagement_id=ENGAGEMENT_ID,
            phase_name="recon",
            agent_id="recon",
            agent_spec=None,
            module=_module_spec(),
            workflow_execution_id=uuid.uuid4(),
        )

    assert gate.prepare_calls == 1
    assert gate.authorize_calls == 1
    adapter.enqueue_agent_task.assert_not_called()


@pytest.mark.asyncio
async def test_phase_runner_authorizes_once_before_single_enqueue() -> None:
    adapter = MagicMock()

    async def _enqueue(task: Any) -> uuid.UUID:
        return task.id

    async def _result(task_id: uuid.UUID, **_kwargs: Any) -> AgentResult:
        return AgentResult(
            task_id=task_id,
            agent_id="recon",
            engagement_id=ENGAGEMENT_ID,
            status=AgentResultStatus.DONE,
        )

    adapter.enqueue_agent_task = AsyncMock(side_effect=_enqueue)
    adapter.get_agent_result = AsyncMock(side_effect=_result)
    adapter.store_agent_context = AsyncMock()
    gate = SpyGate()
    # S5/R1 : mécanique d'autorisation simulée sur module réseau — cycle
    # explicitement déclaré pour ce runner de test.
    runner = PhaseRunner(
        MagicMock(),
        adapter,
        MagicMock(),
        agent_task_gate=gate,
        egress_policy_cycle_available=True,
        egress_lease=_lease(),
    )

    await runner._execute_module_as_agent_task(
        engagement_id=ENGAGEMENT_ID,
        phase_name="recon",
        agent_id="recon",
        agent_spec=None,
        module=_module_spec(),
        workflow_execution_id=uuid.uuid4(),
    )

    assert gate.prepare_calls == 1
    assert gate.authorize_calls == 1
    adapter.enqueue_agent_task.assert_awaited_once()
    task = adapter.enqueue_agent_task.await_args.args[0]
    assert task.input["target"] == "example.com"
    assert task.input["targets"] == ["example.com"]
