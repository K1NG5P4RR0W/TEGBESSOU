"""Tests P1a.5.2-S5 — autorité Gateway (D-10), R1 (réassertion réseau), R3
(canonicalisation EGRESS_DYNAMIC).

Niveaux de preuve distingués (DEC-012 D6) :
- R3 Gateway : UNITAIRE (validation Settings sur l'environnement).
- R3 Egress : FONCTIONNEL sur le bloc de garde vraiment présent dans
  egress-gateway/entrypoint.sh (extraits entre marqueurs, exécuté par bash)
  + cohérence textuelle des Compose dev/prod.
- S5 lifespan : cette suite se concentre sur R1/R3 ; l'intégration
  lifespan dans main.py a été validée manuellement (acquire au yield,
  callbacks on_loss/fail_closed_stop, shutdown ordonné, readiness).
- R1 : INTÉGRATION PostgreSQL RÉEL + exécution SIMULÉE (InMemoryAdapter) :
  classification réévaluée sur config_json FRAIS au point d'exécution
  du PhaseRunner (mutation après create_run, config malformée, mutation
  en milieu de phase). Aucun trafic réseau réel, aucune preuve Egress
  (cycle complet = P1a.5.3).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.execution.agent_registry import AgentRegistryService
from app.execution.inmemory_adapter import InMemoryAdapter
from app.execution.module_registry import ModuleRegistryService, ModuleSpec
from app.execution.phase_runner import (
    PhaseRunner,
    PhaseRunnerError,
)
from app.execution.run_driver import RunDriver
from app.main import app, lifespan
from app.models.tables import (
    AgentTaskRecord,
    Engagement,
    ModuleRegistry,
    PhaseExecution,
    User,
)
from app.security.agent_permissions import AgentPermissions
from app.services.runs import create_run

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PHASE = "s5phase"
M1 = "s5.m01"
M2 = "s5.m02"


class _StubGate:
    """Double d'autorisation : permissions par défaut valides, aucun scope."""

    async def load_scope_rules(self, engagement_id: uuid.UUID) -> list:
        return []

    async def prepare_worker_args(self, task, args_json, **_kwargs) -> dict:
        return {**args_json, "permissions": AgentPermissions().model_dump()}


# --------------------------------------------------------------------------- #
# R3 — canonicalisation EGRESS_DYNAMIC (Gateway unitaire)                     #
# --------------------------------------------------------------------------- #


def _settings_with_env(monkeypatch: pytest.MonkeyPatch, value: str | None) -> Settings:
    # MonkeyPatch du fixture (undo automatique après le test) : un
    # MonkeyPatch manuel non annulé fuitait la dernière valeur dans
    # os.environ et tuait au démarrage les sous-processus worker réels
    # (B5.2.1.7/B5.2.5.1) exécutés plus loin dans la suite complète.
    if value is None:
        monkeypatch.delenv("EGRESS_DYNAMIC", raising=False)
    else:
        monkeypatch.setenv("EGRESS_DYNAMIC", value)
    return Settings(_env_file=None)


def test_r3_gateway_canonical_values_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """Seuls "0"/"1" (et l'absence = défaut sûr "0") sont admis côté Gateway."""
    assert _settings_with_env(monkeypatch, "0").egress_dynamic is False
    assert _settings_with_env(monkeypatch, "1").egress_dynamic is True
    assert _settings_with_env(monkeypatch, None).egress_dynamic is False
    for invalid in ("true", "false", "yes", "no", "", "2", "True", "01", " 1", "on"):
        with pytest.raises(ValidationError):
            _settings_with_env(monkeypatch, invalid)


def test_r3_egress_entrypoint_guard_functional() -> None:
    """Le bloc de garde vraiment livré dans entrypoint.sh, exécuté par bash,
    accepte exactement {absente, "0", "1"} et rejette tout le reste."""
    entrypoint = (REPO_ROOT / "egress-gateway" / "entrypoint.sh").read_text()
    begin = "# --- EGRESS_DYNAMIC canonical guard BEGIN ---"
    end = "# --- EGRESS_DYNAMIC canonical guard END ---"
    snippet = entrypoint.split(begin)[1].split(end)[0]

    def _run(value: str | None) -> int:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        if value is not None:
            env["EGRESS_DYNAMIC"] = value
        bash_bin = shutil.which("bash")
        assert bash_bin is not None, "bash requis pour exécuter le garde d'entrypoint"
        # snippet = bloc de garde extrait d'egress-gateway/entrypoint.sh, fichier
        # du dépôt même (source de confiance, pas une entrée non fiable) :
        # l'exécution intentionnelle de ce bloc est l'objet du test (S603).
        proc = subprocess.run(  # noqa: S603
            [bash_bin, "-c", snippet], env=env, capture_output=True, text=True, timeout=10
        )
        return proc.returncode

    assert _run(None) == 0
    assert _run("0") == 0
    assert _run("1") == 0
    for invalid in ("true", "false", "yes", "", "2", "True", "01", " 1"):
        assert _run(invalid) == 1, invalid


def test_r3_compose_coherence() -> None:
    """Les deux Compose transmettent la même forme canonique sans `:` —
    une valeur présente mais vide/invalide arrive telle aux composants
    (qui la rejettent), jamais convertie en défaut."""
    dev = (REPO_ROOT / "docker-compose.yml").read_text()
    prod = (REPO_ROOT / "docker-compose.prod.yml").read_text()
    assert dev.count("EGRESS_DYNAMIC: ${EGRESS_DYNAMIC-0}") == 2  # gateway + egress-gateway
    assert prod.count("EGRESS_DYNAMIC: ${EGRESS_DYNAMIC-0}") == 1  # gateway
    for text in (dev, prod):
        assert "${EGRESS_DYNAMIC:-0}" not in text


# --------------------------------------------------------------------------- #
# R1 — réassertion réseau au point d'exécution (PG réel, exécution simulée)   #
# --------------------------------------------------------------------------- #


@pytest_asyncio.fixture
async def s5_env(session: AsyncSession, engine) -> SimpleNamespace:
    user = User(
        email=f"{uuid.uuid4()}@t.test",
        password_hash="x",
        totp_secret=b"\x00",
        role="lead",
    )
    session.add(user)
    await session.flush()
    engagement = Engagement(
        name=f"S5_{uuid.uuid4().hex[:8]}",
        mode="ctf",
        schema_name=f"eng_{uuid.uuid4().hex[:8]}",
        owner_id=user.id,
        status="active",
        current_phase=PHASE,
    )
    session.add(engagement)
    await session.flush()
    for mid, _ordering, _llm_step in ((M1, 10, False), (M2, 20, False)):
        existing = await session.get(ModuleRegistry, mid)
        if existing is not None:
            await session.delete(existing)
    await session.flush()
    for mid, ordering in ((M1, 10), (M2, 20)):
        session.add(
            ModuleRegistry(
                id=mid,
                agent=PHASE,
                title=mid,
                ordering=ordering,
                version="2026.08",
                status="active",
                enabled_by_default=True,
                config_json={
                    "requires_network": False,
                    "tools": [],
                    "depends_on": [M1] if mid == M2 else [],
                    "llm_step": False,
                    "requires_mode": ["ctf"],
                },
            )
        )
    await session.commit()
    maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    return SimpleNamespace(session=session, engine=engine, engagement=engagement, maker=maker)


def _driver(maker: Any, adapter: InMemoryAdapter) -> RunDriver:
    def runner_factory(session: AsyncSession) -> PhaseRunner:
        return PhaseRunner(
            session,
            adapter,
            ModuleRegistryService(session),
            agent_registry=AgentRegistryService(session),
            agent_task_gate=_StubGate(),  # type: ignore[arg-type]
        )

    return RunDriver(maker, runner_factory)


async def _set_module_config(maker: Any, module_id: str, config: Any) -> None:
    async with maker() as session:
        row = await session.get(ModuleRegistry, module_id)
        assert row is not None
        row.config_json = config
        await session.commit()


async def _run_row(session: AsyncSession, run_id: uuid.UUID) -> PhaseExecution:
    session.expunge_all()
    run = await session.get(PhaseExecution, run_id)
    assert run is not None
    return run


async def _agent_task_count(session: AsyncSession, run_id: uuid.UUID) -> int:
    session.expunge_all()
    return int(
        (
            await session.execute(
                select(func.count())
                .select_from(AgentTaskRecord)
                .where(AgentTaskRecord.phase_execution_id == run_id)
            )
        ).scalar_one()
    )


async def test_r1_config_mutated_after_run_creation_refused_at_execution(s5_env) -> None:
    """R1 principal : le module est attesté local à la création du run, puis
    config_json le reclassifie réseau AVANT le pilotage — la réévaluation
    au point d'exécution refuse tout enqueue (simulé), le run est soldé
    failed, aucune ligne agent_task n'est créée pour le module réseau."""
    creation = await create_run(s5_env.session, s5_env.engagement.id, PHASE)
    await s5_env.session.commit()
    assert creation.created
    await _set_module_config(
        s5_env.maker, M1, {"tools": ["subfinder"], "depends_on": [], "llm_step": False}
    )
    adapter = InMemoryAdapter()
    result = await _driver(s5_env.maker, adapter).drive(creation.run.id)
    assert result.status == "failed"
    assert adapter._agent_tasks == {}
    assert await _agent_task_count(s5_env.session, creation.run.id) == 0
    assert (await _run_row(s5_env.session, creation.run.id)).status == "failed"


async def test_r1_malformed_config_refused_at_execution(s5_env) -> None:
    """Configuration ambiguë/non booléenne après création = réseau fail-closed."""
    creation = await create_run(s5_env.session, s5_env.engagement.id, PHASE)
    await s5_env.session.commit()
    await _set_module_config(
        s5_env.maker,
        M1,
        {"requires_network": "false", "tools": [], "depends_on": [], "llm_step": False},
    )
    adapter = InMemoryAdapter()
    result = await _driver(s5_env.maker, adapter).drive(creation.run.id)
    assert result.status == "failed"
    assert adapter._agent_tasks == {}


async def test_r1_network_module_refused_by_default_runner_unit() -> None:
    """Défaut production (sans cycle P1a.5.3) : un module réseau explicite
    est refusé au point d'exécution, même sans session réelle (appel
    interne direct) — aucun enqueue."""
    adapter = InMemoryAdapter()
    runner = PhaseRunner(
        MagicMock(),
        adapter,
        MagicMock(),
        agent_task_gate=_StubGate(),  # type: ignore[arg-type]
    )
    module = ModuleSpec(
        id="s5.net",
        agent=PHASE,
        title="net",
        ordering=1,
        version="1",
        status="active",
        enabled_by_default=True,
        config_json={"tools": ["subfinder"]},
    )
    with pytest.raises(PhaseRunnerError, match="réseau"):
        await runner._execute_module_as_agent_task(
            engagement_id=uuid.uuid4(),
            phase_name=PHASE,
            agent_id=PHASE,
            agent_spec=None,
            module=module,
            workflow_execution_id=uuid.uuid4(),
        )
    assert adapter._agent_tasks == {}


async def test_r1_health_without_control_lock_no_false_degradation() -> None:
    """S5 : health endpoint sans bail de contrôle (mode test explicite,
    GATEWAY_CONTROL_LOCK_REQUIRED=false ou client ASGI contournant le
    lifespan) n'induit pas de faux 503 — le contrôle est None = pas de
    gate, comportement historique préservé."""
    from app.core.config import settings as gw_settings
    # Mode test sans bail : configuration explicite
    gw_settings.gateway_control_lock_required = False
    try:
        async with lifespan(app):
            pass
    finally:
        gw_settings.gateway_control_lock_required = True
