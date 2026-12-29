"""Tests P1a.5.2-S4 — Run API et intégration du parcours d'exécution.

Niveaux de preuve distingués explicitement (DEC-012 D6) :

- INTÉGRATION PostgreSQL RÉEL (pgserver via conftest, migrations à jour) :
  création transactionnelle du run, unicités, rejeu idempotent, isolation
  inter-engagements, persistance agent_task avant enqueue, cohérence
  réponse API / état persisté. L'exécution des modules y est SIMULÉE
  (`InMemoryAdapter`) : aucune exécution réseau réelle.
- Verrou Egress sur Redis SIMULÉ (fakeredis, Lua) : acquisition synchrone,
  conflit 409 avec détenteur divulgué, libération effective en fin de
  pilotage. Aucune preuve d'exécution réseau autorisée par le sas :
  le cycle Egress complet relève de P1a.5.3, hors S4.
- La porte d'autorisation AgentTask est doublée (`_StubGate`, comme S3) :
  l'objet du test est le parcours API -> create_run -> RunDriver ->
  PhaseRunner -> AgentTask persistée, pas la politique DEC-008.

Aucune preuve de ce fichier ne vaut preuve runtime Docker/Egress.

S4.1 (durcissement) : classification C-R1a strictement fail-closed,
garde réseau prioritaire tant que le cycle Egress complet (P1a.5.3)
n'est pas intégré (mode dynamique activé ne contourne rien, politique
résiduelle jamais réutilisée), source unique `settings.egress_dynamic`
(H1 — plus de surcharge `app.state`), rejeu idempotent sans faux 202
(H2 — run retrouvé non pris en charge = 409 explicite, aucune relance).
"""

from __future__ import annotations

import asyncio
import uuid
from types import SimpleNamespace

import pytest_asyncio
from fakeredis.aioredis import FakeRedis
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import egress_dynamic_enabled
from app.core.config import settings as gateway_settings
from app.execution.agent_registry import AgentRegistryService
from app.execution.inmemory_adapter import InMemoryAdapter
from app.execution.module_registry import ModuleRegistryService, ModuleSpec
from app.execution.phase_runner import PhaseRunner
from app.execution.run_driver import RunDriver
from app.main import app
from app.models.tables import (
    AgentTaskRecord,
    AuditLog,
    Engagement,
    ModuleRegistry,
    PhaseExecution,
    User,
    WorkflowExecution,
)
from app.security import tokens
from app.security.agent_permissions import AgentPermissions
from app.security.egress_lock import EgressLock
from app.security.passwords import hash_password
from app.services.runs import create_run

PHASE_LOCAL = "s4local"
PHASE_NET = "s4net"
PHASE_UNKNOWN_CLASS = "s4unknownclass"
PHASE_FAKE_LOCAL = "s4fakelocal"
PHASE_DEEP_EMPTY_TOOLS = "s4deep"
M_LOCAL_1 = "s4local.m01"
M_LOCAL_2 = "s4local.m02"
M_NET = "s4net.m01"
M_UNKNOWN = "s4unknownclass.m01"
M_FAKE_LOCAL = "s4fakelocal.m01"
M_DEEP = "s4deep.m01"


def _set_egress_dynamic(value: bool) -> None:
    """H1 : la source unique est `settings.egress_dynamic` (plus d'app.state)."""
    gateway_settings.egress_dynamic = value
    assert egress_dynamic_enabled() is value


class _StubGate:
    """Double d'autorisation : permissions par défaut valides, aucun scope."""

    async def load_scope_rules(self, engagement_id: uuid.UUID) -> list:
        return []

    async def prepare_worker_args(self, task, args_json, **_kwargs) -> dict:
        return {**args_json, "permissions": AgentPermissions().model_dump()}


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _make_user(session: AsyncSession, role: str) -> User:
    user = User(
        email=f"{uuid.uuid4()}@t.test",
        password_hash=hash_password("pw"),
        totp_secret=b"\x00",
        role=role,
    )
    session.add(user)
    await session.flush()
    return user


async def _make_engagement(session: AsyncSession, owner: User, status: str) -> Engagement:
    eng = Engagement(
        name=f"S4_{uuid.uuid4().hex[:8]}",
        mode="ctf",
        schema_name=f"eng_{uuid.uuid4().hex[:8]}",
        owner_id=owner.id,
        status=status,
    )
    session.add(eng)
    await session.flush()
    return eng


@pytest_asyncio.fixture
async def runs_env(client: AsyncClient, engine, session: AsyncSession) -> SimpleNamespace:
    """Composition S4 de test : vrai PG, fakeredis pour le verrou,
    adaptateur mémoire + porte doublée pour l'exécution simulée."""
    maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    fake_redis = FakeRedis(decode_responses=False)
    lock = EgressLock(fake_redis)  # type: ignore[arg-type]
    adapter = InMemoryAdapter()

    def factory(lease_handle=None):
        def runner_factory(sess: AsyncSession) -> PhaseRunner:
            return PhaseRunner(
                sess,
                adapter,
                ModuleRegistryService(sess),
                agent_registry=AgentRegistryService(sess),
                agent_task_gate=_StubGate(),  # type: ignore[arg-type]
                egress_lock=lock,
                egress_lease=lease_handle.lease if lease_handle is not None else None,
            )

        return RunDriver(maker, runner_factory)

    app.state.sessionmaker = maker
    app.state.redis = fake_redis
    app.state.egress_lock = lock
    app.state.run_adapter = adapter
    app.state.run_driver_factory = factory
    app.state.run_tasks = {}
    _set_egress_dynamic(False)  # défaut sûr ; chaque test C6/H1 l'explicite

    lead = await _make_user(session, "lead")
    analyst = await _make_user(session, "analyst")
    viewer = await _make_user(session, "viewer")
    eng_a = await _make_engagement(session, lead, "active")
    eng_b = await _make_engagement(session, lead, "active")
    draft = await _make_engagement(session, lead, "draft")

    modules = [
        # Local attesté (C-R1a) : `false` explicite cohérent + `tools: []` nu.
        (
            M_LOCAL_1,
            PHASE_LOCAL,
            10,
            {"requires_network": False, "tools": [], "llm_step": False, "requires_mode": ["ctf"]},
        ),
        (
            M_LOCAL_2,
            PHASE_LOCAL,
            20,
            {"requires_network": False, "tools": [], "llm_step": False, "requires_mode": ["ctf"]},
        ),
        (
            M_NET,
            PHASE_NET,
            10,
            {"tools": ["subfinder"], "llm_step": False, "requires_mode": ["ctf"]},
        ),
        # Classification inconnue : pas de clé `tools` -> réseau (fail-closed C6)
        (M_UNKNOWN, PHASE_UNKNOWN_CLASS, 10, {"llm_step": False, "requires_mode": ["ctf"]}),
        # Faux local : `false` explicite contredit par des outils effectifs.
        (
            M_FAKE_LOCAL,
            PHASE_FAKE_LOCAL,
            10,
            {
                "requires_network": False,
                "tools": ["subfinder"],
                "llm_step": False,
                "requires_mode": ["ctf"],
            },
        ),
        # `tools: []` + depth deep : M1 ajouterait ses deep_tools par défaut.
        (
            M_DEEP,
            PHASE_DEEP_EMPTY_TOOLS,
            10,
            {
                "requires_network": False,
                "tools": [],
                "depth": "deep",
                "llm_step": False,
                "requires_mode": ["ctf"],
            },
        ),
    ]
    for mid, agent, ordering, config in modules:
        existing = await session.get(ModuleRegistry, mid)
        if existing is not None:
            await session.delete(existing)
            await session.flush()
        session.add(
            ModuleRegistry(
                id=mid,
                agent=agent,
                title=mid,
                ordering=ordering,
                version="2026.08",
                status="active",
                enabled_by_default=True,
                config_json=config,
            )
        )
    await session.commit()

    env = SimpleNamespace(
        client=client,
        session=session,
        maker=maker,
        redis=fake_redis,
        lock=lock,
        adapter=adapter,
        factory=factory,
        lead=lead,
        analyst=analyst,
        viewer=viewer,
        eng_a=eng_a,
        eng_b=eng_b,
        draft=draft,
        tokens={
            "lead": tokens.create_access(lead.id, "lead"),
            "analyst": tokens.create_access(analyst.id, "analyst"),
            "viewer": tokens.create_access(viewer.id, "viewer"),
        },
    )
    yield env

    # Nettoyage : tâches de fond arrêtées, état d'app retiré.
    for task in list(getattr(app.state, "run_tasks", {}).values()):
        task.cancel()
    await asyncio.sleep(0.05)
    for attr in (
        "sessionmaker",
        "redis",
        "egress_lock",
        "run_adapter",
        "run_driver_factory",
        "run_tasks",
        "egress_dynamic",
    ):
        if hasattr(app.state, attr):
            delattr(app.state, attr)
    _set_egress_dynamic(False)
    await fake_redis.aclose()


async def _count(session: AsyncSession, model, **filters) -> int:
    stmt = select(func.count()).select_from(model)
    for column, value in filters.items():
        stmt = stmt.where(getattr(model, column) == value)
    return int((await session.execute(stmt)).scalar_one())


async def _wait_run_status(
    env: SimpleNamespace,
    engagement_id: uuid.UUID,
    run_id: str,
    targets: set[str],
    timeout: float = 10.0,
) -> dict:
    deadline = asyncio.get_running_loop().time() + timeout
    last: dict = {}
    while asyncio.get_running_loop().time() < deadline:
        resp = await env.client.get(
            f"/engagements/{engagement_id}/runs/{run_id}", headers=_auth(env.tokens["viewer"])
        )
        assert resp.status_code == 200, resp.text
        last = resp.json()
        if last["status"] in targets:
            return last
        await asyncio.sleep(0.05)
    raise AssertionError(f"run {run_id} jamais dans {targets} : dernier état {last.get('status')}")


def _run_url(engagement_id: uuid.UUID) -> str:
    return f"/engagements/{engagement_id}/runs"


# --------------------------------------------------------------------------- #
# Classification réseau des modules (C6) — unitaire pur                       #
# --------------------------------------------------------------------------- #


def _spec(config: dict) -> ModuleSpec:
    return ModuleSpec(
        id="x.m01",
        agent="x",
        title="x",
        ordering=1,
        version="1",
        status="active",
        enabled_by_default=True,
        config_json=config,
    )


def test_module_network_classification_fail_closed() -> None:
    """C-R1a : seul un `false` booléen explicite cohérent atteste le local."""
    assert _spec({"tools": ["subfinder"]}).requires_network is True
    # `tools: []` seul ne prouve pas le non-réseau (attestation absente)
    assert _spec({"tools": []}).requires_network is True
    # Inconnue (pas de clé tools, tools non-liste) = réseau, fail-closed (C6)
    assert _spec({}).requires_network is True
    assert _spec({"tools": "subfinder"}).requires_network is True
    assert _spec({"tools": None}).requires_network is True
    # Drapeau explicite booléen réel cohérent = local attesté
    assert _spec({"requires_network": False, "tools": []}).requires_network is False
    assert _spec({"network": False, "tools": []}).requires_network is False
    assert _spec({"egress": False, "tools": []}).requires_network is False
    assert (
        _spec({"requires_network": False, "network": False, "tools": []}).requires_network is False
    )
    # Drapeau explicite `true` fait foi, même contredit par un autre `false`
    assert _spec({"tools": [], "network": True}).requires_network is True
    assert _spec({"requires_network": True, "tools": []}).requires_network is True
    assert _spec({"requires_network": False, "egress": True, "tools": []}).requires_network is True
    # Valeurs explicites non booléennes = réseau (jamais `bool(None/0/"")`)
    for key in ("requires_network", "network", "egress"):
        for invalid in (None, "", 0, 1, "false", "true", [], {}):
            assert _spec({key: invalid, "tools": []}).requires_network is True, (key, invalid)
    # `false` contredit par le comportement effectif = réseau
    assert _spec({"requires_network": False, "tools": ["x"]}).requires_network is True
    assert (
        _spec({"requires_network": False, "tools": [], "deep_tools": ["githound"]}).requires_network
        is True
    )
    assert _spec({"requires_network": False, "tools": []}).requires_network is False
    # Config absente/non-dict = réseau
    assert _spec(None).requires_network is True  # type: ignore[arg-type]


def test_module_network_behavioral_triggers_m1_m2() -> None:
    """M1 (`depth`) et M2 (`passive_only`) ajoutent des outils réseau
    même avec `tools: []` — ces déclencheurs invalident tout `false`."""
    # M1 : depth deep exécute les deep_tools par défaut
    assert _spec({"tools": [], "depth": "deep"}).requires_network is True
    assert _spec({"requires_network": False, "tools": [], "depth": "deep"}).requires_network is True
    assert (
        _spec({"requires_network": False, "tools": [], "depth": "standard"}).requires_network
        is False
    )
    assert _spec({"requires_network": False, "tools": [], "depth": 42}).requires_network is True
    # M2 : passive_only false ajoute ACTIVE_TOOLS (amass, puredns, alterx, dnsx)
    assert _spec({"tools": [], "passive_only": False}).requires_network is True
    assert (
        _spec({"requires_network": False, "tools": [], "passive_only": False}).requires_network
        is True
    )
    assert (
        _spec({"requires_network": False, "tools": [], "passive_only": True}).requires_network
        is False
    )
    assert (
        _spec({"requires_network": False, "tools": [], "passive_only": "non"}).requires_network
        is True
    )
    # Outils par défaut quand `tools` est absent (M1/M2) : même un `false` ne localise pas
    assert _spec({"requires_network": False}).requires_network is True
    assert (
        _spec({"requires_network": False, "deep_tools": "x", "tools": []}).requires_network is True
    )


# --------------------------------------------------------------------------- #
# S4.1 — Lancement : auth, RBAC, validations, 202, idempotence, conflits     #
# --------------------------------------------------------------------------- #


async def test_launch_requires_auth_and_analyst_role(runs_env) -> None:
    url = _run_url(runs_env.eng_a.id)
    resp = await runs_env.client.post(url, json={"phase": PHASE_LOCAL})
    assert resp.status_code == 401

    resp = await runs_env.client.post(
        url, headers=_auth(runs_env.tokens["viewer"]), json={"phase": PHASE_LOCAL}
    )
    assert resp.status_code == 403  # viewer < analyst (D-01)


async def test_launch_unknown_engagement_404(runs_env) -> None:
    resp = await runs_env.client.post(
        _run_url(uuid.uuid4()),
        headers=_auth(runs_env.tokens["analyst"]),
        json={"phase": PHASE_LOCAL},
    )
    assert resp.status_code == 404


async def test_launch_non_active_engagement_409(runs_env) -> None:
    resp = await runs_env.client.post(
        _run_url(runs_env.draft.id),
        headers=_auth(runs_env.tokens["analyst"]),
        json={"phase": PHASE_LOCAL},
    )
    assert resp.status_code == 409
    assert await _count(runs_env.session, PhaseExecution, engagement_id=runs_env.draft.id) == 0


async def test_launch_validation_422(runs_env) -> None:
    url = _run_url(runs_env.eng_a.id)
    h = _auth(runs_env.tokens["analyst"])
    # Phase inconnue (aucun module enregistré pour cet agent)
    resp = await runs_env.client.post(url, headers=h, json={"phase": "phase_inexistante"})
    assert resp.status_code == 422
    # Champ hors contrat v1 (D-06) : workflow_id n'est pas exposé
    resp = await runs_env.client.post(
        url, headers=h, json={"phase": PHASE_LOCAL, "workflow_id": "wf"}
    )
    assert resp.status_code == 422
    # lease_ms hors bornes [5000, 300000]
    resp = await runs_env.client.post(
        url, headers=h, json={"phase": PHASE_LOCAL, "egress": {"lease_ms": 100}}
    )
    assert resp.status_code == 422
    # Module inconnu dans les surcharges
    resp = await runs_env.client.post(
        url, headers=h, json={"phase": PHASE_LOCAL, "module_overrides": {"inconnu.m01": False}}
    )
    assert resp.status_code == 422
    assert await _count(runs_env.session, PhaseExecution, engagement_id=runs_env.eng_a.id) == 0


async def test_launch_accepted_202_and_driver_completes(runs_env) -> None:
    """Parcours complet API -> create_run -> RunDriver -> PhaseRunner ->
    AgentTask persistée -> adaptateur (simulé), sur PostgreSQL réel."""
    h = _auth(runs_env.tokens["analyst"])
    resp = await runs_env.client.post(
        _run_url(runs_env.eng_a.id), headers=h, json={"phase": PHASE_LOCAL}
    )
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["idempotent_replay"] is False
    assert body["phase"] == PHASE_LOCAL
    assert body["attempt"] == 1
    assert body["egress"]["lock_epoch"] >= 1
    run_id = body["run_id"]

    detail = await _wait_run_status(runs_env, runs_env.eng_a.id, run_id, {"completed"})
    assert [m["module_id"] for m in detail["modules"]] == [M_LOCAL_1, M_LOCAL_2]
    assert all(m["status"] == "done" for m in detail["modules"])

    session = runs_env.session
    session.expunge_all()
    run = await session.get(PhaseExecution, uuid.UUID(run_id))
    assert run is not None and run.status == "completed"
    assert run.workflow_execution_id is not None
    assert run.egress_epoch == body["egress"]["lock_epoch"]
    assert run.egress_token  # persisté pour le pilotage (jamais exposé en API)
    assert "egress_token" not in str(detail)
    # D-07 : une seule WorkflowExecution pour tout le run
    assert await _count(session, WorkflowExecution, engagement_id=runs_env.eng_a.id) == 1
    rows = await session.scalars(
        select(AgentTaskRecord).where(AgentTaskRecord.phase_execution_id == run.id)
    )
    records = list(rows.all())
    assert len(records) == 2
    assert all(r.enqueued_at is not None and r.finished_at is not None for r in records)
    # job_id stable = identifiant persistant de la ligne, aucun doublon enqueue
    assert set(runs_env.adapter._agent_tasks) == {r.id for r in records}

    # Verrou libéré en fin de pilotage (le wrapper de la tâche a relâché)
    probe = await runs_env.lock.acquire(runs_env.eng_a.id, lease_ms=5000)
    assert probe is not None
    assert await runs_env.lock.release(probe) is True

    # Audit run.accepted présent
    audits = await _count(session, AuditLog, engagement_id=runs_env.eng_a.id, action="run.accepted")
    assert audits >= 1


async def test_lock_conflict_409_holder_disclosed_no_run(runs_env) -> None:
    """Verrou détenu par un autre engagement : 409 immédiat, aucun run créé,
    aucune file d'attente silencieuse, détenteur divulgué (sans token)."""
    other_handle = await runs_env.lock.acquire_with_watchdog(runs_env.eng_b.id, lease_ms=30000)
    assert other_handle is not None
    try:
        resp = await runs_env.client.post(
            _run_url(runs_env.eng_a.id),
            headers=_auth(runs_env.tokens["analyst"]),
            json={"phase": PHASE_LOCAL},
        )
        assert resp.status_code == 409, resp.text
        detail = resp.json()["detail"]
        assert detail["holder_engagement_id"] == str(runs_env.eng_b.id)
        assert "token" not in str(detail).lower()
        assert await _count(runs_env.session, PhaseExecution, engagement_id=runs_env.eng_a.id) == 0
    finally:
        assert await runs_env.lock.release(other_handle) is True


async def test_active_run_conflict_409_and_lock_released(runs_env) -> None:
    """Run actif déjà présent sur la phase : 409 (index PG), verrou relâché."""
    creation = await create_run(runs_env.session, runs_env.eng_a.id, PHASE_LOCAL)
    await runs_env.session.commit()
    assert creation.created

    resp = await runs_env.client.post(
        _run_url(runs_env.eng_a.id),
        headers=_auth(runs_env.tokens["analyst"]),
        json={"phase": PHASE_LOCAL},
    )
    assert resp.status_code == 409, resp.text
    assert await _count(runs_env.session, PhaseExecution, engagement_id=runs_env.eng_a.id) == 1
    probe = await runs_env.lock.acquire(runs_env.eng_a.id, lease_ms=5000)
    assert probe is not None  # le bail du refus n'a pas fui
    assert await runs_env.lock.release(probe) is True


async def test_idempotent_replay_same_run_no_double_creation(runs_env) -> None:
    url = _run_url(runs_env.eng_a.id)
    h = {**_auth(runs_env.tokens["analyst"]), "Idempotency-Key": "cle-client-s4-1"}
    first = await runs_env.client.post(url, headers=h, json={"phase": PHASE_LOCAL})
    assert first.status_code == 202, first.text
    assert first.json()["idempotent_replay"] is False

    replay = await runs_env.client.post(url, headers=h, json={"phase": PHASE_LOCAL})
    assert replay.status_code == 202, replay.text
    assert replay.json()["idempotent_replay"] is True
    assert replay.json()["run_id"] == first.json()["run_id"]

    await _wait_run_status(runs_env, runs_env.eng_a.id, first.json()["run_id"], {"completed"})
    runs_env.session.expunge_all()
    assert await _count(runs_env.session, PhaseExecution, engagement_id=runs_env.eng_a.id) == 1
    assert await _count(runs_env.session, WorkflowExecution, engagement_id=runs_env.eng_a.id) == 1
    assert len(runs_env.adapter._agent_tasks) == 2  # un enqueue par module, jamais deux


async def test_idempotency_same_key_different_phase_409(runs_env) -> None:
    h = {**_auth(runs_env.tokens["analyst"]), "Idempotency-Key": "cle-client-s4-2"}
    first = await runs_env.client.post(
        _run_url(runs_env.eng_a.id), headers=h, json={"phase": PHASE_LOCAL}
    )
    assert first.status_code == 202, first.text
    await _wait_run_status(runs_env, runs_env.eng_a.id, first.json()["run_id"], {"completed"})

    conflict = await runs_env.client.post(
        _run_url(runs_env.eng_a.id), headers=h, json={"phase": PHASE_NET}
    )
    assert conflict.status_code == 409, conflict.text
    assert await _count(runs_env.session, PhaseExecution, engagement_id=runs_env.eng_a.id) == 1


async def test_module_overrides_applied_via_engagement_modules(runs_env) -> None:
    resp = await runs_env.client.post(
        _run_url(runs_env.eng_a.id),
        headers=_auth(runs_env.tokens["analyst"]),
        json={"phase": PHASE_LOCAL, "module_overrides": {M_LOCAL_2: False}},
    )
    assert resp.status_code == 202, resp.text
    detail = await _wait_run_status(
        runs_env, runs_env.eng_a.id, resp.json()["run_id"], {"completed"}
    )
    assert [m["module_id"] for m in detail["modules"]] == [M_LOCAL_1]


# --------------------------------------------------------------------------- #
# Garde réseau S4.1 §4 + C6 — aucun trafic tant que P1a.5.3 n'est pas intégré #
# --------------------------------------------------------------------------- #


async def test_network_phase_refused_before_lock_and_creation(runs_env) -> None:
    """Statique : module réseau refusé avant verrou/création, audit émis."""
    _set_egress_dynamic(False)
    resp = await runs_env.client.post(
        _run_url(runs_env.eng_a.id),
        headers=_auth(runs_env.tokens["analyst"]),
        json={"phase": PHASE_NET},
    )
    assert resp.status_code == 409, resp.text
    assert "P1a.5.3" in resp.json()["detail"]
    runs_env.session.expunge_all()
    assert await _count(runs_env.session, PhaseExecution, engagement_id=runs_env.eng_a.id) == 0
    assert (
        await _count(
            runs_env.session,
            AuditLog,
            engagement_id=runs_env.eng_a.id,
            action="run.refused_network_egress_unavailable",
        )
        == 1
    )
    probe = await runs_env.lock.acquire(runs_env.eng_a.id, lease_ms=5000)
    assert probe is not None  # aucun bail consommé par le refus
    assert await runs_env.lock.release(probe) is True


async def test_unknown_classification_treated_as_network(runs_env) -> None:
    _set_egress_dynamic(False)
    resp = await runs_env.client.post(
        _run_url(runs_env.eng_a.id),
        headers=_auth(runs_env.tokens["analyst"]),
        json={"phase": PHASE_UNKNOWN_CLASS},
    )
    assert resp.status_code == 409, resp.text
    assert await _count(runs_env.session, PhaseExecution, engagement_id=runs_env.eng_a.id) == 0


async def test_dynamic_mode_does_not_bypass_cycle_guard(runs_env) -> None:
    """S4.1 §4 : `EGRESS_DYNAMIC` activé (ou politique résiduelle) ne
    licencie aucun lancement réseau tant que le cycle complet (publication,
    accusé, sonde, révocation) n'est pas intégré au Run API."""
    _set_egress_dynamic(True)
    resp = await runs_env.client.post(
        _run_url(runs_env.eng_a.id),
        headers=_auth(runs_env.tokens["analyst"]),
        json={"phase": PHASE_NET},
    )
    assert resp.status_code == 409, resp.text
    assert "P1a.5.3" in resp.json()["detail"]
    runs_env.session.expunge_all()
    assert await _count(runs_env.session, PhaseExecution, engagement_id=runs_env.eng_a.id) == 0
    assert (
        await _count(
            runs_env.session,
            AuditLog,
            engagement_id=runs_env.eng_a.id,
            action="run.refused_network_egress_unavailable",
        )
        == 1
    )
    assert len(runs_env.adapter._agent_tasks) == 0  # aucun enqueue réseau tenté


async def test_fake_local_and_deep_empty_tools_refused(runs_env) -> None:
    """Un `false` explicite incohérent (outils effectifs, `depth: deep`
    avec `tools: []`) ne transforme jamais un module réseau en local."""
    _set_egress_dynamic(True)
    for phase in (PHASE_FAKE_LOCAL, PHASE_DEEP_EMPTY_TOOLS):
        resp = await runs_env.client.post(
            _run_url(runs_env.eng_a.id),
            headers=_auth(runs_env.tokens["analyst"]),
            json={"phase": phase},
        )
        assert resp.status_code == 409, (phase, resp.text)
    assert await _count(runs_env.session, PhaseExecution, engagement_id=runs_env.eng_a.id) == 0


async def test_module_overrides_cannot_localize_network_module(runs_env) -> None:
    """`module_overrides` active/désactive, il ne reclassifie pas : forcer
    l'activation d'un module réseau ne contourne pas la garde, et le
    désactiver l'exclut simplement des modules effectifs."""
    _set_egress_dynamic(True)
    resp = await runs_env.client.post(
        _run_url(runs_env.eng_a.id),
        headers=_auth(runs_env.tokens["analyst"]),
        json={"phase": PHASE_NET, "module_overrides": {M_NET: True}},
    )
    assert resp.status_code == 409, resp.text
    # Désactivation explicite : plus aucun module réseau effectif, le run
    # local (vide) peut aboutir — sans aucun trafic réseau.
    resp = await runs_env.client.post(
        _run_url(runs_env.eng_a.id),
        headers=_auth(runs_env.tokens["analyst"]),
        json={"phase": PHASE_NET, "module_overrides": {M_NET: False}},
    )
    assert resp.status_code == 202, resp.text
    detail = await _wait_run_status(
        runs_env, runs_env.eng_a.id, resp.json()["run_id"], {"completed"}
    )
    assert detail["modules"] == []
    assert len(runs_env.adapter._agent_tasks) == 0


async def test_static_allows_attested_local_phase(runs_env) -> None:
    """Les runs réellement locaux (attestés C-R1a) restent fonctionnels."""
    _set_egress_dynamic(False)
    resp = await runs_env.client.post(
        _run_url(runs_env.eng_a.id),
        headers=_auth(runs_env.tokens["analyst"]),
        json={"phase": PHASE_LOCAL},
    )
    assert resp.status_code == 202, resp.text
    await _wait_run_status(runs_env, runs_env.eng_a.id, resp.json()["run_id"], {"completed"})


# --------------------------------------------------------------------------- #
# Échecs intermédiaires : jamais de 202 mensonger                            #
# --------------------------------------------------------------------------- #


async def test_driver_takeover_failure_503_run_pending_lock_released(runs_env) -> None:
    """Prise en charge du driver en échec après commit : 503 (pas de 202),
    run `pending` conservé et visible, verrou libéré, aucune transition
    inventée."""

    def broken_factory(lease_handle=None):
        raise RuntimeError("composition en panne simulée")

    app.state.run_driver_factory = broken_factory
    resp = await runs_env.client.post(
        _run_url(runs_env.eng_a.id),
        headers=_auth(runs_env.tokens["analyst"]),
        json={"phase": PHASE_LOCAL},
    )
    assert resp.status_code == 503, resp.text
    runs_env.session.expunge_all()
    assert await _count(runs_env.session, PhaseExecution, engagement_id=runs_env.eng_a.id) == 1
    detail_resp = await runs_env.client.get(
        f"{_run_url(runs_env.eng_a.id)}?status=pending", headers=_auth(runs_env.tokens["viewer"])
    )
    assert detail_resp.status_code == 200
    assert len(detail_resp.json()) == 1
    assert detail_resp.json()[0]["status"] == "pending"
    probe = await runs_env.lock.acquire(runs_env.eng_a.id, lease_ms=5000)
    assert probe is not None
    assert await runs_env.lock.release(probe) is True


async def test_idempotent_replay_not_driven_409_no_false_202(runs_env) -> None:
    """H2, scénario de la revue : commit OK, prise en charge échouée (503),
    rejeu même clé -> 409 explicite « non pris en charge », jamais un faux
    202 ; aucune replanification aveugle (P1a.5.4), run toujours pending."""
    url = _run_url(runs_env.eng_a.id)
    h = {**_auth(runs_env.tokens["analyst"]), "Idempotency-Key": "cle-h2-1"}

    def broken_factory(lease_handle=None):
        raise RuntimeError("composition en panne simulée")

    app.state.run_driver_factory = broken_factory
    first = await runs_env.client.post(url, headers=h, json={"phase": PHASE_LOCAL})
    assert first.status_code == 503, first.text
    runs_env.session.expunge_all()
    runs = list(
        (
            await runs_env.session.scalars(
                select(PhaseExecution).where(PhaseExecution.engagement_id == runs_env.eng_a.id)
            )
        ).all()
    )
    assert len(runs) == 1 and runs[0].status == "pending"
    run_id = str(runs[0].id)

    # Composition rétablie : le rejeu ne doit toujours pas confirmer un
    # pilotage inexistant ni relancer aveuglément le driver.
    app.state.run_driver_factory = runs_env.factory
    replay = await runs_env.client.post(url, headers=h, json={"phase": PHASE_LOCAL})
    assert replay.status_code == 409, replay.text
    detail = replay.json()["detail"]
    assert detail["driven"] is False
    assert detail["run_id"] == run_id
    assert detail["status"] == "pending"
    assert replay.json().get("idempotent_replay") is None

    # État inchangé : toujours pending, aucun second run, aucun enqueue.
    runs_env.session.expunge_all()
    assert await _count(runs_env.session, PhaseExecution, engagement_id=runs_env.eng_a.id) == 1
    run_after = await runs_env.session.get(PhaseExecution, runs[0].id)
    assert run_after.status == "pending"
    assert len(runs_env.adapter._agent_tasks) == 0
    # Un second rejeu reste 409 (pas de convergence silencieuse vers 202).
    replay2 = await runs_env.client.post(url, headers=h, json={"phase": PHASE_LOCAL})
    assert replay2.status_code == 409, replay2.text


async def test_idempotent_replay_after_completion_still_202(runs_env) -> None:
    """H2 : un run effectivement piloté puis soldé se rejoue en 202
    `idempotent_replay` sans second effet (conception §7.2)."""
    url = _run_url(runs_env.eng_a.id)
    h = {**_auth(runs_env.tokens["analyst"]), "Idempotency-Key": "cle-h2-2"}
    first = await runs_env.client.post(url, headers=h, json={"phase": PHASE_LOCAL})
    assert first.status_code == 202, first.text
    await _wait_run_status(runs_env, runs_env.eng_a.id, first.json()["run_id"], {"completed"})
    replay = await runs_env.client.post(url, headers=h, json={"phase": PHASE_LOCAL})
    assert replay.status_code == 202, replay.text
    assert replay.json()["idempotent_replay"] is True
    assert replay.json()["run_id"] == first.json()["run_id"]
    runs_env.session.expunge_all()
    assert await _count(runs_env.session, PhaseExecution, engagement_id=runs_env.eng_a.id) == 1
    assert len(runs_env.adapter._agent_tasks) == 2


async def test_enqueue_failure_after_persistence_settles_failed(runs_env) -> None:
    """Échec d'enqueue après persistance (S3) via l'API : le run est accepté
    (202) puis soldé `failed` par le driver — jamais relancé aveuglément,
    ligne agent_task `pending` conservée (enqueued_at NULL)."""
    from app.execution.adapter import AdapterUnavailableError

    class _FailingAdapter(InMemoryAdapter):
        async def enqueue_agent_task(self, task):  # noqa: D102
            raise AdapterUnavailableError("Redis simulé en panne")

    failing = _FailingAdapter()
    maker = runs_env.maker
    lock = runs_env.lock

    def factory(lease_handle=None):
        def runner_factory(sess: AsyncSession) -> PhaseRunner:
            return PhaseRunner(
                sess,
                failing,
                ModuleRegistryService(sess),
                agent_registry=AgentRegistryService(sess),
                agent_task_gate=_StubGate(),  # type: ignore[arg-type]
                egress_lock=lock,
                egress_lease=lease_handle.lease if lease_handle is not None else None,
            )

        return RunDriver(maker, runner_factory)

    app.state.run_driver_factory = factory
    resp = await runs_env.client.post(
        _run_url(runs_env.eng_a.id),
        headers=_auth(runs_env.tokens["analyst"]),
        json={"phase": PHASE_LOCAL},
    )
    assert resp.status_code == 202, resp.text
    await _wait_run_status(runs_env, runs_env.eng_a.id, resp.json()["run_id"], {"failed"})
    runs_env.session.expunge_all()
    records = list(
        (
            await runs_env.session.scalars(
                select(AgentTaskRecord).where(
                    AgentTaskRecord.phase_execution_id == uuid.UUID(resp.json()["run_id"])
                )
            )
        ).all()
    )
    assert len(records) == 1
    assert records[0].status == "pending" and records[0].enqueued_at is None


async def test_redis_unavailable_503_no_run_created(runs_env) -> None:
    class _BrokenRedis:
        """Redis en panne : toute commande lève (fail-closed attendu)."""

        async def eval(self, *args, **kwargs):  # noqa: D102
            raise ConnectionError("redis simulé indisponible")

        async def get(self, *args, **kwargs):  # noqa: D102
            raise ConnectionError("redis simulé indisponible")

    app.state.egress_lock = EgressLock(_BrokenRedis())  # type: ignore[arg-type]
    resp = await runs_env.client.post(
        _run_url(runs_env.eng_a.id),
        headers=_auth(runs_env.tokens["analyst"]),
        json={"phase": PHASE_LOCAL},
    )
    assert resp.status_code == 503, resp.text
    assert await _count(runs_env.session, PhaseExecution, engagement_id=runs_env.eng_a.id) == 0


# --------------------------------------------------------------------------- #
# S4.3 — Consultation : détail, actif, historique, isolation                  #
# --------------------------------------------------------------------------- #


async def test_consultation_detail_list_active_and_isolation(runs_env) -> None:
    h_viewer = _auth(runs_env.tokens["viewer"])
    resp = await runs_env.client.post(
        _run_url(runs_env.eng_a.id),
        headers=_auth(runs_env.tokens["analyst"]),
        json={"phase": PHASE_LOCAL},
    )
    assert resp.status_code == 202, resp.text
    run_id = resp.json()["run_id"]
    await _wait_run_status(runs_env, runs_env.eng_a.id, run_id, {"completed"})

    # Détail individuel (viewer autorisé)
    detail = await runs_env.client.get(f"{_run_url(runs_env.eng_a.id)}/{run_id}", headers=h_viewer)
    assert detail.status_code == 200, detail.text
    assert detail.json()["pending_checkpoint"] is None
    assert detail.json()["egress"]["lock_epoch"] >= 1

    # Isolation : le même run sous un autre engagement = 404 (jamais de fuite)
    cross = await runs_env.client.get(f"{_run_url(runs_env.eng_b.id)}/{run_id}", headers=h_viewer)
    assert cross.status_code == 404
    missing = await runs_env.client.get(
        f"{_run_url(runs_env.eng_a.id)}/{uuid.uuid4()}", headers=h_viewer
    )
    assert missing.status_code == 404

    # Historique paginé + filtres
    history = await runs_env.client.get(_run_url(runs_env.eng_a.id), headers=h_viewer)
    assert history.status_code == 200
    assert [r["run_id"] for r in history.json()] == [run_id]
    filtered = await runs_env.client.get(
        f"{_run_url(runs_env.eng_a.id)}?status=completed", headers=h_viewer
    )
    assert len(filtered.json()) == 1
    filtered_pending = await runs_env.client.get(
        f"{_run_url(runs_env.eng_a.id)}?status=pending", headers=h_viewer
    )
    assert filtered_pending.json() == []
    bad_status = await runs_env.client.get(
        f"{_run_url(runs_env.eng_a.id)}?status=bidon", headers=h_viewer
    )
    assert bad_status.status_code == 422

    # Aucun run actif après solde
    active = await runs_env.client.get(f"{_run_url(runs_env.eng_a.id)}/active", headers=h_viewer)
    assert active.status_code == 404

    # Run actif pré-créé (service S2) : exposé par /active, avec et sans phase
    creation = await create_run(runs_env.session, runs_env.eng_a.id, PHASE_LOCAL)
    await runs_env.session.commit()
    active = await runs_env.client.get(
        f"{_run_url(runs_env.eng_a.id)}/active?phase={PHASE_LOCAL}", headers=h_viewer
    )
    assert active.status_code == 200, active.text
    assert active.json()["run_id"] == str(creation.run.id)
    assert active.json()["status"] == "pending"
    active_any = await runs_env.client.get(
        f"{_run_url(runs_env.eng_a.id)}/active", headers=h_viewer
    )
    assert active_any.status_code == 200
    assert active_any.json()["run_id"] == str(creation.run.id)
    # L'historique distingue toujours le courant du soldé (A7)
    history = await runs_env.client.get(_run_url(runs_env.eng_a.id), headers=h_viewer)
    assert {r["run_id"] for r in history.json()} == {run_id, str(creation.run.id)}


async def test_consultation_requires_auth(runs_env) -> None:
    resp = await runs_env.client.get(_run_url(runs_env.eng_a.id))
    assert resp.status_code == 401
    resp = await runs_env.client.get(f"{_run_url(runs_env.eng_a.id)}/active")
    assert resp.status_code == 401


async def test_active_on_unknown_engagement_404(runs_env) -> None:
    resp = await runs_env.client.get(
        f"{_run_url(uuid.uuid4())}/active", headers=_auth(runs_env.tokens["viewer"])
    )
    assert resp.status_code == 404


# --------------------------------------------------------------------------- #
# Chemins legacy (D04) : refus explicite en mode dynamique                   #
# --------------------------------------------------------------------------- #


async def test_legacy_network_refused_in_dynamic_mode(runs_env, monkeypatch) -> None:
    # H1 : legacy et Run API lisent la même source (`settings`, via
    # `egress_dynamic_enabled()`) — aucune surcharge `app.state` divergente.
    monkeypatch.setattr(gateway_settings, "egress_dynamic", True, raising=False)
    assert egress_dynamic_enabled() is True
    resp = await runs_env.client.post(
        f"/engagements/{runs_env.eng_a.id}/tasks/subfinder",
        headers=_auth(runs_env.tokens["analyst"]),
        json={"target": "example.com"},
    )
    assert resp.status_code == 409, resp.text
    assert "legacy" in resp.json()["detail"]
    assert (
        await _count(
            runs_env.session,
            AuditLog,
            engagement_id=runs_env.eng_a.id,
            action="task.enqueue.refused_legacy",
        )
        == 1
    )
