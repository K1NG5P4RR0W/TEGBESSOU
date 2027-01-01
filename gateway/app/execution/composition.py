"""Composition du parcours d'exécution Gateway (P1a.5.2-S4).

Assemble, en un seul endroit, les composants du chemin officiel
``API -> create_run -> RunDriver -> PhaseRunner -> AgentTask -> Arq`` :

- le service Runs (`app/services/runs.py`, S2 — primitives, inchangé) ;
- le `RunDriver` (S3 — enveloppe du PhaseRunner, inchangé dans son rôle) ;
- le `PhaseRunner` (S3) et ses dépendances (`ModuleRegistryService`,
  `AgentRegistryService`, `AgentTaskGate`, adaptateur d'exécution) ;
- l'`EgressLock` (DEC-010) construit par le lifespan ;
- l'adaptateur Arq de production (`ArqAdapter`) ou, en test, l'adaptateur
  injecté dans `app.state` (`InMemoryAdapter`).

Responsabilités préservées (conception P1a.5.0 §3.2, §11, §16/P1a.5.2) :

- l'API ne devient pas un moteur d'orchestration : elle accepte le run
  (verrou synchrone + `create_run` transactionnel) puis remet le pilotage
  au `RunDriver`, qui délègue les phases au `PhaseRunner` ;
- le Worker ne prend aucune responsabilité Gateway (DEC-008) : la
  composition ne lui donne ni session PostgreSQL ni secret ;
- une seule instance de chaque composant partagé par processus Gateway
  (verrou, adaptateur) : le lifespan les pose dans `app.state`, la
  composition les reçoit en paramètres — jamais de singleton caché ni
  d'instance concurrente créée par requête. Seuls le `PhaseRunner` et le
  `RunDriver` sont construits par run (ils portent l'état du pilotage :
  session dédiée, bail pré-acquis) ;
- le `GatewayControlLock` PostgreSQL (S1) est acquis par le lifespan
  (S5) et transmis ici : chaque PhaseRunner de production vérifie
  l'autorité (`assert_held`) avant persistance/enqueue (§7.4).

Le bail Egress est pré-acquis par la Run API avant acceptation (§11.1/A2) ;
la composition le transmet au `PhaseRunner` (`egress_lease=`) pour le
fencing des AgentTask, sans seconde acquisition ni libération (le handle
et sa libération restent à la tâche de pilotage de l'API).
"""

from __future__ import annotations

import logging
from collections.abc import Callable

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.control_lock import GatewayControlLock
from app.execution.adapter import ExecutionAdapter
from app.execution.agent_registry import AgentRegistryService
from app.execution.agent_task_gate import AgentTaskGate
from app.execution.arq_adapter import ArqAdapter
from app.execution.module_registry import ModuleRegistryService
from app.execution.phase_runner import PhaseRunner
from app.execution.run_driver import RunDriver
from app.security.egress_lock import EgressLeaseHandle, EgressLock
from app.services.egress_policy_cycle import EgressPolicyCycle

logger = logging.getLogger(__name__)


def build_phase_runner(
    session: AsyncSession,
    adapter: ExecutionAdapter,
    *,
    egress_lock: EgressLock | None = None,
    egress_lease_handle: EgressLeaseHandle | None = None,
    agent_task_gate: object | None = None,
    control_lock: GatewayControlLock | None = None,
    egress_cycle: EgressPolicyCycle | None = None,
) -> PhaseRunner:
    """PhaseRunner d'un run, avec ses dépendances résolues sur la session.

    `agent_task_gate` explicite uniquement en test (double de la porte
    d'autorisation) ; en production, le vrai `AgentTaskGate` (DEC-008).

    P1a.5.3 : `egress_cycle` (fabriqué par le lifespan UNIQUEMENT en mode
    dynamique provisionné) câble les hooks `egress_policy_activate/probe/
    revoke` du PhaseRunner — publication signée sous bail, accusé watcher,
    sonde, révocation prouvée. `None` (mode statique, provisionnement
    incomplet, tests) : comportement historique, gardes S4.1/S5 R1 en
    vigueur — aucun hook n'est inventé.
    """
    agent_registry = AgentRegistryService(session)
    gate = agent_task_gate
    if gate is None:
        gate = AgentTaskGate(session, agent_registry)
    return PhaseRunner(
        session,
        adapter,
        ModuleRegistryService(session),
        agent_registry=agent_registry,
        agent_task_gate=gate,  # type: ignore[arg-type]
        egress_lock=egress_lock,
        egress_lease=egress_lease_handle.lease if egress_lease_handle is not None else None,
        control_lock=control_lock,
        egress_policy_activate=(
            egress_cycle.activate_hook if egress_cycle is not None else None
        ),
        egress_policy_revoke=(
            egress_cycle.revoke_hook if egress_cycle is not None else None
        ),
        egress_policy_probe=(
            egress_cycle.probe_hook if egress_cycle is not None else None
        ),
    )


def build_run_driver(
    sessionmaker: async_sessionmaker[AsyncSession],
    adapter: ExecutionAdapter,
    *,
    egress_lock: EgressLock | None = None,
    egress_lease_handle: EgressLeaseHandle | None = None,
    agent_task_gate: object | None = None,
    control_lock: GatewayControlLock | None = None,
    egress_cycle: EgressPolicyCycle | None = None,
) -> RunDriver:
    """RunDriver d'un run : fabrique de PhaseRunner par session dédiée."""

    def runner_factory(session: AsyncSession) -> PhaseRunner:
        return build_phase_runner(
            session,
            adapter,
            egress_lock=egress_lock,
            egress_lease_handle=egress_lease_handle,
            agent_task_gate=agent_task_gate,
            control_lock=control_lock,
            egress_cycle=egress_cycle,
        )

    return RunDriver(sessionmaker, runner_factory)


class RunDriverFactory:
    """Fabrique par run des RunDriver (S4.4).

    Pose dans `app.state.run_driver_factory` par le lifespan. L'API
    l'appelle avec le handle du bail pré-acquis ; les tests peuvent la
    remplacer dans `app.state` par une fabrique équivalente (adaptateur
    mémoire, porte doublée) sans toucher au code de l'API.
    """

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        adapter: ExecutionAdapter,
        *,
        egress_lock: EgressLock | None = None,
        control_lock: GatewayControlLock | None = None,
        egress_cycle: EgressPolicyCycle | None = None,
    ) -> None:
        self._sessionmaker = sessionmaker
        self._adapter = adapter
        self._egress_lock = egress_lock
        self._control_lock = control_lock
        self._egress_cycle = egress_cycle

    def __call__(self, lease_handle: EgressLeaseHandle | None = None) -> RunDriver:
        return build_run_driver(
            self._sessionmaker,
            self._adapter,
            egress_lock=self._egress_lock,
            egress_lease_handle=lease_handle,
            control_lock=self._control_lock,
            egress_cycle=self._egress_cycle,
        )


def make_run_adapter() -> ArqAdapter:
    """Adaptateur d'exécution de production (Arq), pool paresseux.

    Le pool Redis d'arq est créé à la première utilisation
    (`ArqAdapter._get_pool`), jamais au démarrage : le lifespan reste
    capable de démarrer Gateway sans Redis (readiness dégradée, §health).
    """
    return ArqAdapter()


# Type de la fabrique posée dans app.state (surchageable en test).
RunDriverFactoryLike = Callable[[EgressLeaseHandle | None], RunDriver]

__all__ = [
    "RunDriverFactory",
    "RunDriverFactoryLike",
    "build_phase_runner",
    "build_run_driver",
    "make_run_adapter",
]
