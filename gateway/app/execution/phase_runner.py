"""Phase Runner — orquestration des phases et modules (P1b.2 / P1b.13).

Respecte l'ordre des modules, gère les transitions de phase,
les checkpoints humains, et utilise PostgreSQL comme source de vérité.

P1b.13 ajoute l'intégration AgentTask :
- Résolution de l'agent et sa version via AgentRegistry
- Construction AgentContext / AgentTask pour chaque module
- Vérification permissions via AgentTaskGate avant exécution
- Enqueue AgentTask via ExecutionAdapter
- Suivi événements via EventBus (task.started, task.completed, etc.)
- Gestion erreurs, annulations, dépendances, checkpoints
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, cast

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.contracts import (
    AgentContext,
    AgentResult,
    AgentResultStatus,
    AgentTask,
)
from app.agents.event_bus import EventBus
from app.core.config import EGRESS_POLICY_CYCLE_AVAILABLE
from app.core.control_lock import ControlLockLostError, GatewayControlLock
from app.execution.adapter import (
    AgentTaskNotFoundError,
    AgentTaskTimeoutError,
    ExecutionAdapter,
    JobSpec,
)
from app.execution.agent_registry import AgentRegistryService
from app.execution.agent_registry import AgentSpec as AgentRegistrySpec
from app.execution.agent_task_gate import AgentTaskGate
from app.execution.module_registry import (
    ModuleNotFoundError,
    ModuleRegistryService,
    ModuleSpec,
)
from app.execution.phase_state import (
    ACTIVE_PHASE_STATUSES,
    SETTLED_PHASE_STATUSES,
    AgentTaskRecordStatus,
    PhaseExecutionStatus,
)
from app.models.tables import (
    Checkpoint,
    Engagement,
    PhaseExecution,
    WorkflowExecution,
)
from app.security.agent_permissions import AgentPermissions
from app.security.audit import append_audit
from app.security.egress_lock import (
    EgressLeaseHandle,
    EgressLock,
    EgressLockLostError,
    EgressLockUnavailable,
    LockLease,
)
from app.services.agent_tasks import (
    finish_agent_task,
    mark_agent_task_queued,
    mark_agent_task_running,
    mark_agent_task_unknown,
)
from app.services.runs import persist_module_task

logger = logging.getLogger(__name__)


class PhaseRunnerError(Exception):
    pass


class PhaseNotFoundError(PhaseRunnerError):
    pass


class CheckpointRequiredError(PhaseRunnerError):
    """Levée quand un checkpoint humain est requis avant de continuer."""
    def __init__(self, checkpoint_id: uuid.UUID, module_id: str) -> None:
        self.checkpoint_id = checkpoint_id
        self.module_id = module_id
        super().__init__(
            f"Checkpoint humain requis pour le module {module_id} "
            f"(checkpoint {checkpoint_id})"
        )


@dataclass(frozen=True, slots=True)
class PhaseRunResult:
    """Résultat de l'exécution d'une phase."""
    phase_execution_id: uuid.UUID
    status: str  # completed | failed | paused
    completed_modules: list[str]
    failed_module: str | None
    error: str | None


class PhaseRunner:
    """Ordonnanceur de phases et modules.

    Responsabilités :
    - Charger les modules pour un agent/phase via ModuleRegistryService
    - Résoudre l'agent (AgentSpec) via AgentRegistryService
    - Respecter l'ordre (ordering + depends_on)
    - Créer/suivre PhaseExecution et WorkflowExecution en PG
    - Gérer les checkpoints humains (kind=human) et automatiques (kind=auto)
    - Pour chaque module : construire AgentTask, vérifier permissions (AgentTaskGate),
      enqueue via ExecutionAdapter, poller AgentResult, émettre événements (EventBus)
    """

    def __init__(
        self,
        session: AsyncSession,
        adapter: ExecutionAdapter,
        module_registry: ModuleRegistryService,
        *,
        agent_registry: AgentRegistryService | None = None,
        agent_task_gate: AgentTaskGate | None = None,
        event_bus: EventBus | None = None,
        allow_legacy_jobspec: bool = False,
        egress_lock: EgressLock | None = None,
        egress_lease: LockLease | None = None,
        egress_lock_lease_ms: int = 30_000,
        # P1a.5.3 : activate peut retourner un contexte de tâche (dict
        # {engagement_id, policy_version, content_hash, epoch}) stampé sur
        # les AgentTask réseau ; revoke retourne True (désactivation prouvée
        # par accusé) / False (non prouvée => rétention du verrou, A4) /
        # None (hook legacy sans accusé — comportement historique).
        egress_policy_activate: Callable[[uuid.UUID, Any], Awaitable[Any]] | None = None,
        egress_policy_revoke: Callable[[uuid.UUID, Any], Awaitable[bool | None]] | None = None,
        egress_policy_probe: Callable[[], Awaitable[bool]] | None = None,
        egress_policy_activation_timeout_seconds: float = 30.0,
        control_lock: GatewayControlLock | None = None,
        egress_policy_cycle_available: bool = EGRESS_POLICY_CYCLE_AVAILABLE,
    ) -> None:
        self._session = session
        self._adapter = adapter
        self._registry = module_registry
        self._agent_registry = agent_registry
        self._agent_task_gate = agent_task_gate
        self._event_bus = event_bus
        self._allow_legacy_jobspec = allow_legacy_jobspec
        # B5.2.1.6 : si configuré, un bail Egress exclusif borne le run
        # (acquisition avant exécution, libération après terminaison des
        # modules — l'exécution PhaseRunner est synchrone par module).
        self._egress_lock = egress_lock
        # Bail pré-acquis (P1a.5.2-S4) : quand la Run API détient déjà le
        # verrou (acquisition synchrone avant acceptation, §11.1/A2), le
        # PhaseRunner ne ré-acquiert pas et ne libère pas — il consomme le
        # bail transmis pour le fencing des AgentTask et la revérification
        # `assert_current`. La libération reste la responsabilité du
        # détenteur du handle (tâche de pilotage de la Run API).
        self._egress_lease = egress_lease
        self._egress_lock_lease_ms = egress_lock_lease_ms
        # B5.2.1.9 : cycle de vie de la politique sous le bail (DEC-010).
        # activate(engagement_id, lease) publie la politique signée de
        # l'engagement détenteur ; probe() (optionnel) confirme
        # l'activation côté sas avant le premier module (fail-closed si
        # timeout) ; revoke(...) publie la révocation signée avant la
        # libération du bail. Sans activate configuré, comportement
        # historique (l'appelant publie lui-même sous le bail).
        self._egress_policy_activate = egress_policy_activate
        self._egress_policy_revoke = egress_policy_revoke
        self._egress_policy_probe = egress_policy_probe
        self._egress_policy_activation_timeout_seconds = (
            egress_policy_activation_timeout_seconds
        )
        # Autorité de contrôle Gateway (S5, §7.4) : quand le bail est fourni
        # (composition de production), chaque exécution de module vérifie
        # `assert_held` avant tout effet. Absent = chemins de test/harnais
        # sans lifespan (comportement historique préservé).
        self._control_lock = control_lock
        # Garde réseau au point d'exécution (S5/R1) : tant que le cycle
        # complet de politique Egress (P1a.5.3) n'est pas intégré
        # (`EGRESS_POLICY_CYCLE_AVAILABLE=False`, composition de production
        # sans hooks), aucun module classé réseau — réévalué sur la
        # configuration FRAÎCHE (`load_fresh`) — n'atteint le Worker. Un
        # hook d'activation injecté (harnais B5.2.1.9) ou le flag explicite
        # d'un test de mécanique vaut cycle disponible pour CE runner.
        self._egress_policy_cycle_available = egress_policy_cycle_available or (
            egress_policy_activate is not None
        )
        self._active_lease_handle: EgressLeaseHandle | None = None
        # Contexte de tâche Egress courant (P1a.5.3 §9.4) : stampé sur les
        # AgentTask réseau quand le cycle a confirmé une activation par
        # accusé. None = pas de contexte (harnais/chemin legacy).
        self._policy_context: dict[str, Any] | None = None
        # Bail rétenu (A4 §10.3) : révocation non prouvée en fin de run,
        # verrou CONSERVÉ (watchdog vivant) en attente de récupération
        # contrôlée (revoke-retry opérateur / réconciliateur P1a.5.4).
        self._retained_lease_handle: EgressLeaseHandle | None = None

    async def _activate_policy(self, engagement_id: uuid.UUID, lease: Any) -> None:
        """Appel du hook d'activation + mémorisation du contexte de tâche
        retourné (P1a.5.3 §9.4). Un hook legacy retournant None laisse le
        contexte vide (pas de sonde politique côté worker — limite
        documentée, le chemin de production stroke toujours le contexte)."""
        context = await self._egress_policy_activate(engagement_id, lease)  # type: ignore[misc]
        if isinstance(context, dict):
            self._policy_context = dict(context)

    async def _revoke_quietly(self, engagement_id: uuid.UUID, lease: Any) -> None:
        """Révocation en fin de run sans jamais masquer le résultat : le
        contrat P1a.5.3 (True/False) est journalisé ; la persistance de
        l'état de révocation (confirmé/incident) relève du hook/cycle."""
        if self._egress_policy_revoke is None:
            return
        try:
            confirmed = await self._egress_policy_revoke(engagement_id, lease)
            if confirmed is False:
                logger.error(
                    "egress.policy.revocation_unconfirmed engagement=%s — "
                    "l'état de révocation persisté gate la libération (A4)",
                    engagement_id,
                )
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "révocation Egress en fin de run échouée (engagement=%s) : %s",
                engagement_id,
                exc,
            )

    def _assert_control_held(self) -> None:
        """Autorité Gateway effective avant tout effet sensible (S5/§7.4)."""
        if self._control_lock is None:
            return
        try:
            self._control_lock.assert_held()
        except ControlLockLostError as exc:
            raise PhaseRunnerError(
                "autorité de contrôle Gateway perdue — exécution refusée "
                f"(fail-closed, S5) : {exc}"
            ) from exc

    async def _fresh_module_spec(self, module: ModuleSpec) -> ModuleSpec:
        """Recharge la spécification du module depuis PostgreSQL (S5/R1).

        Sur le chemin réel (session SQLAlchemy), la configuration relue
        fait foi pour la classification réseau comme pour l'exécution :
        une modification de `config_json` postérieure au chargement de
        phase (ou au contrôle de la Run API) est donc vue au point
        d'exécution. Module introuvable/inactif au rechargement = refus
        fail-closed. Sur les doubles de test sans session réelle, la
        spécification fournie est conservée (aucune DB à relire).
        """
        if not isinstance(self._session, AsyncSession):
            return module
        loader = getattr(self._registry, "load_fresh", None)
        if not callable(loader):
            return module
        try:
            # `load_fresh` est typé `(str) -> Awaitable[ModuleSpec]` ; le
            # getattr défensif (doubles de test) perd l'annotation : le
            # résultat est recasté au type déclaré.
            return cast("ModuleSpec", await loader(module.id))
        except ModuleNotFoundError as exc:
            raise PhaseRunnerError(
                f"module {module.id} introuvable au rechargement avant exécution "
                f"(fail-closed, S5/R1) : {exc}"
            ) from exc

    def _assert_network_allowed(self, module: ModuleSpec) -> None:
        """Classification réseau réévaluée au point d'exécution (S5/R1).

        Réutilise l'unique mécanisme centralisé `ModuleSpec.requires_network`
        (fail-closed : attestation absente/ambiguë/non booléenne =
        réseau ; les surcharges d'activation ne reclassifient jamais).
        Tant que le cycle Egress complet (P1a.5.3) n'est pas disponible
        pour ce runner, un module réseau est refusé AVANT création/
        enqueue d'AgentTask — la garde de la Run API (S4.1) ne suffit pas
        pour les appels internes (RunDriver direct, checkpoint, harnais).
        """
        if self._egress_policy_cycle_available:
            return
        if module.requires_network:
            raise PhaseRunnerError(
                f"module réseau {module.id} refusé au point d'exécution : "
                "classification requires_network (config fraîche) positive et "
                "cycle complet de politique Egress (P1a.5.3) indisponible "
                "(fail-closed, S5/R1)"
            )

    async def run_phase_for_run(self, run_id: uuid.UUID) -> PhaseRunResult:
        """Exécute un run persistant existant (chemin RunDriver, P1a.5.2-S3).

        Charge la `PhaseExecution` par identifiant et la délègue à
        `run_phase` avec le run fourni : la `WorkflowExecution` du run
        (D-07, créée par `services/runs.create_run`) est réutilisée —
        aucune `WorkflowExecution` par phase n'est créée. Un run soldé
        (§4.2) ou `interrupted` (reprise rapide interdite, Q-01) est
        refusé fail-closed : jamais ré-ouvert, jamais relancé.
        """
        run = await self._session.get(PhaseExecution, run_id)
        if run is None:
            raise PhaseNotFoundError(f"Run {run_id} introuvable")
        status = PhaseExecutionStatus(run.status)
        if status in SETTLED_PHASE_STATUSES:
            raise PhaseRunnerError(
                f"run {run_id} soldé ({run.status}) — réouverture interdite (§4.2)"
            )
        if status is PhaseExecutionStatus.INTERRUPTED:
            raise PhaseRunnerError(
                f"run {run_id} interrompu — reprise rapide interdite par défaut "
                "(§6.4.1, Q-01) : reprise explicite par successeur requise"
            )
        engagement = await self._session.get(Engagement, run.engagement_id)
        if engagement is None:
            raise PhaseNotFoundError(f"Engagement {run.engagement_id} introuvable")
        return await self.run_phase(
            engagement_id=run.engagement_id,
            phase_name=run.phase,
            mode=engagement.mode,
            methodology_version=run.methodology_version,
            run=run,
        )

    async def run_phase(
        self,
        engagement_id: uuid.UUID,
        phase_name: str,
        *,
        mode: str,
        methodology_version: str | None = None,
        run: PhaseExecution | None = None,
    ) -> PhaseRunResult:
        """Run de phase borné par le verrou Egress si configuré (B5.2.1.6).

        Sans verrou configuré : comportement historique inchangé. Avec
        verrou : acquisition exclusive avant toute exécution (refus
        fail-closed si détenu par un autre engagement ou Redis
        indisponible), watchdog actif pendant le run, libération
        conditionnelle uniquement après terminaison synchrone des modules
        (drain naturel séquentiel du PhaseRunner). Si un cycle de vie de
        politique est injecté (B5.2.1.9), la publication signée de
        l'engagement détenteur a lieu sous ce même bail, avant le premier
        module (activation confirmée par probe si configurée), et la
        révocation signée précède la libération du bail.
        """
        if self._egress_lease is not None:
            # Bail pré-acquis par la Run API (S4) : ni acquisition (déjà
            # détenu — une seconde acquisition serait refusée), ni
            # libération (le handle appartient à la tâche de pilotage).
            # Le fencing est porté par _active_lease_handle et revérifié
            # avant chaque module via _assert_egress_lease_current.
            # P1a.5.3 : quand le cycle de politique est câblé (hooks
            # injectés par la composition), il court SOUS ce bail —
            # publication signée + accusé watcher avant le premier module,
            # révocation prouvée avant la fin. La libération du verrou
            # reste la responsabilité du pilote de la Run API, qui gate
            # sur l'état de révocation persisté (A4/M9).
            self._active_lease_handle = EgressLeaseHandle(lease=self._egress_lease)
            activate_attempted = False
            activation_error: Exception | None = None
            try:
                if self._egress_policy_activate is not None:
                    activate_attempted = True
                    try:
                        await self._activate_policy(engagement_id, self._egress_lease)
                        await self._await_policy_activation()
                    except Exception as exc:  # noqa: BLE001 — wrap en refus borné
                        activation_error = exc
                if activation_error is None:
                    try:
                        return await self._run_phase_inner(
                            engagement_id,
                            phase_name,
                            mode=mode,
                            methodology_version=methodology_version,
                            run=run,
                        )
                    finally:
                        if activate_attempted and self._egress_policy_revoke is not None:
                            await self._revoke_quietly(engagement_id, self._egress_lease)
                else:
                    # Échec d'activation : la politique a pu être publiée —
                    # la révocation est tentée avant tout refus (A4), le
                    # cycle court-circuite si rien n'a été publié.
                    if activate_attempted and self._egress_policy_revoke is not None:
                        await self._revoke_quietly(engagement_id, self._egress_lease)
                    raise PhaseRunnerError(
                        f"activation de la politique Egress refusée (fail-closed) : "
                        f"{activation_error}"
                    ) from activation_error
            finally:
                self._active_lease_handle = None
                self._policy_context = None
        if self._egress_lock is None:
            return await self._run_phase_inner(
                engagement_id,
                phase_name,
                mode=mode,
                methodology_version=methodology_version,
                run=run,
            )
        self._egress_lock.set_event_callback(self._audit_lock_event)
        try:
            handle = await self._egress_lock.acquire_with_watchdog(
                engagement_id, lease_ms=self._egress_lock_lease_ms
            )
        except EgressLockUnavailable as exc:
            raise PhaseRunnerError(
                "verrou Egress indisponible (fail-closed), run refusé"
            ) from exc
        if handle is None:
            raise PhaseRunnerError(
                "verrou Egress détenu par un autre engagement, run refusé (séquentialité v1)"
            )
        self._active_lease_handle = handle
        activate_attempted = False
        lease_activation_error: Exception | None = None
        try:
            if self._egress_policy_activate is not None:
                activate_attempted = True
                try:
                    await self._activate_policy(engagement_id, handle.lease)
                    await self._await_policy_activation()
                except Exception as exc:  # noqa: BLE001 — wrap en refus borné
                    lease_activation_error = exc
            if lease_activation_error is None:
                return await self._run_phase_inner(
                    engagement_id,
                    phase_name,
                    mode=mode,
                    methodology_version=methodology_version,
                    run=run,
                )
            raise PhaseRunnerError(
                f"activation de la politique Egress refusée (fail-closed) : "
                f"{lease_activation_error}"
            ) from lease_activation_error
        finally:
            self._active_lease_handle = None
            self._policy_context = None
            retain_lock = False
            if activate_attempted and self._egress_policy_revoke is not None:
                try:
                    confirmed = await self._egress_policy_revoke(engagement_id, handle.lease)
                    # Contrat P1a.5.3 : True = désactivation prouvée par
                    # accusé ; False = non prouvée => rétention (A4) ; None =
                    # hook legacy sans accusé (comportement historique
                    # préservé pour les harnais).
                    retain_lock = confirmed is False
                except Exception as exc:  # noqa: BLE001
                    # A4 (P1a.5.3) : un échec de révocation n'est JAMAIS un
                    # succès — le verrou est CONSERVÉ (rétention volontaire
                    # §10.3) tant que la désactivation n'est pas prouvée.
                    logger.error(
                        "révocation Egress en fin de run échouée (engagement=%s) : %s",
                        engagement_id,
                        exc,
                    )
                    retain_lock = True
            if retain_lock:
                logger.error(
                    "egress.lock.retained engagement=%s epoch=%s — révocation "
                    "non prouvée, verrou conservé (A4, P1a.5.3)",
                    engagement_id,
                    handle.lease.epoch,
                )
                self._retained_lease_handle = handle
            else:
                await self._egress_lock.release(handle)

    async def _await_policy_activation(self) -> None:
        """Attend la confirmation d'activation du sas (probe optionnelle).

        Sans probe configurée, retour immédiat (comportement historique) :
        le sas refuse tout trafic tant que la politique n'est pas active,
        donc l'absence de confirmation est un délai, jamais une ouverture.
        Avec probe : timeout borné, dépassement = fail-closed.
        """
        if self._egress_policy_probe is None:
            return
        deadline = asyncio.get_running_loop().time() + (
            self._egress_policy_activation_timeout_seconds
        )
        while asyncio.get_running_loop().time() < deadline:
            if await self._egress_policy_probe():
                return
            await asyncio.sleep(0.5)
        raise PhaseRunnerError(
            "activation de la politique Egress non confirmée par le sas "
            f"(délai {self._egress_policy_activation_timeout_seconds}s dépassé), "
            "run refusé (fail-closed)"
        )

    async def _audit_lock_event(self, event: str, engagement_id: uuid.UUID, epoch: int) -> None:
        try:
            await append_audit(
                self._session,
                action=event,
                engagement_id=engagement_id,
                params={"epoch": epoch},
            )
            await self._session.flush()
        except Exception:  # noqa: BLE001
            # L'audit ne doit jamais masquer ni casser le verrou lui-même.
            return

    def _effective_lease_handle(self) -> EgressLeaseHandle | None:
        """Handle actif, ou bail pré-acquis (S4) pas encore installé par
        `run_phase` (appels directs tests/harnais) — même autorité."""
        if self._active_lease_handle is not None:
            return self._active_lease_handle
        if self._egress_lease is not None:
            return EgressLeaseHandle(lease=self._egress_lease)
        return None

    async def _assert_egress_lease_current(
        self, module: ModuleSpec | None = None
    ) -> None:
        handle = self._effective_lease_handle()
        # DEC-013 TC-2/TC-6 (G4 refermé) : un module classé réseau qui a
        # franchi la garde cycle (S5/R1) doit porter un bail ACTIF —
        # l'absence de handle n'est plus un no-op silencieux. Sans cycle
        # disponible, `_assert_network_allowed` a déjà refusé le réseau ;
        # cette garde couvre le runner à cycle disponible (harnais,
        # hooks injectés, futur câblage V1-E2) sans dépendre d'une constante.
        if (
            module is not None
            and module.requires_network
            and self._egress_policy_cycle_available
            and handle is None
        ):
            logger.warning(
                "egress.fencing.refused component=PhaseRunner._assert_egress_lease_current "
                "module=%s reason=network_module_without_lease_handle",
                module.id,
            )
            raise PhaseRunnerError(
                f"module réseau {module.id} sans bail Egress actif : "
                "fencing requis avant tout enqueue (DEC-013, fail-closed)"
            )
        if handle is None or self._egress_lock is None:
            return
        if handle.is_lost:
            raise PhaseRunnerError(
                "bail Egress perdu pendant le run (fail-closed), exécution interrompue"
            )
        try:
            await self._egress_lock.assert_current(handle.lease)
        except (EgressLockLostError, EgressLockUnavailable) as exc:
            raise PhaseRunnerError(
                f"bail Egress non courant, exécution interrompue : {exc}"
            ) from exc

    async def _run_phase_inner(
        self,
        engagement_id: uuid.UUID,
        phase_name: str,
        *,
        mode: str,
        methodology_version: str | None = None,
        run: PhaseExecution | None = None,
    ) -> PhaseRunResult:
        """Exécute une phase complète pour un engagement.

        Args:
            engagement_id: UUID de l'engagement.
            phase_name: Nom de la phase (ex: "recon", "scan").
            mode: Mode de l'engagement (pentest, bug_bounty, ctf, audit_code).
            methodology_version: Version de la méthodologie (ex: "2026.08").

        Returns:
            PhaseRunResult avec le statut final.
        """
        # 1. Vérifier/charger l'engagement
        engagement = await self._session.get(Engagement, engagement_id)
        if engagement is None:
            raise PhaseNotFoundError(f"Engagement {engagement_id} introuvable")

        # 2. Résoudre le run et sa WorkflowExecution (P1a.5.2-S3, R1/D-07).
        #    Chemin RunDriver (`run` fourni) : le run persistant et SA
        #    WorkflowExecution de niveau run sont réutilisés tels quels.
        #    Chemin direct/harnais : sélection du run ACTIF uniquement
        #    (statuts actifs §4.1 — jamais une exécution soldée), sinon
        #    création d'un nouveau run + sa WorkflowExecution unique.
        if run is not None:
            if run.engagement_id != engagement_id or run.phase != phase_name:
                raise PhaseRunnerError(
                    "run incohérent avec la phase demandée "
                    f"(run engagement={run.engagement_id} phase={run.phase!r}, "
                    f"demandé engagement={engagement_id} phase={phase_name!r})"
                )
            phase_exec = run
            workflow_exec = await self._get_or_create_workflow_execution(
                phase_exec, engagement_id, phase_name, methodology_version
            )
        else:
            phase_exec = await self._get_or_create_phase_execution(
                engagement_id, phase_name, methodology_version
            )
            workflow_exec = await self._get_or_create_workflow_execution(
                phase_exec, engagement_id, phase_name, methodology_version
            )

        # 3. Marquer comme running
        phase_exec.status = "running"
        workflow_exec.status = "running"
        phase_exec.started_at = datetime.now(UTC)
        phase_exec.methodology_version = methodology_version
        await self._session.flush()

        # 4. Charger les modules pour cet agent/phase
        modules = await self._registry.load_all(agent=phase_name)
        modules = self._registry.filter_by_mode(modules, engagement.mode)

        # Appliquer les surcharges engagement_modules
        enabled_overrides = await self._get_engagement_module_overrides(engagement_id)
        modules = self._registry.filter_enabled_for_engagement(modules, enabled_overrides)

        if not modules:
            phase_exec.status = "completed"
            phase_exec.completed_at = datetime.now(UTC)
            workflow_exec.status = "completed"
            workflow_exec.completed_at = datetime.now(UTC)
            await self._session.commit()
            return PhaseRunResult(
                phase_execution_id=phase_exec.id,
                status="completed",
                completed_modules=[],
                failed_module=None,
                error=None,
            )

        # Déterminer le mode d'exécution : AgentTask (P1b.13) ou legacy JobSpec.
        # Le chemin legacy est fail-closed et doit être explicitement activé pour les tests.
        if self._agent_registry is not None and self._agent_task_gate is not None:
            use_agent_task = True
        elif self._allow_legacy_jobspec:
            use_agent_task = False
        else:
            raise PhaseRunnerError(
                "Exécution refusée: AgentRegistry et AgentTaskGate sont requis "
                "(chemin legacy JobSpec désactivé)"
            )

        if use_agent_task:
            # 5. Résoudre l'agent pour cette phase (depuis le workflow ou par défaut phase_name)
            agent_spec = await self._resolve_agent_for_phase(phase_name)
            if agent_spec is None:
                # Fallback : utiliser le phase_name comme agent_id
                agent_id = phase_name
            else:
                agent_id = agent_spec.id

            # 6. Résoudre l'ordre d'exécution
            module_ids = [m.id for m in modules]
            try:
                ordered_ids = self._registry.resolve_order(module_ids)
            except Exception as e:
                phase_exec.status = "failed"
                phase_exec.error = f"Erreur résolution ordre: {e}"
                phase_exec.completed_at = datetime.now(UTC)
                await self._session.commit()
                raise

            ordered_modules = [self._registry._cache[mid] for mid in ordered_ids]

            # 7. (D-07) WorkflowExecution du run résolue au préambule —
            #    aucune WorkflowExecution par phase n'est créée ici.
            workflow_exec.context = {
                "phase": phase_name,
                "module_count": len(ordered_modules),
                "agent_id": agent_id,
            }
            if workflow_exec.started_at is None:
                workflow_exec.started_at = datetime.now(UTC)
            await self._session.flush()

            # 8. Exécuter les modules dans l'ordre via AgentTask
            completed = []
            failed_module = None
            error = None

            for module in ordered_modules:
                # Mettre à jour le workflow
                workflow_exec.current_module = module.id
                await self._session.flush()

                # Vérifier checkpoint humain avant ce module
                checkpoint = await self._check_human_checkpoint(
                    engagement_id, phase_exec.id, workflow_exec.id, module.id
                )
                if checkpoint:
                    # Marquer phase et workflow en pause
                    phase_exec.status = "paused"
                    workflow_exec.status = "paused"
                    await self._session.commit()
                    raise CheckpointRequiredError(checkpoint.id, module.id)

                # Exécuter le module via AgentTask
                try:
                    await self._execute_module_as_agent_task(
                        engagement_id=engagement_id,
                        phase_name=phase_name,
                        agent_id=agent_id,
                        agent_spec=agent_spec,
                        module=module,
                        workflow_execution_id=workflow_exec.id,
                        phase_exec=phase_exec,
                    )
                    completed.append(module.id)
                    workflow_exec.completed_modules = completed
                    await self._session.flush()

                    # Checkpoint automatique après module réussi
                    await self._create_auto_checkpoint(
                        engagement_id, phase_exec.id, workflow_exec.id, module.id
                    )

                except Exception as e:
                    failed_module = module.id
                    error = str(e)
                    workflow_exec.failed_module = module.id
                    workflow_exec.error = error
                    await self._session.flush()
                    break
        else:
            # Legacy path: exécuter via JobSpec (outils directs)
            module_ids = [m.id for m in modules]
            try:
                ordered_ids = self._registry.resolve_order(module_ids)
            except Exception as e:
                phase_exec.status = "failed"
                phase_exec.error = f"Erreur résolution ordre: {e}"
                phase_exec.completed_at = datetime.now(UTC)
                await self._session.commit()
                raise

            ordered_modules = [self._registry._cache[mid] for mid in ordered_ids]

            # (D-07) WorkflowExecution du run résolue au préambule.
            workflow_exec.context = {
                "phase": phase_name,
                "module_count": len(ordered_modules),
            }
            if workflow_exec.started_at is None:
                workflow_exec.started_at = datetime.now(UTC)
            await self._session.flush()

            completed = []
            failed_module = None
            error = None

            for module in ordered_modules:
                workflow_exec.current_module = module.id
                await self._session.flush()

                checkpoint = await self._check_human_checkpoint(
                    engagement_id, phase_exec.id, workflow_exec.id, module.id
                )
                if checkpoint:
                    phase_exec.status = "paused"
                    workflow_exec.status = "paused"
                    await self._session.commit()
                    raise CheckpointRequiredError(checkpoint.id, module.id)

                try:
                    await self._execute_module(
                        engagement_id=engagement_id,
                        phase_name=phase_name,
                        module=module,
                        workflow_execution_id=workflow_exec.id,
                    )
                    completed.append(module.id)
                    workflow_exec.completed_modules = completed
                    await self._session.flush()

                    await self._create_auto_checkpoint(
                        engagement_id, phase_exec.id, workflow_exec.id, module.id
                    )

                except Exception as e:
                    failed_module = module.id
                    error = str(e)
                    workflow_exec.failed_module = module.id
                    workflow_exec.error = error
                    await self._session.flush()
                    break

        # 9. Finaliser
        if failed_module:
            phase_exec.status = "failed"
            phase_exec.error = error
            workflow_exec.status = "failed"
        else:
            phase_exec.status = "completed"
            workflow_exec.status = "completed"

        phase_exec.completed_at = datetime.now(UTC)
        workflow_exec.completed_at = datetime.now(UTC)
        await self._session.commit()

        return PhaseRunResult(
            phase_execution_id=phase_exec.id,
            status=phase_exec.status,
            completed_modules=completed,
            failed_module=failed_module,
            error=error,
        )

    async def approve_checkpoint_and_continue(
        self,
        engagement_id: uuid.UUID,
        checkpoint_id: uuid.UUID,
        validator_id: uuid.UUID,
        approved: bool,
        notes: str | None = None,
    ) -> PhaseRunResult:
        """Approuve un checkpoint humain et continue l'exécution.

        À appeler après CheckpointRequiredError si approved=True.
        """
        checkpoint = await self._session.get(Checkpoint, checkpoint_id)
        if checkpoint is None:
            raise PhaseRunnerError(f"Checkpoint {checkpoint_id} introuvable")

        if checkpoint.status != "pending":
            raise PhaseRunnerError(f"Checkpoint déjà traité: {checkpoint.status}")

        if not approved:
            checkpoint.status = "rejected"
            checkpoint.validated_at = datetime.now(UTC)
            checkpoint.notes = notes
            # Marquer phase et workflow comme failed
            if checkpoint.phase_execution_id:
                pe = await self._session.get(PhaseExecution, checkpoint.phase_execution_id)
                if pe:
                    pe.status = "failed"
                    pe.error = "Checkpoint humain rejeté"
                    pe.completed_at = datetime.now(UTC)
            if checkpoint.workflow_execution_id:
                we = await self._session.get(WorkflowExecution, checkpoint.workflow_execution_id)
                if we:
                    we.status = "failed"
                    we.error = "Checkpoint humain rejeté"
                    we.completed_at = datetime.now(UTC)
            await self._session.commit()
            raise PhaseRunnerError("Checkpoint rejeté par l'humain")

        checkpoint.status = "approved"
        checkpoint.validated_at = datetime.now(UTC)
        checkpoint.validator_id = validator_id
        checkpoint.notes = notes

        # Relancer la phase depuis le module suivant
        engagement = await self._session.get(Engagement, engagement_id)
        if engagement is None:
            raise PhaseRunnerError("Engagement introuvable")

        return await self.run_phase(
            engagement_id=engagement_id,
            phase_name=engagement.current_phase or "recon",
            mode=engagement.mode,
        )

    # --- Méthodes privées ---

    async def _resolve_agent_for_phase(self, phase_name: str) -> AgentRegistrySpec | None:
        """Résout l'AgentSpec pour une phase donnée."""
        if self._agent_registry is None:
            return None
        try:
            # Essayer de charger l'agent par son ID (ex: "recon", "scan")
            return await self._agent_registry.get_latest_active(phase_name)
        except Exception:
            return None

    async def _get_or_create_phase_execution(
        self,
        engagement_id: uuid.UUID,
        phase_name: str,
        methodology_version: str | None,
    ) -> PhaseExecution:
        """Sélectionne le run ACTIF de (engagement, phase) ou en crée un (R1-S3).

        Filtre explicitement sur les statuts actifs (§4.1 : pending/
        running/paused/interrupted) — même sémantique que
        `services/runs.get_active_run` : une exécution soldée n'est
        JAMAIS sélectionnée ni ré-ouverte ; l'historique est préservé
        (A7). L'index partiel unique v007 garantit au plus un run actif.
        Sans run actif, un nouveau run est créé (attempt = max+1) ; sa
        WorkflowExecution unique (D-07) est créée/liee par
        `_get_or_create_workflow_execution`. Le chemin nominal reste
        `services/runs.create_run` via la Run API/RunDriver (S4) ; ce
        repli préserve les harnais directs existants sans rollback de
        la transaction appelante (réserve R2 de S2).
        """
        active_values = [status.value for status in ACTIVE_PHASE_STATUSES]
        stmt = (
            select(PhaseExecution)
            .where(
                PhaseExecution.engagement_id == engagement_id,
                PhaseExecution.phase == phase_name,
                PhaseExecution.status.in_(active_values),
            )
            .order_by(PhaseExecution.created_at.desc())
        )
        result = await self._session.execute(stmt)
        rows = result.scalars().all()
        if rows:
            return rows[0]

        attempt_value = (
            await self._session.execute(
                select(func.coalesce(func.max(PhaseExecution.attempt), 0)).where(
                    PhaseExecution.engagement_id == engagement_id,
                    PhaseExecution.phase == phase_name,
                )
            )
        ).scalar_one_or_none()
        attempt = int(attempt_value) + 1 if isinstance(attempt_value, int) else 1
        phase_exec = PhaseExecution(
            engagement_id=engagement_id,
            phase=phase_name,
            methodology_version=methodology_version,
            status="pending",
            attempt=attempt,
        )
        self._session.add(phase_exec)
        await self._session.flush()
        return phase_exec

    async def _get_or_create_workflow_execution(
        self,
        phase_exec: PhaseExecution,
        engagement_id: uuid.UUID,
        phase_name: str,
        methodology_version: str | None,
    ) -> WorkflowExecution:
        """Retourne LA WorkflowExecution du run (D-07 : une par run).

        Si le run référence déjà sa WorkflowExecution (cas nominal
        `create_run` S2), elle est chargée et réutilisée — aucune
        seconde ligne n'est créée. Sinon (runs legacy/harnais), elle
        est créée une fois et liée au run.
        """
        if phase_exec.workflow_execution_id is not None:
            existing = await self._session.get(
                WorkflowExecution, phase_exec.workflow_execution_id
            )
            if existing is not None:
                return existing
        workflow_exec = WorkflowExecution(
            id=uuid.uuid4(),
            engagement_id=engagement_id,
            workflow_id=phase_name,
            version=methodology_version or "unknown",
            status="pending",
        )
        self._session.add(workflow_exec)
        await self._session.flush()
        phase_exec.workflow_execution_id = workflow_exec.id
        await self._session.flush()
        return workflow_exec

    async def _get_engagement_module_overrides(self, engagement_id: uuid.UUID) -> dict[str, bool]:
        from app.models.tables import EngagementModule
        stmt = select(EngagementModule).where(EngagementModule.engagement_id == engagement_id)
        result = await self._session.execute(stmt)
        return {row.module_id: row.enabled for row in result.scalars().all()}

    async def _check_human_checkpoint(
        self,
        engagement_id: uuid.UUID,
        phase_exec_id: uuid.UUID,
        workflow_exec_id: uuid.UUID,
        module_id: str,
    ) -> Checkpoint | None:
        """Vérifie si un checkpoint humain est requis avant ce module."""
        module = await self._registry.get(module_id)
        if not module.llm_step:
            return None

        # Vérifier s'il y a déjà un checkpoint pour ce module
        stmt = select(Checkpoint).where(
            Checkpoint.engagement_id == engagement_id,
            Checkpoint.module_id == module_id,
            Checkpoint.kind == "human",
        )
        result = await self._session.execute(stmt)
        existing = result.scalar_one_or_none()
        if existing:
            if existing.status == "approved":
                return None  # Déjà validé
            return existing  # En attente

        # Créer le checkpoint
        checkpoint = Checkpoint(
            engagement_id=engagement_id,
            phase_execution_id=phase_exec_id,
            workflow_execution_id=workflow_exec_id,
            kind="human",
            module_id=module_id,
            status="pending",
            context={"reason": "llm_step_required", "module_title": module.title},
        )
        self._session.add(checkpoint)
        await self._session.flush()
        return checkpoint

    async def _create_auto_checkpoint(
        self,
        engagement_id: uuid.UUID,
        phase_exec_id: uuid.UUID,
        workflow_exec_id: uuid.UUID,
        module_id: str,
    ) -> Checkpoint:
        """Crée un checkpoint automatique après un module réussi."""
        checkpoint = Checkpoint(
            engagement_id=engagement_id,
            phase_execution_id=phase_exec_id,
            workflow_execution_id=workflow_exec_id,
            kind="auto",
            module_id=module_id,
            status="approved",
            validated_at=datetime.now(UTC),
            context={"reason": "module_completed"},
        )
        self._session.add(checkpoint)
        await self._session.flush()
        return checkpoint

    async def _load_scope_targets(self, engagement_id: uuid.UUID) -> list[str]:
        """Charge les cibles in_scope de l'engagement via AgentTaskGate."""
        gate = self._agent_task_gate
        if gate is None:
            return []
        loader = getattr(gate, "load_scope_rules", None)
        if not callable(loader):
            return []
        try:
            raw_rules: Any = await loader(engagement_id)
        except Exception:
            return []
        if not isinstance(raw_rules, list | tuple):
            return []
        targets: list[str] = []
        for rule in raw_rules:
            if getattr(rule, "disposition", None) != "in_scope":
                continue
            value = getattr(rule, "value", None)
            if isinstance(value, str) and value.strip():
                cleaned = value.strip()
                if cleaned not in targets:
                    targets.append(cleaned)
        return targets

    async def _load_scope_config(self, engagement_id: uuid.UUID) -> Any:
        """ScopeConfig effectif (allowed + excluded) pour le contexte agent.

        Le worker n'a pas de DB (DEC-008) : c'est ici, seul détenteur de la
        session, que le scope de l'engagement est résolu et injecté dans le
        contexte Redis de la tâche (B5.2.1.9).
        """
        from app.agents.contracts import ScopeConfig

        gate = self._agent_task_gate
        allowed: list[str] = []
        excluded: list[str] = []
        if gate is not None:
            loader = getattr(gate, "load_scope_rules", None)
            if callable(loader):
                try:
                    raw_rules: Any = await loader(engagement_id)
                except Exception:
                    raw_rules = []
                if isinstance(raw_rules, list | tuple):
                    for rule in raw_rules:
                        disposition = getattr(rule, "disposition", None)
                        value = getattr(rule, "value", None)
                        if not (isinstance(value, str) and value.strip()):
                            continue
                        cleaned = value.strip()
                        if disposition == "in_scope" and cleaned not in allowed:
                            allowed.append(cleaned)
                        elif (
                            disposition in ("exclusion", "out_of_scope")
                            and cleaned not in excluded
                        ):
                            excluded.append(cleaned)
        return ScopeConfig(
            engagement_id=engagement_id,
            allowed_targets=allowed,
            excluded_targets=excluded,
        )

    async def _execute_module_as_agent_task(
        self,
        engagement_id: uuid.UUID,
        phase_name: str,
        agent_id: str,
        agent_spec: AgentRegistrySpec | None,
        module: ModuleSpec,
        workflow_execution_id: uuid.UUID,
        phase_exec: PhaseExecution | None = None,
    ) -> None:
        """Exécute un module comme AgentTask via l'adaptateur d'exécution.

        Étapes P1b.13 + persistance P1a.5.2-S3 :
        1. Construire AgentTask avec module_id, input, context_ref
        2. (S3, chemin réel) Persister la ligne agent_task et COMMIT
           avant tout enqueue ; rejeu idempotent sans ré-exécution
        3. Vérifier permissions via AgentTaskGate (une seule autorisation)
        4. Construire AgentContext (permissions + scope PG injectés)
        5. Publier event task.started via EventBus
        6. Enqueue AgentTask via adapter.enqueue_agent_task()
           (job_id = identifiant persistant de la ligne)
        7. Poller AgentResult via adapter.get_agent_result()
        8. Publier event task.completed/failed via EventBus
        9. Traiter le résultat (assets persistés) et clôturer la ligne
        """
        # S5 : autorité de contrôle + classification réseau réévaluées sur
        # la configuration FRAÎCHE, avant toute persistance/enqueue — une
        # modification de `config_json` postérieure aux contrôles amont
        # (Run API, chargement de phase) ne peut pas lancer un module
        # réseau vers le Worker tant que P1a.5.3 n'est pas intégré.
        self._assert_control_held()
        module = await self._fresh_module_spec(module)
        self._assert_network_allowed(module)
        # Fencing B5.2.1.6 : refuser tout enqueue si le bail est perdu.
        await self._assert_egress_lease_current(module)
        # 1. Construire context_ref déterministe pour la tâche
        # (format: agentctx:{engagement_id}:{agent_id}:{task_id})
        # On génère d'abord l'ID de tâche pour avoir le context_ref
        task_id = uuid.uuid4()
        context_ref = AgentContext.reference_for(engagement_id, agent_id, task_id)

        # 2. Construire l'input pour la tâche (scope, cible, config module, résultats précédents)
        scope_targets = await self._load_scope_targets(engagement_id)
        task_input: dict[str, Any] = {
            "module_id": module.id,
            "module_title": module.title,
            "module_config": module.config_json,
            "phase": phase_name,
        }
        if scope_targets:
            task_input["target"] = scope_targets[0]
            task_input["targets"] = scope_targets
        # DEC-013 TC-1 : classification portée par la tâche, dérivée de la
        # config FRAÎCHE (`ModuleSpec.requires_network`, C-R1a) — jamais un
        # booléen libre de l'appelant. L'adaptateur et le worker la
        # RECALCULENT (défense en profondeur) ; ce stamp sert à la
        # traçabilité (TC-7).
        task_input["egress_requires_network"] = bool(module.requires_network)
        # Propagation du fencing vers le worker (vérification worker = B5.2.1.7).
        _handle = self._effective_lease_handle()
        if _handle is not None:
            task_input["egress_fencing"] = {
                "engagement_id": str(engagement_id),
                "epoch": _handle.lease.epoch,
                "token": _handle.lease.token,
            }
        if self._policy_context is not None:
            # P1a.5.3 §9.4 (C3) : contexte de politique lié à l'activation
            # confirmée par accusé — le worker revérifie l'existence et la
            # cohérence de la clé informative avant tout sous-processus
            # réseau. Jamais une autorité : le fencing et la politique
            # signée font foi.
            task_input["egress_policy"] = dict(self._policy_context)

        # 3. Construire l'AgentTask finale avec l'ID et context_ref pré-générés
        task = AgentTask(
            id=task_id,
            engagement_id=engagement_id,
            agent_id=agent_id,
            agent_version=agent_spec.version if agent_spec else None,
            phase=phase_name,
            module_id=module.id,
            input=task_input,
            context_ref=context_ref,
            token_budget=(
                int(agent_spec.permissions.get("llm_budget_usd", 10) * 1000)
                if agent_spec
                else 10000
            ),
            timeout_ms=module.config_json.get("timeout_ms", 60_000),
            priority=0,
            depends_on=[],  # TODO: résoudre depends_on entre modules
        )

        # 4. Persistance PostgreSQL AVANT enqueue (P1a.5.2-S3, §7.1-4 :
        #    « écrit d'abord, enfile ensuite »). Sur le chemin réel
        #    (session SQLAlchemy + run fourni par run_phase), la ligne
        #    agent_task est COMMITée avant tout enqueue Arq, rattachée à
        #    la WorkflowExecution du run (D-07). Rejeu idempotent :
        #    ligne `done`/`skipped` -> jamais ré-exécutée ; ligne
        #    `queued`/`running` -> réattache par poll seul (aucun
        #    ré-enqueue) ; ligne `pending` (jamais enfilée — ex. échec
        #    d'enqueue antérieur) -> enfilable sûrement sous le même
        #    job_id persistant. Les doubles unitaires sans session
        #    réelle et sans run (phase_exec=None) exercent le contrat
        #    d'orchestration sans PostgreSQL ; le chemin de production
        #    (run_phase/run_phase_for_run) passe toujours par la
        #    persistance ci-dessous.
        managed = phase_exec is not None and isinstance(self._session, AsyncSession)
        record_id = task.id
        already_enqueued = False
        if managed:
            if phase_exec is None:  # managed=True implique phase_exec fourni
                raise PhaseRunnerError("PhaseExecution requise pour la persistance")
            record = await persist_module_task(
                self._session,
                phase_exec,
                task,
                fencing_epoch=(
                    self._active_lease_handle.lease.epoch
                    if self._active_lease_handle is not None
                    else None
                ),
            )
            await self._session.commit()
            record_id = record.id
            if record.status in (
                AgentTaskRecordStatus.DONE.value,
                AgentTaskRecordStatus.SKIPPED.value,
            ):
                # Déjà exécuté dans ce run : jamais ré-exécuté (A1).
                return
            if record.status in (
                AgentTaskRecordStatus.QUEUED.value,
                AgentTaskRecordStatus.RUNNING.value,
            ):
                already_enqueued = True
            elif record.status != AgentTaskRecordStatus.PENDING.value:
                raise PhaseRunnerError(
                    f"AgentTask {record_id} pour module {module.id} en statut "
                    f"{record.status!r} — pas de relance aveugle (A1) ; "
                    "décision opérateur requise (§6.3/§11.3)"
                )
        # job_id Arq = identifiant persistant de la ligne (§7.1-4) : en
        # rejeu, l'identifiant émis peut diverger de la ligne existante.
        effective_task = (
            task.model_copy(
                update={
                    "id": record_id,
                    "context_ref": AgentContext.reference_for(
                        engagement_id, agent_id, record_id
                    ),
                }
            )
            if record_id != task.id
            else task
        )

        # 5. Vérifier permissions via AgentTaskGate (une seule autorisation)
        #    et construire/stocker le contexte — sauf réattache d'un job
        #    déjà enfilé (contexte stocké lors de la première émission).
        if not already_enqueued:
            if self._agent_task_gate is None:
                raise PhaseRunnerError("AgentTaskGate requis pour exécuter une AgentTask")
            args_json: dict[str, Any] = {"module": module.id, "config": module.config_json}
            args_json = await self._agent_task_gate.prepare_worker_args(
                effective_task,
                args_json,
            )
            raw_permissions = args_json.get("permissions")
            if not isinstance(raw_permissions, Mapping):
                raise PhaseRunnerError("Permissions agent absentes de la tâche autorisée")
            try:
                permissions = AgentPermissions.model_validate(raw_permissions)
            except Exception as exc:
                raise PhaseRunnerError("Permissions agent autorisées invalides") from exc
            context = AgentContext.for_task(effective_task)
            context.permissions = permissions.context_permissions()
            # Scope effectif résolu depuis la DB (Gateway seule, DEC-008) et
            # injecté dans le contexte Redis : le worker le relaie aux
            # modules sans DB (B5.2.1.9).
            context.scope = await self._load_scope_config(engagement_id)

            # Stocker le contexte dans l adaptateur (Redis/mémoire)
            await self._adapter.store_agent_context(context)

            # Publier event task.started
            if self._event_bus is not None:
                await self._event_bus.publish_task_started(
                    effective_task,
                    payload={"module": module.id, "phase": phase_name},
                )

            # 6. Enqueue AgentTask (job_id stable = ligne persistante)
            try:
                await self._adapter.enqueue_agent_task(effective_task)
            except Exception as exc:
                # La ligne COMMITée survit en `pending` (enqueued_at NULL) :
                # ré-enqueue sûr par clé d'idempotence, jamais de seconde
                # tâche créée aveuglément.
                raise PhaseRunnerError(
                    f"Enqueue AgentTask {record_id} pour module {module.id} échoué "
                    "après persistance PostgreSQL (ligne conservée pending, "
                    "enqueued_at NULL — récupérable par clé d'idempotence, "
                    f"aucune relance aveugle) : {exc}"
                ) from exc
            if managed:
                await mark_agent_task_queued(self._session, record_id)
                await self._session.commit()

        # 7. Poller AgentResult (identifiant persistant)
        try:
            if managed:
                await mark_agent_task_running(self._session, record_id)
                await self._session.commit()
            timeout_s = effective_task.timeout_ms / 1000.0
            result = await self._adapter.get_agent_result(
                record_id, timeout_seconds=timeout_s
            )
        except (AgentTaskNotFoundError, AgentTaskTimeoutError) as e:
            # Exécution incertaine (§6.3 : job introuvable/résultat expiré)
            # -> `unknown`, décision opérateur — jamais de relance. Une
            # perte Redis/Arq ne prouve pas que le travail n'a pas tourné.
            if managed:
                try:
                    await mark_agent_task_unknown(self._session, record_id)
                    await self._session.commit()
                except Exception:  # noqa: BLE001 — classification best-effort
                    logger.warning(
                        "classification unknown de la tâche %s échouée", record_id, exc_info=True
                    )
            if self._event_bus is not None:
                failed_result = AgentResult(
                    task_id=record_id,
                    agent_id=agent_id,
                    engagement_id=engagement_id,
                    status=AgentResultStatus.FAILED,
                    output={},
                    errors=[str(e)],
                )
                await self._event_bus.publish_task_result(effective_task, failed_result)
            raise PhaseRunnerError(
                f"AgentTask {record_id} pour module {module.id} d'exécution "
                f"incertaine (unknown, §6.3): {e}"
            ) from e
        except Exception as e:
            if managed:
                try:
                    await finish_agent_task(
                        self._session, record_id, status="failed", error=str(e)
                    )
                    await self._session.commit()
                except Exception:  # noqa: BLE001 — clôture best-effort
                    logger.warning(
                        "clôture failed de la tâche %s échouée", record_id, exc_info=True
                    )
            # Publier event task.failed
            if self._event_bus is not None:
                failed_result = AgentResult(
                    task_id=record_id,
                    agent_id=agent_id,
                    engagement_id=engagement_id,
                    status=AgentResultStatus.FAILED,
                    output={},
                    errors=[str(e)],
                )
                await self._event_bus.publish_task_result(effective_task, failed_result)
            raise PhaseRunnerError(
                f"AgentTask {record_id} pour module {module.id} échouée: {e}"
            ) from e

        # 8. Publier event task.completed/failed
        if self._event_bus is not None:
            await self._event_bus.publish_task_result(effective_task, result)

        # 9. Traiter le résultat
        if result.status.value != "done" and result.status.value != "partial":
            if managed:
                await finish_agent_task(
                    self._session,
                    record_id,
                    status=(
                        AgentTaskRecordStatus.KILLED.value
                        if result.status.value == "killed"
                        else AgentTaskRecordStatus.FAILED.value
                    ),
                    error="; ".join(result.errors) or f"statut {result.status.value}",
                )
                await self._session.commit()
            raise PhaseRunnerError(
                f"Module {module.id} terminé avec statut {result.status.value}: {result.errors}"
            )

        # Persister les assets découverts dans le schéma de l'engagement
        # (B5.2.1.9 : fin de chaîne « résultat persisté »). Findings et
        # hypothèses restent du ressort des modules qui les produiront.
        if result.assets_created:
            from app.wrappers.base import WrapperItem

            engagement_row = await self._session.get(Engagement, engagement_id)
            if engagement_row is not None:
                from app.services.assets import insert_discovered_assets

                items = [
                    WrapperItem(
                        kind=ref.kind or "asset",
                        value=ref.value,
                        metadata=dict(ref.metadata),
                    )
                    for ref in result.assets_created
                    if ref.value
                ]
                if items:
                    await insert_discovered_assets(
                        self._session,
                        engagement_row.schema_name,
                        engagement_id=engagement_id,
                        items=items,
                        discovered_by=f"phase-runner:{module.id}",
                    )
                    await self._session.flush()

        # Clôture persistante de la tentative (résultat durable distinct
        # du résultat temporaire Arq, D-09) : `result_ref` reste NULL —
        # la trace durable est la ligne agent_task + les assets persistés
        # ci-dessus dans le schéma de l'engagement (aucun coffre de
        # résultat n'est inventé en S3).
        if managed:
            await finish_agent_task(
                self._session,
                record_id,
                status=result.status.value,
                assets_count=len(result.assets_created or []),
            )
            await self._session.commit()

    async def _execute_module(
        self,
        engagement_id: uuid.UUID,
        phase_name: str,
        module: ModuleSpec,
        workflow_execution_id: uuid.UUID,
    ) -> None:
        """Exécute un module unique via l'adaptateur d'exécution (legacy JobSpec).

        Chemin hérité verrouillé derrière `allow_legacy_jobspec=True` pour les
        tests uniquement ; toute exécution réelle doit passer par AgentTaskGate.
        """
        if not self._allow_legacy_jobspec:
            raise PhaseRunnerError(
                "Chemin legacy JobSpec désactivé: utiliser AgentTaskGate/AgentTask"
            )
        # S5/R1 : mêmes réassertions que le chemin AgentTask, avant tout
        # enqueue JobSpec (le chemin legacy reste opt-in explicite).
        self._assert_control_held()
        module = await self._fresh_module_spec(module)
        self._assert_network_allowed(module)
        await self._assert_egress_lease_current(module)
        # Pour P1b.2, on valide que les outils existent dans le registre des wrappers
        # et on simule une exécution via l'adaptateur
        for tool_name in module.tools:
            # Vérifier que le wrapper existe
            from app.wrappers.registry import UnknownWrapperError, get_wrapper
            try:
                get_wrapper(tool_name)
            except UnknownWrapperError:
                # Outil pas encore implémenté (ex: amass, whatweb) - on log et continue
                # En P1b.6, ce sera une vraie exécution
                continue

            # Simuler un job via l'adaptateur (pour tester le contrat)
            # La vraie cible viendra du scope/engagement
            target = "example.com"  # placeholder
            spec = JobSpec(
                module=module.id,
                tool=tool_name,
                target=target,
                args_json={"args": [tool_name, target], "timeout_seconds": 60.0},
                timeout_seconds=60.0,
                phase=phase_name,
                fencing=(
                    {
                        "engagement_id": str(engagement_id),
                        "epoch": self._active_lease_handle.lease.epoch,
                        "token": self._active_lease_handle.lease.token,
                    }
                    if self._active_lease_handle is not None
                    else None
                ),
            )
            job_id = await self._adapter.enqueue(spec)
            result = await self._adapter.get_result(job_id, timeout_seconds=5.0)
            if result.status != "done":
                raise PhaseRunnerError(
                    f"Module {module.id} outil {tool_name} échoué: {result.error}"
                )

        # Persister le résultat du module (simplifié pour P1b.2)
        # En réalité, le module produit des assets/findings via ses outils
        pass
