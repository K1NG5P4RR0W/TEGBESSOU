"""Contrat de l'adaptateur d'exécution (P1b.0 / P1b.13).

Frontière technique entre l'orchestration (Phase Runner, Job Dispatcher)
et le moteur de jobs (arq/Redis). Les modules/workflows ne dépendent PAS
d'arq : ils passent par ce contrat.

L'implémentation de référence pour la production est `ArqAdapter` (à venir).
Pour les tests, `InMemoryAdapter` fournit un double déterministe sans Redis.

P1b.13 ajoute le support des AgentTask (délégation aux agents) en plus
des JobSpec (exécution d'outils).
"""

from __future__ import annotations

import abc
import uuid
from dataclasses import dataclass
from typing import Any

from app.agents.contracts import AgentResult, AgentTask


@dataclass(frozen=True, slots=True)
class JobSpec:
    """Spécification d'un job à mettre en file (exécution d'outil).

    Args:
        module: Identifiant du module (ex: "recon.m02_subdomains").
        tool: Nom de l'outil exécuté (ex: "subfinder", "httpx").
        target: Cible validée par le Scope Enforcer.
        args_json: Arguments typés pour le wrapper (JSON sérialisable).
        timeout_seconds: Durée maximale d'exécution.
        phase: Phase d'appartenance (ex: "recon", "scan").
    """
    module: str
    tool: str
    target: str
    args_json: dict[str, Any]
    timeout_seconds: float
    phase: str
    # DEC-013 TC-2/TC-6 : fencing Egress `{engagement_id, epoch, token}`
    # porté par le détenteur du bail, vérifié à l'admission par
    # l'adaptateur et revérifié par le worker. None = absent => refus
    # pour toute tâche classée réseau (jamais une exemption valide).
    fencing: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class JobResult:
    """Résultat normalisé d'un job terminé (outil).

    Args:
        job_id: Identifiant du job (UUID).
        status: "done" | "failed" | "killed".
        stdout: Sortie standard tronquée (max 64 KiB).
        exit_code: Code de retour du processus.
        duration_ms: Durée d'exécution en millisecondes.
        error: Message d'erreur si status != "done".
    """
    job_id: uuid.UUID
    status: str
    stdout: str
    exit_code: int | None
    duration_ms: int
    error: str | None = None


class ExecutionAdapterError(Exception):
    """Erreur de base de l'adaptateur d'exécution."""
    pass


class JobNotFoundError(ExecutionAdapterError):
    """Le job demandé n'existe pas."""
    pass


class JobTimeoutError(ExecutionAdapterError):
    """Le job a dépassé son timeout."""
    pass


class AdapterUnavailableError(ExecutionAdapterError):
    """L'adaptateur n'est pas disponible (ex: Redis down)."""
    pass


class AgentTaskNotFoundError(ExecutionAdapterError):
    """La tâche agent demandée n'existe pas."""
    pass


class AgentTaskTimeoutError(ExecutionAdapterError):
    """La tâche agent a dépassé son timeout."""
    pass


class ExecutionAdapter(abc.ABC):
    """Interface de l'adaptateur d'exécution.

    Préconditions générales (JobSpec) :
    - `module`, `tool`, `target` sont validés (scope, rate limit) AVANT appel.
    - `args_json` ne contient que des types JSON sérialisables.
    - `timeout_seconds` > 0.

    Préconditions générales (AgentTask) :
    - `AgentTask` est validé par AgentTaskGate (permissions, scope, kill switch).
    - `AgentContext` est résolu et isolé pour la tâche.
    - `timeout_ms` > 0.

    Postconditions générales :
    - `enqueue` / `enqueue_agent_task` retourne un ID unique ; la tâche est en état "queued".
    - `get_result` / `get_agent_result` bloque jusqu'à terminaison ou lève TimeoutError.
    - `cancel` / `cancel_agent_task` tente d'arrêter une tâche "queued" ou "running" ; idempotent.
    - `health_check` ne lève pas d'exception si l'adaptateur est opérationnel.
    """

    # --- JobSpec (outils) ---

    @abc.abstractmethod
    async def enqueue(self, spec: JobSpec) -> uuid.UUID:
        """Met un job (outil) en file pour exécution.

        Args:
            spec: Spécification complète du job.

        Returns:
            UUID unique du job en file.

        Raises:
            AdapterUnavailableError: Si le backend (Redis/arq) est inaccessible.
            ValueError: Si `spec` est invalide (champs manquants, timeout <= 0).
        """
        raise NotImplementedError

    @abc.abstractmethod
    async def get_result(
        self,
        job_id: uuid.UUID,
        *,
        timeout_seconds: float | None = None,
    ) -> JobResult:
        """Récupère le résultat d'un job (outil), en bloquant si nécessaire.

        Args:
            job_id: Identifiant retourné par `enqueue`.
            timeout_seconds: Attente maximale (None = illimité).

        Returns:
            JobResult avec status, stdout, exit_code, duration_ms.

        Raises:
            JobNotFoundError: Si `job_id` n'existe pas.
            JobTimeoutError: Si `timeout_seconds` est dépassé avant terminaison.
            AdapterUnavailableError: Si le backend est inaccessible.
        """
        raise NotImplementedError

    @abc.abstractmethod
    async def cancel(self, job_id: uuid.UUID) -> bool:
        """Demande l'annulation d'un job (outil) en cours.

        Args:
            job_id: Identifiant du job à annuler.

        Returns:
            True si la demande d'annulation a été acceptée (job existait
            et était "queued" ou "running"), False sinon (job inconnu ou
            déjà terminé).

        Raises:
            AdapterUnavailableError: Si le backend est inaccessible.
        """
        raise NotImplementedError

    # --- AgentTask (agents) ---

    @abc.abstractmethod
    async def enqueue_agent_task(self, task: AgentTask) -> uuid.UUID:
        """Met une tâche agent en file pour exécution par un worker.

        Args:
            task: Tâche agent complète (avec contexte, permissions, budgets).

        Returns:
            UUID unique de la tâche en file (identique à task.id).

        Raises:
            AdapterUnavailableError: Si le backend (Redis/arq) est inaccessible.
            ValueError: Si `task` est invalide.
        """
        raise NotImplementedError

    @abc.abstractmethod
    async def get_agent_result(
        self,
        task_id: uuid.UUID,
        *,
        timeout_seconds: float | None = None,
    ) -> AgentResult:
        """Récupère le résultat d'une tâche agent, en bloquant si nécessaire.

        Args:
            task_id: Identifiant de la tâche (task.id).
            timeout_seconds: Attente maximale (None = illimité).

        Returns:
            AgentResult structuré avec output, assets, findings, hypotheses, LLM usage.

        Raises:
            AgentTaskNotFoundError: Si `task_id` n'existe pas.
            AgentTaskTimeoutError: Si `timeout_seconds` est dépassé avant terminaison.
            AdapterUnavailableError: Si le backend est inaccessible.
        """
        raise NotImplementedError

    @abc.abstractmethod
    async def cancel_agent_task(self, task_id: uuid.UUID) -> bool:
        """Demande l'annulation d'une tâche agent en cours.

        Args:
            task_id: Identifiant de la tâche agent à annuler.

        Returns:
            True si la demande d'annulation a été acceptée (tâche existait
            et était "queued" ou "running"), False sinon (tâche inconnue ou
            déjà terminée).

        Raises:
            AdapterUnavailableError: Si le backend est inaccessible.
        """
        raise NotImplementedError

    # --- Commun ---

    @abc.abstractmethod
    async def health_check(self) -> bool:
        """Vérifie la disponibilité de l'adaptateur.

        Returns:
            True si le backend répond normalement, False sinon.

        Note:
            Ne doit JAMAIS lever d'exception. Utilisé pour les sondes de
            vivacité (liveness/readiness) et les décisions de fallback.
        """
        raise NotImplementedError

    # --- Gestion du contexte d'agent (optionnel, pour ArqAdapter) ---

    async def store_agent_context(self, context: Any, ttl: int = 86400) -> None:
        """Stocke un AgentContext dans le backend.

        Implémentation par défaut : lève NotImplementedError.
        L'ArqAdapter implémente cette méthode avec Redis.
        """
        raise NotImplementedError("store_agent_context non implémenté")

    async def get_agent_context(self, context_ref: str) -> Any:
        """Récupère un AgentContext depuis le backend.

        Implémentation par défaut : lève NotImplementedError.
        """
        raise NotImplementedError("get_agent_context non implémenté")

    async def delete_agent_context(self, context_ref: str) -> bool:
        """Supprime un AgentContext du backend.

        Implémentation par défaut : lève NotImplementedError.
        """
        raise NotImplementedError("delete_agent_context non implémenté")
