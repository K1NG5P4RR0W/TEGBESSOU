"""BudgetTracker bloquant du LLM Router MVP (P1b.11).

Budgets isolés par scopes (task, engagement, agent/jour, agent total) et
vérifiés AVANT chaque appel provider au niveau du Router. L'implémentation
MVP est en mémoire, protégée par verrou ; la persistance durable (table
`llm_usage`) pourra être branchée via un callback/P3 sans changer l'API.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from itertools import count

from app.agents.contracts import LLMUsage
from app.llm.base import LLMBudgetExceededError
from app.llm.config import BudgetLimits

_EPSILON = 1e-9
_RESERVATION_IDS = count(1)


@dataclass(frozen=True, slots=True)
class BudgetSnapshot:
    """Vue de consommation courante pour un agent/engagement/tâche."""

    task_usd: float
    engagement_usd: float
    agent_daily_usd: float
    agent_total_usd: float
    task_tokens: int


@dataclass(slots=True)
class BudgetReservation:
    """Montant estimé réservé atomiquement avant un appel LLM."""

    reservation_id: int
    agent_id: str
    engagement_id: str
    task_id: str | None
    today: date
    amount_usd: float
    settled: bool = False


class BudgetTracker:
    """Compteur de coûts/tokens avec contrôle bloquant des limites."""

    def __init__(
        self,
        *,
        default_limits: BudgetLimits | None = None,
        clock: Callable[[], datetime] | None = None,
        record_hook: Callable[[str, str, str | None, LLMUsage], None] | None = None,
    ) -> None:
        self._default_limits = default_limits or BudgetLimits()
        self._clock = clock or (lambda: datetime.now(UTC))
        self._record_hook = record_hook
        self._lock = threading.Lock()
        self._task_cost: dict[tuple[str, str, str | None], float] = {}
        self._engagement_cost: dict[str, float] = {}
        self._agent_daily_cost: dict[tuple[str, date], float] = {}
        self._agent_total_cost: dict[str, float] = {}
        self._task_tokens: dict[tuple[str, str, str | None], int] = {}
        self._reserved_task: dict[tuple[str, str, str | None], float] = {}
        self._reserved_engagement: dict[str, float] = {}
        self._reserved_agent_daily: dict[tuple[str, date], float] = {}
        self._reserved_agent_total: dict[str, float] = {}

    @staticmethod
    def _normalize_id(value: object | None) -> str | None:
        if value is None:
            return None
        return str(value)

    def _limits_for(self, limits: BudgetLimits | None) -> BudgetLimits:
        if limits is None:
            return self._default_limits
        return self._default_limits.merged_with(limits)

    async def pre_check(
        self,
        *,
        agent_id: str,
        engagement_id: object | None,
        task_id: object | None,
        estimated_cost_usd: float,
        limits: BudgetLimits | None = None,
    ) -> None:
        """Lève `LLMBudgetExceededError` si un plafond serait dépassé."""
        eng = self._normalize_id(engagement_id) or "adhoc"
        task = self._normalize_id(task_id)
        effective = self._limits_for(limits)
        requested = max(0.0, float(estimated_cost_usd))
        today = self._clock().astimezone(UTC).date()
        with self._lock:
            task_key = (eng, agent_id, task)
            daily_key = (agent_id, today)
            checks = (
                (
                    "per_task_usd",
                    effective.per_task_usd,
                    self._task_cost.get(task_key, 0.0),
                    self._reserved_task.get(task_key, 0.0),
                ),
                (
                    "per_engagement_usd",
                    effective.per_engagement_usd,
                    self._engagement_cost.get(eng, 0.0),
                    self._reserved_engagement.get(eng, 0.0),
                ),
                (
                    "per_agent_daily_usd",
                    effective.per_agent_daily_usd,
                    self._agent_daily_cost.get(daily_key, 0.0),
                    self._reserved_agent_daily.get(daily_key, 0.0),
                ),
                (
                    "hard_limit_usd",
                    effective.hard_limit_usd,
                    self._agent_total_cost.get(agent_id, 0.0),
                    self._reserved_agent_total.get(agent_id, 0.0),
                ),
            )
            for scope, limit, spent, reserved in checks:
                if limit is not None and spent + reserved + requested > limit + _EPSILON:
                    raise LLMBudgetExceededError(
                        f"budget LLM dépassé ({scope}: "
                        f"{spent + reserved + requested:.4f} USD > {limit:.4f} USD) "
                        f"pour agent={agent_id} engagement={eng}",
                        scope=scope,
                        limit_usd=limit,
                        spent_usd=spent + reserved,
                        requested_usd=requested,
                    )

    async def reserve(
        self,
        *,
        agent_id: str,
        engagement_id: object | None,
        task_id: object | None,
        estimated_cost_usd: float,
        limits: BudgetLimits | None = None,
    ) -> BudgetReservation:
        """Réserve atomiquement un montant estimé avant l'appel provider.

        Les réservations en cours comptent dans tous les contrôles de limites,
        ce qui empêche des appels concurrents de franchir ensemble un plafond
        entre le pré-contrôle et l'enregistrement effectif.
        """
        eng = self._normalize_id(engagement_id) or "adhoc"
        task = self._normalize_id(task_id)
        effective = self._limits_for(limits)
        requested = max(0.0, float(estimated_cost_usd))
        today = self._clock().astimezone(UTC).date()
        task_key = (eng, agent_id, task)
        daily_key = (agent_id, today)
        with self._lock:
            checks = (
                (
                    "per_task_usd",
                    effective.per_task_usd,
                    self._task_cost.get(task_key, 0.0),
                    self._reserved_task.get(task_key, 0.0),
                ),
                (
                    "per_engagement_usd",
                    effective.per_engagement_usd,
                    self._engagement_cost.get(eng, 0.0),
                    self._reserved_engagement.get(eng, 0.0),
                ),
                (
                    "per_agent_daily_usd",
                    effective.per_agent_daily_usd,
                    self._agent_daily_cost.get(daily_key, 0.0),
                    self._reserved_agent_daily.get(daily_key, 0.0),
                ),
                (
                    "hard_limit_usd",
                    effective.hard_limit_usd,
                    self._agent_total_cost.get(agent_id, 0.0),
                    self._reserved_agent_total.get(agent_id, 0.0),
                ),
            )
            for scope, limit, spent, reserved in checks:
                if limit is not None and spent + reserved + requested > limit + _EPSILON:
                    raise LLMBudgetExceededError(
                        f"budget LLM dépassé ({scope}: "
                        f"{spent + reserved + requested:.4f} USD > {limit:.4f} USD) "
                        f"pour agent={agent_id} engagement={eng}",
                        scope=scope,
                        limit_usd=limit,
                        spent_usd=spent + reserved,
                        requested_usd=requested,
                    )
            self._reserved_task[task_key] = (
                self._reserved_task.get(task_key, 0.0) + requested
            )
            self._reserved_engagement[eng] = (
                self._reserved_engagement.get(eng, 0.0) + requested
            )
            self._reserved_agent_daily[daily_key] = (
                self._reserved_agent_daily.get(daily_key, 0.0) + requested
            )
            self._reserved_agent_total[agent_id] = (
                self._reserved_agent_total.get(agent_id, 0.0) + requested
            )
            return BudgetReservation(
                reservation_id=next(_RESERVATION_IDS),
                agent_id=agent_id,
                engagement_id=eng,
                task_id=task,
                today=today,
                amount_usd=requested,
            )

    async def commit(
        self,
        reservation: BudgetReservation,
        *,
        usage: LLMUsage,
    ) -> BudgetSnapshot:
        """Transforme une réservation en consommation réelle et enregistre l'usage."""
        task_key = (reservation.engagement_id, reservation.agent_id, reservation.task_id)
        daily_key = (reservation.agent_id, reservation.today)
        with self._lock:
            if reservation.settled:
                return self._snapshot_locked(
                    reservation.engagement_id,
                    reservation.agent_id,
                    reservation.task_id,
                    reservation.today,
                )
            self._release_locked(reservation, task_key, daily_key)
            reservation.settled = True
            snapshot = self._record_locked(
                agent_id=reservation.agent_id,
                eng=reservation.engagement_id,
                task=reservation.task_id,
                usage=usage,
                today=reservation.today,
            )
        self._notify_hook(
            reservation.agent_id,
            reservation.engagement_id,
            reservation.task_id,
            usage,
        )
        return snapshot

    async def release(self, reservation: BudgetReservation) -> None:
        """Libère une réservation après échec/annulation sans consommation."""
        task_key = (reservation.engagement_id, reservation.agent_id, reservation.task_id)
        daily_key = (reservation.agent_id, reservation.today)
        with self._lock:
            if reservation.settled:
                return
            self._release_locked(reservation, task_key, daily_key)
            reservation.settled = True

    def _release_locked(
        self,
        reservation: BudgetReservation,
        task_key: tuple[str, str, str | None],
        daily_key: tuple[str, date],
    ) -> None:
        amount = reservation.amount_usd
        self._reserved_task[task_key] = max(
            0.0, self._reserved_task.get(task_key, 0.0) - amount
        )
        self._reserved_engagement[reservation.engagement_id] = max(
            0.0, self._reserved_engagement.get(reservation.engagement_id, 0.0) - amount
        )
        self._reserved_agent_daily[daily_key] = max(
            0.0, self._reserved_agent_daily.get(daily_key, 0.0) - amount
        )
        self._reserved_agent_total[reservation.agent_id] = max(
            0.0, self._reserved_agent_total.get(reservation.agent_id, 0.0) - amount
        )

    async def post_record(
        self,
        *,
        agent_id: str,
        engagement_id: object | None,
        task_id: object | None,
        usage: LLMUsage,
    ) -> BudgetSnapshot:
        """Enregistre atomiquement la consommation après un appel réussi."""
        eng = self._normalize_id(engagement_id) or "adhoc"
        task = self._normalize_id(task_id)
        today = self._clock().astimezone(UTC).date()
        with self._lock:
            snapshot = self._record_locked(
                agent_id=agent_id,
                eng=eng,
                task=task,
                usage=usage,
                today=today,
            )
        self._notify_hook(agent_id, eng, task, usage)
        return snapshot

    def _record_locked(
        self,
        *,
        agent_id: str,
        eng: str,
        task: str | None,
        usage: LLMUsage,
        today: date,
    ) -> BudgetSnapshot:
        cost = max(0.0, float(usage.cost_usd))
        tokens = usage.input_tokens + usage.output_tokens
        task_key = (eng, agent_id, task)
        self._task_cost[task_key] = self._task_cost.get(task_key, 0.0) + cost
        self._engagement_cost[eng] = self._engagement_cost.get(eng, 0.0) + cost
        daily_key = (agent_id, today)
        self._agent_daily_cost[daily_key] = (
            self._agent_daily_cost.get(daily_key, 0.0) + cost
        )
        self._agent_total_cost[agent_id] = self._agent_total_cost.get(agent_id, 0.0) + cost
        self._task_tokens[task_key] = self._task_tokens.get(task_key, 0) + tokens
        return self._snapshot_locked(eng, agent_id, task, today)

    def _notify_hook(
        self,
        agent_id: str,
        eng: str,
        task: str | None,
        usage: LLMUsage,
    ) -> None:
        if self._record_hook is not None:
            self._record_hook(agent_id, eng, task, usage)

    def _snapshot_locked(
        self,
        engagement_id: str,
        agent_id: str,
        task_id: str | None,
        today: date,
    ) -> BudgetSnapshot:
        return BudgetSnapshot(
            task_usd=self._task_cost.get((engagement_id, agent_id, task_id), 0.0),
            engagement_usd=self._engagement_cost.get(engagement_id, 0.0),
            agent_daily_usd=self._agent_daily_cost.get((agent_id, today), 0.0),
            agent_total_usd=self._agent_total_cost.get(agent_id, 0.0),
            task_tokens=self._task_tokens.get((engagement_id, agent_id, task_id), 0),
        )

    def snapshot(
        self,
        *,
        agent_id: str,
        engagement_id: object | None,
        task_id: object | None = None,
    ) -> BudgetSnapshot:
        eng = self._normalize_id(engagement_id) or "adhoc"
        task = self._normalize_id(task_id)
        today = self._clock().astimezone(UTC).date()
        with self._lock:
            return self._snapshot_locked(eng, agent_id, task, today)

    def remaining_tokens(
        self,
        *,
        agent_id: str,
        engagement_id: object | None,
        task_id: object | None,
        token_budget: int,
    ) -> int:
        if token_budget <= 0:
            return 0
        eng = self._normalize_id(engagement_id) or "adhoc"
        task = self._normalize_id(task_id)
        with self._lock:
            spent = self._task_tokens.get((eng, agent_id, task), 0)
        return max(0, token_budget - spent)

    def reset(self) -> None:
        """Vide les compteurs (tests / nouvelle session)."""
        with self._lock:
            self._task_cost.clear()
            self._engagement_cost.clear()
            self._agent_daily_cost.clear()
            self._agent_total_cost.clear()
            self._task_tokens.clear()
            self._reserved_task.clear()
            self._reserved_engagement.clear()
            self._reserved_agent_daily.clear()
            self._reserved_agent_total.clear()
