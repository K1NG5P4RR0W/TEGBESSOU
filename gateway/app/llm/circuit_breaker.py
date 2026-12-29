"""CircuitBreaker par cible provider/modèle (P1b.11).

États : CLOSED -> OPEN après `failure_threshold` échecs consécutifs, puis
HALF_OPEN après `recovery_timeout_s` pour un essai de récupération.
Un échec en HALF_OPEN rouvre le circuit, un succès le referme.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from app.llm.base import CircuitOpenError


class CircuitState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass
class _CircuitEntry:
    state: CircuitState = CircuitState.CLOSED
    failures: int = 0
    opened_at: float | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "state": self.state.value,
            "failures": self.failures,
            "opened_at": self.opened_at,
        }


class CircuitBreaker:
    """Circuit breaker léger et injectable (horloge monkeypatchable)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_s: float = 30.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold doit être >= 1")
        if recovery_timeout_s < 0:
            raise ValueError("recovery_timeout_s doit être >= 0")
        self._failure_threshold = failure_threshold
        self._recovery_timeout_s = recovery_timeout_s
        self._clock = clock or time.monotonic
        self._circuits: dict[tuple[str, str], _CircuitEntry] = {}

    @staticmethod
    def _key(provider: str, model: str) -> tuple[str, str]:
        return (provider.strip().lower(), model.strip())

    def state(self, provider: str, model: str) -> CircuitState:
        entry = self._circuits.get(self._key(provider, model))
        if entry is None:
            return CircuitState.CLOSED
        if entry.state == CircuitState.OPEN and self._is_recovery_ready(entry):
            entry.state = CircuitState.HALF_OPEN
        return entry.state

    def _is_recovery_ready(self, entry: _CircuitEntry) -> bool:
        if entry.opened_at is None:
            return True
        return (self._clock() - entry.opened_at) >= self._recovery_timeout_s

    def before_call(self, provider: str, model: str) -> None:
        """Autorise l'appel ou lève `CircuitOpenError` si circuit ouvert."""
        key = self._key(provider, model)
        entry = self._circuits.get(key)
        if entry is None:
            return
        state = self.state(provider, model)
        if state == CircuitState.OPEN:
            raise CircuitOpenError(provider=key[0], model=key[1])

    def record_success(self, provider: str, model: str) -> None:
        self._circuits[self._key(provider, model)] = _CircuitEntry(state=CircuitState.CLOSED)

    def record_failure(self, provider: str, model: str) -> None:
        key = self._key(provider, model)
        entry = self._circuits.setdefault(key, _CircuitEntry())
        if entry.state == CircuitState.HALF_OPEN:
            entry.state = CircuitState.OPEN
            entry.opened_at = self._clock()
            entry.failures = self._failure_threshold
            return
        entry.failures += 1
        if entry.failures >= self._failure_threshold:
            entry.state = CircuitState.OPEN
            entry.opened_at = self._clock()

    def reset(self, provider: str | None = None, model: str | None = None) -> None:
        if provider is None:
            self._circuits.clear()
            return
        if model is None:
            prefix = provider.strip().lower()
            for key in [k for k in self._circuits if k[0] == prefix]:
                del self._circuits[key]
            return
        self._circuits.pop(self._key(provider, model), None)
