"""Résilience du Worker arq après perte de Redis (B5.2.5.1).

Contexte (réserve B5.2.1.9 §7 n°2, transférée par DEC-011) : arq 0.28 laisse
toute ``ConnectionError`` remonter jusqu'à ``Worker.main()`` et tuer le
processus du worker — pendant la boucle de polling comme pendant la
finalisation d'un job (``finish_job``). Le fail-closed était tenu (job tué,
pas d'orphelin) mais le redémarrage était manuel (``restart: "no"`` dans
docker-compose.yml).

Ce module borne les erreurs Redis aux seules étapes où elles surviennent,
sans introduire un deuxième mécanisme de verrouillage ou de récupération :

1. **Finalisation** (``finish_job`` / ``finish_failed_job``) : réessai borné
   avec backoff. Épuisement => trace ERROR explicite ; le job reste en file
   et sera classé explicitement à la reprise (garde ``resume_refusal_reason``
   ci-dessous) — jamais de crash du processus.
2. **Exécution d'un job** (``run_job``) : erreurs Redis résiduelles avalées
   pour ne pas tuer la boucle de polling (``_poll_iteration`` re-lève les
   exceptions des tâches via ``t.result()``).
3. **Boucle principale** (``main``) : erreur Redis => fenêtre de perte
   mémorisée (``OutageTracker``), sonde ``ping`` avec backoff jusqu'au
   rétablissement (trace WARNING périodique), puis reprise automatique de la
   boucle — sans intervention manuelle.

Garde de reprise (anti-réexécution aveugle) : un job dont le score arq
(instant d'enqueue) est antérieur au début d'une fenêtre de perte connue a
traversé une perte de Redis. Sans fencing Egress vérifiable, sa reprise est
refusée avec un résultat explicite (aucun processus lancé) ; porteur d'un
fencing, il est soumis à la revérification existante (``fencing_current`` —
Redis injoignable => False) : reprise automatique si le bail est toujours
courant, refus fail-closed sinon.

Le fail-closed pendant la panne reste porté par les mécanismes existants :
watchers de fencing/annulation (``app/worker.py``), ``fencing_current`` et
le verrou Egress à token monotone (``app/security/egress_lock.py``, DEC-010).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from arq.utils import timestamp_ms
from arq.worker import Worker
from redis.exceptions import RedisError

logger = logging.getLogger("app.worker.resilience")

# Erreurs traitées comme « Redis indisponible ». redis-py lève des
# RedisError (ConnectionError/TimeoutError en dérivent) ; OSError couvre les
# erreurs socket non encapsulées. Jamais CancelledError (BaseException) :
# l'arrêt gracieux du worker doit rester possible.
_REDIS_ERRORS = (RedisError, OSError)

# Réessai borné de la finalisation : 6 essais, backoff 0.2 s -> 2 s
# (budget total ~7 s). Au-delà, le job reste en file : la garde de reprise
# le classera explicitement après rétablissement de Redis.
_FINISH_RETRY_ATTEMPTS = 6
_FINISH_RETRY_BASE_DELAY_S = 0.2
_FINISH_RETRY_MAX_DELAY_S = 2.0

# Sondes de rétablissement : 0.5 s -> 5 s.
_RECOVERY_PROBE_BASE_DELAY_S = 0.5
_RECOVERY_PROBE_MAX_DELAY_S = 5.0

# Fenêtres de perte mémorisées (bornes : mémoire constante).
_MAX_OUTAGE_WINDOWS = 16


@dataclass(frozen=True, slots=True)
class OutageWindow:
    """Fenêtre de perte Redis observée par CE processus worker (epoch ms)."""

    start_ms: int
    end_ms: int | None = None

    @property
    def ongoing(self) -> bool:
        return self.end_ms is None


class OutageTracker:
    """Mémorise les fenêtres de perte Redis observées par ce processus.

    Sert de garde de reprise : un job dont le score (instant d'enqueue arq)
    est antérieur au début d'une fenêtre connue a traversé une perte de
    Redis — il ne doit jamais être rejoué aveuglément. L'état est volontaire
    local au processus (pas de second système de récupération partagé) ; une
    panne Redis se solde par un refus explicite, jamais par une reprise.
    """

    def __init__(self) -> None:
        self._windows: list[OutageWindow] = []

    def note_outage_start(self, now_ms: int | None = None) -> None:
        now = timestamp_ms() if now_ms is None else now_ms
        if self._windows and self._windows[-1].ongoing:
            return
        self._windows.append(OutageWindow(start_ms=now))
        if len(self._windows) > _MAX_OUTAGE_WINDOWS:
            del self._windows[: len(self._windows) - _MAX_OUTAGE_WINDOWS]
        logger.warning(
            "worker arq : perte Redis observée (fenêtre ouverte à %d ms) — "
            "fail-closed ; les jobs en file seront classés à la reprise",
            now,
        )

    def note_outage_end(self, now_ms: int | None = None) -> None:
        now = timestamp_ms() if now_ms is None else now_ms
        if self._windows and self._windows[-1].ongoing:
            start = self._windows[-1].start_ms
            self._windows[-1] = OutageWindow(start_ms=start, end_ms=now)
            logger.info(
                "worker arq : Redis rétabli (perte %d..%d ms) — reprise automatique "
                "de la boucle ; les jobs traversés passent la garde de reprise",
                start,
                now,
            )

    @property
    def ongoing(self) -> bool:
        return bool(self._windows) and self._windows[-1].ongoing

    def is_stale(self, enqueue_score_ms: int) -> bool:
        """True si le job a été enfilé avant le début d'une perte connue."""
        return any(enqueue_score_ms < window.start_ms for window in self._windows)

    def describe(self) -> list[dict[str, int | None]]:
        return [
            {"start_ms": w.start_ms, "end_ms": w.end_ms} for w in self._windows
        ]

    def reset(self) -> None:
        """Vide l'historique (tests uniquement)."""
        self._windows.clear()


#: Tracker partagé : mis à jour par ``ResilientWorker``, lu par les fonctions
#: de job (``app/worker.py``) via ``resume_refusal_reason``.
REDIS_OUTAGE_TRACKER = OutageTracker()


def resume_refusal_reason(ctx: dict[str, Any], fencing: object) -> str | None:
    """Garde de reprise après perte Redis (B5.2.5.1).

    Retourne ``None`` si le job peut suivre son cours normal (ou si sa
    revérification de fencing décidera). Retourne une raison explicite si le
    job a été enfilé AVANT le début d'une perte Redis connue et ne porte
    aucun fencing vérifiable : la reprise réseau aveugle est refusée
    (fail-closed), sans lancer le moindre processus.

    Un job porteur d'un fencing n'est jamais refusé ici : sa revérification
    existante (``fencing_current``) fait foi — reprise automatique si le bail
    est toujours courant, refus fail-closed sinon (Redis injoignable =>
    ``False``).
    """
    try:
        score = int(ctx.get("score") or 0)
    except (TypeError, ValueError):
        score = 0
    if not REDIS_OUTAGE_TRACKER.is_stale(score):
        return None
    if fencing is None:
        logger.warning(
            "worker arq : job %s enfilé avant une perte Redis (score=%d) sans "
            "fencing Egress vérifiable — reprise refusée (fail-closed)",
            ctx.get("job_id"),
            score,
        )
        return (
            "resume_refused_redis_outage: job enfilé avant une perte Redis, "
            "sans fencing Egress vérifiable — reprise refusée (fail-closed)"
        )
    logger.info(
        "worker arq : job %s a traversé une perte Redis (score=%d) ; reprise "
        "soumise à la revérification du fencing (bail courant => exécution, "
        "sinon refus fail-closed)",
        ctx.get("job_id"),
        score,
    )
    return None


class ResilientWorker(Worker):
    """Worker arq qui survit aux pertes Redis et se rétablit automatiquement.

    Voir la docstring du module pour le détail des trois points de borne.
    Les sémantiques arq inchangées (signaux, burst, abort, in_progress) sont
    préservées : seule la propagation des erreurs Redis vers ``main()`` est
    bornée.
    """

    async def _retry_redis(
        self, operation: str, factory: Callable[[], Awaitable[None]]
    ) -> None:
        """Réessai borné d'une opération Redis ; ne lève jamais."""
        delay = _FINISH_RETRY_BASE_DELAY_S
        attempts = _FINISH_RETRY_ATTEMPTS
        for attempt in range(1, attempts + 1):
            try:
                await factory()
                return
            except _REDIS_ERRORS as exc:
                if attempt >= attempts:
                    logger.error(
                        "worker arq : %s épuisé (%d essais) — %s ; le job reste "
                        "en file, il sera classé explicitement à la reprise de "
                        "Redis (garde de reprise)",
                        operation,
                        attempt,
                        exc,
                    )
                    return
                logger.warning(
                    "worker arq : %s en échec (%d/%d) : %s — nouvel essai dans %.1fs",
                    operation,
                    attempt,
                    attempts,
                    exc,
                    delay,
                )
                await asyncio.sleep(delay)
                delay = min(delay * 2, _FINISH_RETRY_MAX_DELAY_S)

    async def finish_job(  # noqa: D102 (signature arq inchangée)
        self,
        job_id: str,
        finish: bool,
        result_data: bytes | None,
        result_timeout_s: float | None,
        keep_result_forever: bool,
        incr_score: int | None,
        keep_in_progress: float | None,
    ) -> None:
        async def _do() -> None:
            await Worker.finish_job(
                self,
                job_id,
                finish,
                result_data,
                result_timeout_s,
                keep_result_forever,
                incr_score,
                keep_in_progress,
            )

        await self._retry_redis(f"finish_job(job={job_id})", _do)

    async def finish_failed_job(self, job_id: str, result_data: bytes | None) -> None:
        async def _do() -> None:
            await Worker.finish_failed_job(self, job_id, result_data)

        await self._retry_redis(f"finish_failed_job(job={job_id})", _do)

    async def run_job(self, job_id: str, score: int) -> None:
        try:
            await Worker.run_job(self, job_id, score)
        except _REDIS_ERRORS as exc:
            # Ne jamais laisser une erreur Redis tuer la boucle de polling :
            # le job reste en file (ou son in_progress expire) et la garde de
            # reprise le classera explicitement après rétablissement.
            logger.error(
                "worker arq : job %s interrompu par une erreur Redis (%s) — le "
                "job reste en file ; classification explicite à la reprise",
                job_id,
                exc,
            )

    async def main(self) -> None:
        while True:
            try:
                await Worker.main(self)
                return
            except _REDIS_ERRORS as exc:
                REDIS_OUTAGE_TRACKER.note_outage_start()
                logger.error(
                    "worker arq : boucle principale interrompue par Redis (%s) — "
                    "attente du rétablissement (sondes ping, reprise automatique)",
                    exc,
                )
                await self._await_redis_recovery()
                REDIS_OUTAGE_TRACKER.note_outage_end()

    async def _await_redis_recovery(self) -> None:
        """Sonde ``ping`` jusqu'au rétablissement ; trace périodique."""
        delay = _RECOVERY_PROBE_BASE_DELAY_S
        probes = 0
        while True:
            try:
                await self.pool.ping()
            except _REDIS_ERRORS as exc:
                probes += 1
                if probes <= 5 or probes % 6 == 0:
                    logger.warning(
                        "worker arq : Redis toujours indisponible (sonde %d) : %s — "
                        "nouvelle sonde dans %.1fs",
                        probes,
                        exc,
                        delay,
                    )
                await asyncio.sleep(delay)
                delay = min(delay * 2, _RECOVERY_PROBE_MAX_DELAY_S)
                continue
            if probes:
                logger.info(
                    "worker arq : Redis joignable après %d sonde(s) — reprise", probes
                )
            return

    async def close(self) -> None:
        """Arrêt robuste : les erreurs Redis de shutdown ne doivent pas
        transformer une fin de processus normale en crash (finalisation
        gracieuse, B5.2.5.1)."""
        if not self._handle_signals:
            self.handle_sig(signal.SIGUSR1)
        if not self._pool:
            return
        await asyncio.gather(*self.tasks.values(), return_exceptions=True)
        with contextlib.suppress(*_REDIS_ERRORS):
            await self.pool.delete(self.health_check_key)
        if self.on_shutdown:
            with contextlib.suppress(*_REDIS_ERRORS):
                await self.on_shutdown(self.ctx)
        with contextlib.suppress(*_REDIS_ERRORS):
            await self.pool.close(close_connection_pool=True)
        self._pool = None
