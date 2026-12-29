"""Lanceur de test B5.2.5.1 — vrai processus ResilientWorker, job_timeout court.

Même classe de worker que la production
(`app.execution.worker_resilience.ResilientWorker`) et mêmes fonctions de job
(`app.worker`) : seule `job_timeout` diffère (5 s au lieu de 90) pour que les
tests d'intégration (perte/rétablissement Redis) restent bornés. Le chemin de
résilience testé est exactement celui de `python -m app.worker`.
"""

from __future__ import annotations

import logging
import os

from arq.connections import RedisSettings

from app.execution.worker_resilience import ResilientWorker
from app.worker import (
    run_agent_task,
    run_httpx,
    run_noop,
    run_subfinder,
    run_tool,
)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s: %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    worker = ResilientWorker(
        functions=(run_noop, run_subfinder, run_httpx, run_tool, run_agent_task),
        redis_settings=RedisSettings.from_dsn(os.environ["REDIS_URL"]),
        max_jobs=4,
        job_timeout=5,
        allow_abort_jobs=True,
        retry_jobs=False,
    )
    worker.run()


if __name__ == "__main__":
    main()
