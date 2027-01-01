"""Probe runtime Docker V1-E1-R1 (niveau R, DEC-012 D6) — identité d'exemption.

À exécuter sur l'hôte contre le Redis de la stack (`redis://127.0.0.1:6379/0`)
avec le worker de production reconstruit qui consomme les jobs. Pré-requis :
un faux exécutable `/tmp/echo` (usurpateur) doit exister DANS le conteneur
worker (voir commande ci-dessous) — il doit être REFUSÉ sans fencing.

    docker compose exec -T worker sh -c 'printf "#!/bin/sh\\ntouch /tmp/r1-impostor-ran\\n" > /tmp/echo && chmod +x /tmp/echo'
    python3 gateway/tests/runtime_noop_identity_r1.py

Scénarios (enqueue arq direct, bypass adaptateurs — TC-6) :
1. /bin/echo local autorisé SANS fencing -> done (exemption identité réelle)
2. /tmp/echo usurpateur SANS fencing -> failed/fencing_missing, marqueur absent
3. nom nu / chemin relatif / `..` / binaire inconnu SANS fencing -> refusés
4. run_tool réseau AVEC fencing valide -> done (non-régression)
5. run_tool réseau fencé + kill switch pendant sleep -> killed (surveillance)
Aucun trafic externe : seuls /bin/echo, /bin/sleep et le faux /tmp/echo locaux.
"""

from __future__ import annotations

# ruff: noqa: E501, S108
import asyncio
import contextlib
import sys
import uuid

from arq import create_pool
from arq.connections import RedisSettings
from arq.jobs import Job
from redis.exceptions import RedisError

sys.path.insert(0, ".")
from app.security.egress_lock import EgressLock  # noqa: E402

URL = "redis://127.0.0.1:6379/0"
ENG = uuid.UUID("11111111-1111-4111-8111-111111111111")
_RUN = uuid.uuid4().hex[:8]


async def _result(pool, job_id: str, timeout_s: float = 30.0):
    job = Job(job_id, pool)
    deadline = asyncio.get_running_loop().time() + timeout_s
    while asyncio.get_running_loop().time() < deadline:
        try:
            info = await job.result_info()
        except (RedisError, OSError):
            info = None
        if info is not None and info.result is not None:
            return info.result
        await asyncio.sleep(0.2)
    return None


async def _main() -> int:
    pool = await create_pool(RedisSettings.from_dsn(URL))
    lock = EgressLock(pool)
    verdicts: dict[str, bool] = {}

    async def _run(fn: str, args: list, fencing, suffix: str):
        job = f"r1-{_RUN}-{suffix}"
        await pool.enqueue_job(fn, args, 20.0, fencing, _job_id=job)
        return job, await _result(pool, job)

    # 1. vrai exécutable autorisé sans fencing
    job, r = await _run("run_noop", ["/bin/echo", "r1-real-ok"], None, "s1")
    print(job, r)
    verdicts[job] = r is not None and r.get("status") == "done" and "r1-real-ok" in (r.get("stdout") or "")

    # 2. usurpateur /tmp/echo sans fencing : refusé, jamais exécuté
    job, r = await _run("run_noop", ["/tmp/echo", "r1-impostor"], None, "s2")
    print(job, r)
    verdicts[job] = (
        r is not None and r.get("status") == "failed"
        and "fencing_missing" in (r.get("error") or "")
        and "r1-impostor" not in (r.get("stdout") or "")
    )

    # 3. chemins ambigus / inconnus sans fencing
    for i, args in enumerate(
        (
            ["echo", "bare"],
            ["./echo", "rel"],
            ["/bin/../bin/echo", "dotdot"],
            ["/usr/bin/cat", "/etc/hostname"],
        ),
        start=3,
    ):
        job, r = await _run("run_noop", args, None, f"s{i}")
        print(job, r)
        verdicts[job] = (
            r is not None and r.get("status") == "failed"
            and "fencing_missing" in (r.get("error") or "")
        )

    # 4. réseau avec fencing valide : non-régression
    handle = await lock.acquire(ENG)
    assert handle is not None
    f = {
        "engagement_id": str(ENG),
        "epoch": handle.lease.epoch,
        "token": handle.lease.token,
    }
    job, r = await _run("run_tool", ["/bin/echo", "r1-fenced-ok"], f, "s7")
    print(job, r)
    verdicts[job] = r is not None and r.get("status") == "done" and "r1-fenced-ok" in (r.get("stdout") or "")

    # 5. surveillance : sleep fencé tué par kill switch pendant l'exécution
    job = f"r1-{_RUN}-s8"
    await pool.enqueue_job("run_tool", ["/bin/sleep", "60"], 20.0, f, _job_id=job)
    await asyncio.sleep(2.0)
    await pool.set("system:kill_switch", "1")
    r5 = await _result(pool, job, timeout_s=30.0)
    await pool.delete("system:kill_switch")
    print(job, r5)
    verdicts[job] = r5 is not None and r5.get("status") == "killed"
    with contextlib.suppress(Exception):
        await lock.release(handle)

    for k, v in verdicts.items():
        print(f"{k}: {'PASS' if v else 'FAIL'}")
    ok = all(verdicts.values())
    print("VERDICT", "PASS" if ok else "FAIL")
    await pool.aclose()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(_main()))
