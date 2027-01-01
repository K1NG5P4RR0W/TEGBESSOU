"""Probe runtime Docker V1-E1/DEC-013 (niveau R, DEC-012 D6).

À exécuter sur l'hôte contre le Redis de la stack (`redis://127.0.0.1:6379/0`)
avec le worker de production reconstruit qui consomme les jobs :
    python3 tests/runtime_fencing_dec013.py            # phases 1-6
    python3 tests/runtime_fencing_dec013.py midrun     # phase perte Redis

Scénarios (enqueue arq DIRECT, bypass adaptateurs — TC-6) :
1. run_subfinder sans fencing        -> failed/fencing_missing, aucun stdout
2. run_httpx sans fencing            -> failed/fencing_missing
3. run_tool sans fencing             -> failed/fencing_missing
4. run_noop echo local sans fencing  -> done (TC-5 exemption)
5. run_tool avec fencing valide      -> done
6. run_tool fencing valide puis bail remplacé pendant sleep -> killed/fencing_lost
7. (midrun) perte Redis pendant sleep fencé -> killed (redis_unavailable/fencing_lost),
   puis job frais après rétablissement -> done (TC-4)
Aucun trafic externe : seuls /bin/echo et /bin/sleep locaux sont exécutés.
"""

from __future__ import annotations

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
_RUN = uuid.uuid4().hex[:8]  # ids uniques : résultats arq conservés 24 h


async def _result(pool, job_id: str, timeout_s: float = 30.0):
    job = Job(job_id, pool)
    deadline = asyncio.get_running_loop().time() + timeout_s
    while asyncio.get_running_loop().time() < deadline:
        try:
            info = await job.result_info()
        except (RedisError, OSError):
            info = None  # perte Redis tolérée pendant l'attente (phase midrun)
        if info is not None and info.result is not None:
            return info.result
        await asyncio.sleep(0.2)
    return None


def _fencing(token: str, epoch: int) -> dict:
    return {"engagement_id": str(ENG), "epoch": epoch, "token": token}


async def _phase_midrun() -> int:
    pool = await create_pool(RedisSettings.from_dsn(URL))
    redis = pool
    lock = EgressLock(redis)
    handle = await lock.acquire(ENG)
    assert handle is not None, "bail non acquis"
    f = _fencing(handle.lease.token, handle.lease.epoch)
    await pool.enqueue_job(
        "run_tool", ["/bin/sleep", "60"], 30.0, f, _job_id=f"dec013-{_RUN}-midrun"
    )
    print("MIDRUN_READY", flush=True)
    # Finalisation bornée (~8 s) puis, si la coupure la dépasse, re-pick
    # après expiration in_progress (~90 s) et classification fencing à la
    # reprise : tué pendant la coupure OU refusé à la reprise = conforme.
    result = await _result(pool, f"dec013-{_RUN}-midrun", timeout_s=180.0)
    print("MIDRUN_RESULT", result, flush=True)
    ok = result is not None and (
        result.get("status") == "killed"
        or (result.get("status") == "failed" and "fencing" in (result.get("error") or ""))
    )
    # reprise : job frais fencé après rétablissement
    with contextlib.suppress(Exception):
        await lock.release(handle)
    handle2 = await lock.acquire(ENG)
    if handle2 is not None:
        f2 = _fencing(handle2.lease.token, handle2.lease.epoch)
        await pool.enqueue_job(
            "run_tool", ["/bin/echo", "after-recovery"], 10.0, f2,
            _job_id=f"dec013-{_RUN}-after",
        )
        after = await _result(pool, f"dec013-{_RUN}-after", timeout_s=30.0)
        print("AFTER_RECOVERY_RESULT", after, flush=True)
        ok = ok and after is not None and after.get("status") == "done"
        await lock.release(handle2)
    await pool.aclose()
    print("MIDRUN_VERDICT", "PASS" if ok else "FAIL")
    return 0 if ok else 1


async def _main() -> int:
    pool = await create_pool(RedisSettings.from_dsn(URL))
    redis = pool
    lock = EgressLock(redis)
    verdicts: dict[str, bool] = {}

    async def _enqueue(fn: str, args: list, timeout: float, fencing, job: str):
        await pool.enqueue_job(fn, args, timeout, fencing, _job_id=job)
        return await _result(pool, job)

    # 1-3 : réseau sans fencing (enqueue direct pool)
    for fn, suffix in (
        ("run_subfinder", "s1"),
        ("run_httpx", "s2"),
        ("run_tool", "s3"),
    ):
        job = f"dec013-{_RUN}-{suffix}"
        r = await _enqueue(fn, ["/bin/echo", f"no-run-{job}"], 10.0, None, job)
        print(job, r)
        verdicts[job] = (
            r is not None and r.get("status") == "failed"
            and "fencing_missing" in (r.get("error") or "")
            and "no-run" not in (r.get("stdout") or "")
        )

    # 4 : local pur exempté
    s4 = f"dec013-{_RUN}-s4"
    r = await pool.enqueue_job(
        "run_noop", ["/bin/echo", "local-ok"], 10.0, _job_id=s4
    )
    assert r is not None
    r4 = await _result(pool, s4)
    print(s4, r4)
    verdicts[s4] = r4 is not None and r4.get("status") == "done"

    # 5 : fencing valide
    handle = await lock.acquire(ENG)
    assert handle is not None
    f = _fencing(handle.lease.token, handle.lease.epoch)
    s5 = f"dec013-{_RUN}-s5"
    r5 = await _enqueue("run_tool", ["/bin/echo", "fenced-ok"], 10.0, f, s5)
    print(s5, r5)
    verdicts[s5] = r5 is not None and r5.get("status") == "done"

    # 6 : bail remplacé pendant l'exécution (TC-3)
    s6 = f"dec013-{_RUN}-s6"
    await pool.enqueue_job(
        "run_tool", ["/bin/sleep", "60"], 30.0, f, _job_id=s6
    )
    await asyncio.sleep(2.0)
    await lock.release(handle)
    handle2 = await lock.acquire(uuid.UUID("33333333-3333-4333-8333-333333333333"))
    assert handle2 is not None
    r6 = await _result(pool, s6, timeout_s=30.0)
    print(s6, r6)
    verdicts[s6] = (
        r6 is not None and r6.get("status") == "killed"
        and r6.get("error") == "fencing_lost"
    )
    await lock.release(handle2)

    for k, v in verdicts.items():
        print(f"{k}: {'PASS' if v else 'FAIL'}")
    ok = all(verdicts.values())
    print("VERDICT", "PASS" if ok else "FAIL")
    await pool.aclose()
    return 0 if ok else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "midrun":
        sys.exit(asyncio.run(_phase_midrun()))
    sys.exit(asyncio.run(_main()))
