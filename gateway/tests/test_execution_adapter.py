"""Tests de contrat pour ExecutionAdapter (P1b.0).

Valide l'interface et le comportement attendus de TOUTE implémentation
d'ExecutionAdapter (InMemoryAdapter, ArqAdapter futur) via des tests
de contrat réutilisables.

Les tests utilisent InMemoryAdapter comme double déterministe sans Redis.
"""

import asyncio
import uuid

import pytest

from app.execution.adapter import (
    AdapterUnavailableError,
    JobNotFoundError,
    JobResult,
    JobSpec,
    JobTimeoutError,
)
from app.execution.inmemory_adapter import InMemoryAdapter

# --- Fixtures ---

@pytest.fixture
def adapter() -> InMemoryAdapter:
    """Fournit un InMemoryAdapter frais pour chaque test."""
    return InMemoryAdapter()


@pytest.fixture
def valid_spec() -> JobSpec:
    """Spécification de job valide pour les tests."""
    return JobSpec(
        module="recon.m02_subdomains",
        tool="subfinder",
        target="example.com",
        args_json={"args": ["subfinder", "-d", "example.com"], "timeout_seconds": 60.0},
        timeout_seconds=60.0,
        phase="recon",
    )


# --- Tests de contrat : enqueue ---

async def test_enqueue_returns_unique_uuid(adapter: InMemoryAdapter, valid_spec: JobSpec) -> None:
    """enqueue retourne un UUID unique à chaque appel."""
    id1 = await adapter.enqueue(valid_spec)
    id2 = await adapter.enqueue(valid_spec)
    assert isinstance(id1, uuid.UUID)
    assert isinstance(id2, uuid.UUID)
    assert id1 != id2


async def test_enqueue_creates_job_in_queued_state(
    adapter: InMemoryAdapter, valid_spec: JobSpec
) -> None:
    """Le job créé est en état 'queued'."""
    job_id = await adapter.enqueue(valid_spec)
    state = adapter.get_job_state(job_id)
    assert state is not None
    assert state.status == "queued"
    assert state.spec == valid_spec


async def test_enqueue_rejects_invalid_timeout(
    adapter: InMemoryAdapter, valid_spec: JobSpec
) -> None:
    """enqueue rejette un timeout <= 0."""
    invalid_spec = JobSpec(
        module=valid_spec.module,
        tool=valid_spec.tool,
        target=valid_spec.target,
        args_json=valid_spec.args_json,
        timeout_seconds=0.0,
        phase=valid_spec.phase,
    )
    with pytest.raises(ValueError, match="timeout_seconds doit être > 0"):
        await adapter.enqueue(invalid_spec)


async def test_enqueue_rejects_missing_required_fields(adapter: InMemoryAdapter) -> None:
    """enqueue rejette si module/tool/target manquent."""
    for field_name in ("module", "tool", "target"):
        kwargs = {
            "module": "m",
            "tool": "t",
            "target": "example.com",
            "args_json": {},
            "timeout_seconds": 10.0,
            "phase": "recon",
        }
        kwargs[field_name] = ""
        with pytest.raises(ValueError, match="sont requis"):
            await adapter.enqueue(JobSpec(**kwargs))


async def test_enqueue_raises_when_unhealthy(adapter: InMemoryAdapter, valid_spec: JobSpec) -> None:
    """enqueue lève AdapterUnavailableError si l'adaptateur est unhealthy."""
    adapter.set_healthy(False)
    with pytest.raises(AdapterUnavailableError):
        await adapter.enqueue(valid_spec)


# --- Tests de contrat : get_result ---

async def test_get_result_returns_done_by_default(
    adapter: InMemoryAdapter, valid_spec: JobSpec
) -> None:
    """get_result retourne un JobResult status='done' par défaut."""
    job_id = await adapter.enqueue(valid_spec)
    result = await adapter.get_result(job_id)

    assert isinstance(result, JobResult)
    assert result.job_id == job_id
    assert result.status == "done"
    assert result.exit_code == 0
    assert result.duration_ms >= 0
    assert valid_spec.tool in result.stdout
    assert valid_spec.target in result.stdout


async def test_get_result_idempotent_on_done(adapter: InMemoryAdapter, valid_spec: JobSpec) -> None:
    """Appels répétés de get_result sur un job terminé retournent le même résultat."""
    job_id = await adapter.enqueue(valid_spec)
    r1 = await adapter.get_result(job_id)
    r2 = await adapter.get_result(job_id)
    assert r1.job_id == r2.job_id
    assert r1.status == r2.status
    assert r1.stdout == r2.stdout


async def test_get_result_raises_on_unknown_job(adapter: InMemoryAdapter) -> None:
    """get_result lève JobNotFoundError pour un job_id inconnu."""
    unknown_id = uuid.uuid4()
    with pytest.raises(JobNotFoundError, match="introuvable"):
        await adapter.get_result(unknown_id)


async def test_get_result_respects_timeout(adapter: InMemoryAdapter, valid_spec: JobSpec) -> None:
    """get_result lève JobTimeoutError si le timeout caller est dépassé."""
    # Injecter un job déjà en état 'running' sans résultat -> attend sur _done_event
    from app.execution.inmemory_adapter import _JobState
    job_id = uuid.uuid4()
    job = _JobState(spec=valid_spec)
    job.status = "running"  # Déjà running, pas de résultat -> attend l'event
    adapter._jobs[job_id] = job
    # Ne pas appeler _done_event.set() -> attente infinie dans get_result

    with pytest.raises(JobTimeoutError):
        await adapter.get_result(job_id, timeout_seconds=0.05)


async def test_get_result_raises_when_unhealthy(
    adapter: InMemoryAdapter, valid_spec: JobSpec
) -> None:
    """get_result lève AdapterUnavailableError si l'adaptateur est unhealthy."""
    job_id = await adapter.enqueue(valid_spec)
    adapter.set_healthy(False)
    with pytest.raises(AdapterUnavailableError):
        await adapter.get_result(job_id)


# --- Tests de contrat : cancel ---

async def test_cancel_returns_true_on_queued_job(
    adapter: InMemoryAdapter, valid_spec: JobSpec
) -> None:
    """cancel retourne True et marque 'killed' sur un job queued."""
    job_id = await adapter.enqueue(valid_spec)
    # Ne pas appeler get_result -> reste 'queued'
    cancelled = await adapter.cancel(job_id)
    assert cancelled is True

    state = adapter.get_job_state(job_id)
    assert state is not None
    assert state.status == "killed"
    assert state.result is not None
    assert state.result.status == "killed"


async def test_cancel_returns_true_on_running_job(
    adapter: InMemoryAdapter, valid_spec: JobSpec
) -> None:
    """cancel retourne True sur un job running (transition vers killed)."""
    job_id = await adapter.enqueue(valid_spec)
    # Passer en running sans finir
    state = adapter.get_job_state(job_id)
    assert state is not None
    state.status = "running"

    cancelled = await adapter.cancel(job_id)
    assert cancelled is True

    state = adapter.get_job_state(job_id)
    assert state.status == "killed"


async def test_cancel_returns_false_on_done_job(
    adapter: InMemoryAdapter, valid_spec: JobSpec
) -> None:
    """cancel retourne False sur un job déjà terminé (idempotent)."""
    job_id = await adapter.enqueue(valid_spec)
    await adapter.get_result(job_id)  # passe à 'done'

    cancelled = await adapter.cancel(job_id)
    assert cancelled is False

    state = adapter.get_job_state(job_id)
    assert state.status == "done"  # inchangé


async def test_cancel_returns_false_on_failed_job(
    adapter: InMemoryAdapter, valid_spec: JobSpec
) -> None:
    """cancel retourne False sur un job failed (idempotent)."""
    job_id = await adapter.enqueue(valid_spec)
    adapter.set_job_result(job_id, JobResult(
        job_id=job_id,
        status="failed",
        stdout="",
        exit_code=1,
        duration_ms=10,
        error="simulated failure",
    ))

    cancelled = await adapter.cancel(job_id)
    assert cancelled is False


async def test_cancel_returns_false_on_killed_job(
    adapter: InMemoryAdapter, valid_spec: JobSpec
) -> None:
    """cancel retourne False sur un job déjà killed (idempotent)."""
    job_id = await adapter.enqueue(valid_spec)
    await adapter.cancel(job_id)  # premier cancel -> True

    cancelled = await adapter.cancel(job_id)  # second cancel
    assert cancelled is False


async def test_cancel_returns_false_on_unknown_job(adapter: InMemoryAdapter) -> None:
    """cancel retourne False pour un job_id inconnu (pas d'erreur)."""
    cancelled = await adapter.cancel(uuid.uuid4())
    assert cancelled is False


async def test_cancel_raises_when_unhealthy(adapter: InMemoryAdapter, valid_spec: JobSpec) -> None:
    """cancel lève AdapterUnavailableError si l'adaptateur est unhealthy."""
    job_id = await adapter.enqueue(valid_spec)
    adapter.set_healthy(False)
    with pytest.raises(AdapterUnavailableError):
        await adapter.cancel(job_id)


# --- Tests de contrat : health_check ---

async def test_health_check_returns_true_when_healthy(adapter: InMemoryAdapter) -> None:
    """health_check retourne True quand l'adaptateur est sain."""
    assert await adapter.health_check() is True


async def test_health_check_returns_false_when_unhealthy(adapter: InMemoryAdapter) -> None:
    """health_check retourne False quand l'adaptateur est marqué unhealthy."""
    adapter.set_healthy(False)
    assert await adapter.health_check() is False


async def test_health_check_never_raises(adapter: InMemoryAdapter) -> None:
    """health_check ne lève JAMAIS d'exception, même unhealthy."""
    adapter.set_healthy(False)
    # Ne doit pas lever
    result = await adapter.health_check()
    assert result is False


# --- Tests de comportement : isolation et concurrence ---

async def test_jobs_are_isolated(adapter: InMemoryAdapter, valid_spec: JobSpec) -> None:
    """Chaque job a son état indépendant."""
    id1 = await adapter.enqueue(valid_spec)
    id2 = await adapter.enqueue(JobSpec(
        module="recon.m04_hosts",
        tool="httpx",
        target="example.com",
        args_json={},
        timeout_seconds=30.0,
        phase="recon",
    ))

    await adapter.cancel(id1)
    r1 = await adapter.get_result(id1)
    r2 = await adapter.get_result(id2)

    assert r1.status == "killed"
    assert r2.status == "done"  # id2 non affecté


async def test_concurrent_enqueue_and_get_result(
    adapter: InMemoryAdapter, valid_spec: JobSpec
) -> None:
    """Enqueue et get_result concurrents fonctionnent correctement."""
    async def enqueue_and_wait() -> JobResult:
        jid = await adapter.enqueue(valid_spec)
        return await adapter.get_result(jid)

    results = await asyncio.gather(*[enqueue_and_wait() for _ in range(10)])
    assert len(results) == 10
    assert all(r.status == "done" for r in results)
    assert len({r.job_id for r in results}) == 10  # tous uniques


# --- Tests d'injection de résultats (pour tests d'intégration) ---

async def test_set_job_result_allows_custom_result(
    adapter: InMemoryAdapter, valid_spec: JobSpec
) -> None:
    """set_job_result permet d'injecter un résultat personnalisé."""
    job_id = await adapter.enqueue(valid_spec)
    custom = JobResult(
        job_id=job_id,
        status="failed",
        stdout="error output",
        exit_code=2,
        duration_ms=100,
        error="custom error",
    )
    adapter.set_job_result(job_id, custom)

    result = await adapter.get_result(job_id)
    assert result.status == "failed"
    assert result.exit_code == 2
    assert result.error == "custom error"


async def test_set_job_result_on_unknown_job_is_noop(adapter: InMemoryAdapter) -> None:
    """set_job_result sur job inconnu ne fait rien (pas d'erreur)."""
    adapter.set_job_result(uuid.uuid4(), JobResult(
        job_id=uuid.uuid4(),
        status="done",
        stdout="",
        exit_code=0,
        duration_ms=0,
    ))
    # Pas d'exception


# --- Tests de machine à états ---

async def test_state_transitions_queued_running_done(
    adapter: InMemoryAdapter, valid_spec: JobSpec
) -> None:
    """Vérifie la séquence d'états : queued -> running -> done."""
    job_id = await adapter.enqueue(valid_spec)
    state = adapter.get_job_state(job_id)
    assert state.status == "queued"

    # Lancer get_result en arrière-plan
    task = asyncio.create_task(adapter.get_result(job_id))
    # Attendre un tout petit peu pour laisser la tâche démarrer et passer à 'running'
    await asyncio.sleep(0.001)
    state = adapter.get_job_state(job_id)
    # Le statut doit avoir changé de 'queued' (soit running, soit done selon la rapidité)
    assert state.status in ("running", "done")

    result = await task
    assert result.status == "done"
    state = adapter.get_job_state(job_id)
    assert state.status == "done"


# --- Tests d'erreurs personnalisées ---

def test_custom_exceptions_inherit_from_base() -> None:
    """Toutes les exceptions personnalisées héritent d'ExecutionAdapterError."""
    from app.execution.adapter import ExecutionAdapterError

    assert issubclass(JobNotFoundError, ExecutionAdapterError)
    assert issubclass(JobTimeoutError, ExecutionAdapterError)
    assert issubclass(AdapterUnavailableError, ExecutionAdapterError)
