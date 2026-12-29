"""Tests unitaires — machine à états P1a.5.1 (conception P1a.5.0 §4, §5, §7).

Niveau de preuve : UNITAIRE (aucune base, aucun Redis — pur Python).
Les comportements PostgreSQL réels (CAS, index partiels, contraintes,
concurrence) sont couverts par tests/test_p1a51_persistence.py (intégration,
PostgreSQL réel via pgserver) — aucun test de ce fichier ne doit être présenté
comme une preuve de comportement PostgreSQL réel.
"""

import uuid

import pytest

from app.execution.phase_state import (
    ACTIVE_PHASE_STATUSES,
    ACTIVE_TASK_STATUSES,
    SETTLED_PHASE_STATUSES,
    TERMINAL_PHASE_STATUSES,
    TERMINAL_TASK_STATUSES,
    AgentTaskRecordStatus,
    PhaseExecutionStatus,
    PhaseTransitionError,
    TaskTransitionError,
    assert_phase_transition,
    assert_task_transition,
    can_phase_transition,
    can_task_transition,
    is_active_phase_status,
    is_settled_phase_status,
    module_idempotency_key,
)

P = PhaseExecutionStatus
T = AgentTaskRecordStatus


def test_section_4_2_transitions_all_allowed() -> None:
    """Toutes les transitions du diagramme §4.2 sont autorisées."""
    allowed = [
        (P.PENDING, P.RUNNING),  # driver start
        (P.PENDING, P.FAILED),  # activation politique échouée
        (P.PENDING, P.CANCELLED),
        (P.RUNNING, P.PAUSED),  # checkpoint humain requis
        (P.PAUSED, P.RUNNING),  # checkpoint approuvé
        (P.PAUSED, P.FAILED),  # checkpoint rejeté
        (P.PAUSED, P.CANCELLED),
        (P.RUNNING, P.COMPLETED),  # tous modules done
        (P.RUNNING, P.FAILED),  # module échoué / timeout / fencing perdu
        (P.RUNNING, P.INTERRUPTED),  # réconciliateur : heartbeat stale
        (P.RUNNING, P.CANCELLED),  # cancel soldé
        (P.INTERRUPTED, P.RESUMED),  # reprise explicite -> successeur (§11.3)
        (P.INTERRUPTED, P.FAILED),  # abort opérateur
        (P.INTERRUPTED, P.CANCELLED),  # cancel opérateur
    ]
    for current, target in allowed:
        assert can_phase_transition(current, target), (
            f"{current.value} -> {target.value} doit être autorisée (§4.2)"
        )
        assert_phase_transition(current, target)  # ne doit pas lever


def test_settled_states_never_reopen() -> None:
    """Les états soldés (completed/failed/cancelled/resumed) ne rouvrent jamais."""
    assert SETTLED_PHASE_STATUSES == {
        P.COMPLETED,
        P.FAILED,
        P.CANCELLED,
        P.RESUMED,
    }
    for settled in SETTLED_PHASE_STATUSES:
        for target in PhaseExecutionStatus:
            if target == settled:
                continue
            assert not can_phase_transition(settled, target), (
                f"{settled.value} -> {target.value} doit être interdite (état soldé)"
            )
            with pytest.raises(PhaseTransitionError):
                assert_phase_transition(settled, target)


def test_fast_resume_forbidden_by_default() -> None:
    """Règle cardinale §6.4.1 (C1/P1a.5.0.3) : reprise rapide interdite.

    `interrupted -> running` (même identité) est INTERDITE par défaut : la
    preuve suffisante de neutralisation de l'ancien pilote n'est pas
    démontrable par aucun mécanisme existant (Q-01 non arbitré, §17.5).
    Aucun état ni aucun drapeau de cette bibliothèque ne l'ouvre.
    """
    assert not can_phase_transition(P.INTERRUPTED, P.RUNNING)
    with pytest.raises(PhaseTransitionError):
        assert_phase_transition(P.INTERRUPTED, P.RUNNING)


def test_forbidden_transitions_rejected() -> None:
    forbidden = [
        (P.PENDING, P.COMPLETED),
        (P.PENDING, P.PAUSED),
        # §4.2 ne liste pas pending -> interrupted (ambiguïté §6.2 signalée
        # au rapport P1a.5.1 ; la table §4.2 est implémentée strictement).
        (P.PENDING, P.INTERRUPTED),
        (P.PENDING, P.RESUMED),
        (P.RUNNING, P.PENDING),
        (P.RUNNING, P.RESUMED),
        (P.PAUSED, P.COMPLETED),
        (P.PAUSED, P.INTERRUPTED),
        (P.PAUSED, P.PAUSED),
    ]
    for current, target in forbidden:
        assert not can_phase_transition(current, target), (
            f"{current.value} -> {target.value} doit être interdite"
        )
        with pytest.raises(PhaseTransitionError):
            assert_phase_transition(current, target)


def test_interrupted_non_terminal_resumed_settled_not_result() -> None:
    """§4.1–§4.2 : interrupted non terminal ; resumed soldé mais pas résultat."""
    assert P.INTERRUPTED in ACTIVE_PHASE_STATUSES
    assert P.INTERRUPTED not in TERMINAL_PHASE_STATUSES
    assert P.INTERRUPTED not in SETTLED_PHASE_STATUSES
    assert P.RESUMED in SETTLED_PHASE_STATUSES
    assert P.RESUMED not in TERMINAL_PHASE_STATUSES
    assert TERMINAL_PHASE_STATUSES == {P.COMPLETED, P.FAILED, P.CANCELLED}
    assert ACTIVE_PHASE_STATUSES == {P.PENDING, P.RUNNING, P.PAUSED, P.INTERRUPTED}
    assert is_settled_phase_status("resumed")
    assert is_settled_phase_status("completed")
    assert not is_settled_phase_status("interrupted")
    assert not is_settled_phase_status("running")
    assert is_active_phase_status("pending")
    assert not is_active_phase_status("cancelled")


def test_unknown_status_value_rejected() -> None:
    with pytest.raises(ValueError):
        PhaseExecutionStatus("statut_inexistant")
    with pytest.raises(ValueError):
        AgentTaskRecordStatus("statut_inexistant")


def test_agent_task_allowed_transitions() -> None:
    """Transitions dérivées (§4.4 + contrat AgentTask + §6.3/§11.3)."""
    allowed = [
        (T.PENDING, T.QUEUED),  # enqueue après persistance
        (T.PENDING, T.CANCELLED),  # annulation avant enqueue (dérivée, documentée)
        (T.QUEUED, T.RUNNING),  # contrat : start()
        (T.QUEUED, T.KILLED),  # contrat / fencing
        (T.QUEUED, T.CANCELLED),  # contrat : cancel()
        (T.QUEUED, T.UNKNOWN),  # classification §6.3 (dérivée, documentée)
        (T.RUNNING, T.DONE),
        (T.RUNNING, T.FAILED),
        (T.RUNNING, T.PARTIAL),
        (T.RUNNING, T.KILLED),
        (T.RUNNING, T.UNKNOWN),  # classification §6.3 (dérivée, documentée)
        (T.UNKNOWN, T.SKIPPED),  # décision opérateur explicite (§11.3)
    ]
    for current, target in allowed:
        assert can_task_transition(current, target), (
            f"{current.value} -> {target.value} doit être autorisée"
        )
        assert_task_transition(current, target)


def test_agent_task_terminal_rows_never_reopen() -> None:
    """A1/§7.1-3 : une ligne terminée n'est jamais ré-ouverte.

    Le requeue() in-memory du contrat (failed/partial/killed -> queued,
    attempt+1) n'a PAS d'équivalent sur la ligne persistée : une nouvelle
    tentative est une NOUVELLE ligne (UNIQUE (phase_execution_id, module_id,
    attempt)).
    """
    assert TERMINAL_TASK_STATUSES == {
        T.DONE,
        T.FAILED,
        T.KILLED,
        T.PARTIAL,
        T.CANCELLED,
        T.SKIPPED,
    }
    for terminal in TERMINAL_TASK_STATUSES:
        for target in AgentTaskRecordStatus:
            if target == terminal:
                continue
            assert not can_task_transition(terminal, target), (
                f"{terminal.value} -> {target.value} doit être interdite"
            )
            with pytest.raises(TaskTransitionError):
                assert_task_transition(terminal, target)


def test_agent_task_forbidden_transitions() -> None:
    forbidden = [
        (T.PENDING, T.RUNNING),  # jamais démarrée sans enqueue
        (T.PENDING, T.DONE),
        (T.PENDING, T.UNKNOWN),  # preuve de non-démarrage (§6.3) : pas incertain
        (T.RUNNING, T.CANCELLED),  # contrat : cancel uniquement depuis queued
        (T.UNKNOWN, T.QUEUED),  # relance automatique interdite (A1)
        (T.UNKNOWN, T.DONE),
        (T.FAILED, T.QUEUED),  # requeue = nouvelle ligne, pas de ré-ouverture
        (T.KILLED, T.QUEUED),
        (T.DONE, T.SKIPPED),  # disposition skipped = ligne successeure née skipped
    ]
    for current, target in forbidden:
        assert not can_task_transition(current, target), (
            f"{current.value} -> {target.value} doit être interdite"
        )
        with pytest.raises(TaskTransitionError):
            assert_task_transition(current, target)


def test_active_task_statuses_include_unknown() -> None:
    """`unknown` est non terminal (décision opérateur obligatoire, §6.3)."""
    assert ACTIVE_TASK_STATUSES == {T.PENDING, T.QUEUED, T.RUNNING, T.UNKNOWN}
    assert T.UNKNOWN not in TERMINAL_TASK_STATUSES


def test_module_idempotency_key_derivation() -> None:
    """Clé dérivée §5.1b : "{phase_execution_id}:{module_id}:{attempt}"."""
    run_id = uuid.uuid4()
    key = module_idempotency_key(run_id, "recon.m01_osint", 1)
    assert key == f"{run_id}:recon.m01_osint:1"
    # Déterministe : deux appels identiques -> même clé (dédoublonnage §7.1-3).
    assert key == module_idempotency_key(run_id, "recon.m01_osint", 1)
    # Tentatives et modules distincts -> clés distinctes.
    assert key != module_idempotency_key(run_id, "recon.m01_osint", 2)
    assert key != module_idempotency_key(run_id, "recon.m02_subdomains", 1)
    assert key != module_idempotency_key(uuid.uuid4(), "recon.m01_osint", 1)
    with pytest.raises(ValueError):
        module_idempotency_key(run_id, "recon.m01_osint", 0)
    with pytest.raises(ValueError):
        module_idempotency_key(run_id, "", 1)
    with pytest.raises(ValueError):
        module_idempotency_key(run_id, "   ", 1)
