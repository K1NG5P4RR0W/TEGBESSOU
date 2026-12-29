"""Tests de la migration v007 sur PostgreSQL RÉEL (base dédiée par test).

Niveau de preuve : MIGRATION sur PostgreSQL réel — serveur pgserver dédié à ce
module (aucune interference avec la base de session `tegbessou_test`), une
base jetable par test, Alembic exécuté réellement (v001→v006, puis v007 ;
rollback v007→v006). Couverture exigée par la mission P1a.5.1 §5/§7 et la
conception §16 (R-01) : conversion de données existantes sans perte, garde
d'échec explicite sur doublons actifs, rollback propre, refus fail-closed du
rollback sur historique, forme du schéma au head.

Aucune donnée réelle n'est modifiée ; aucune migration destructive n'est
exécutée en dehors de ces bases jetables.
"""

from __future__ import annotations

import os
import pathlib
import urllib.parse
import uuid
from collections.abc import Iterator

import pgserver
import psycopg
import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy.exc import SQLAlchemyError

from alembic import command

GATEWAY_DIR = pathlib.Path(__file__).resolve().parent.parent
ALEMBIC_INI = str(GATEWAY_DIR / "alembic.ini")


@pytest.fixture(scope="module")
def pg_server(tmp_path_factory: pytest.TempPathFactory):
    """Serveur PostgreSQL dédié au module (initdb une fois)."""
    data_dir = tmp_path_factory.mktemp("pgdata_v007")
    return pgserver.get_server(data_dir)


def _alembic_config(db_name: str, host: str) -> Config:
    config = Config(ALEMBIC_INI)
    config.set_main_option("script_location", str(GATEWAY_DIR / "alembic"))
    os.environ["ALEMBIC_DATABASE_URL"] = (
        f"postgresql+psycopg://postgres@/{db_name}?host={host}"
    )
    return config


def _upgrade(config: Config, target: str) -> None:
    command.upgrade(config, target)


def _downgrade(config: Config, target: str) -> None:
    command.downgrade(config, target)


@pytest.fixture
def mig_db(pg_server) -> Iterator[tuple[psycopg.Connection, str, str]]:
    """Base jetable migrée à v006 — (connexion psycopg, nom de base, host)."""
    uri = pg_server.get_uri()
    host = urllib.parse.parse_qs(urllib.parse.urlparse(uri).query)["host"][0]
    db_name = f"mig_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(
        host=host, dbname="postgres", user="postgres", autocommit=True
    ) as admin:
        admin.execute(f'CREATE DATABASE "{db_name}"')
    previous = os.environ.get("ALEMBIC_DATABASE_URL")
    try:
        _upgrade(_alembic_config(db_name, host), "v006")
        conn = psycopg.connect(
            host=host, dbname=db_name, user="postgres", autocommit=True
        )
    except BaseException:
        with psycopg.connect(
            host=host, dbname="postgres", user="postgres", autocommit=True
        ) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)')
        raise
    try:
        yield conn, db_name, host
    finally:
        conn.close()
        if previous is None:
            os.environ.pop("ALEMBIC_DATABASE_URL", None)
        else:
            os.environ["ALEMBIC_DATABASE_URL"] = previous
        with psycopg.connect(
            host=host, dbname="postgres", user="postgres", autocommit=True
        ) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)')


def _to_head(db_name: str, host: str) -> None:
    _upgrade(_alembic_config(db_name, host), "head")


def _to_v006(db_name: str, host: str) -> None:
    _downgrade(_alembic_config(db_name, host), "v006")


def _seed_execution_data(conn: psycopg.Connection) -> tuple[str, str]:
    """Engagement + workflow + phase_execution (completed) + checkpoint à v006."""
    user_id = conn.execute(
        "INSERT INTO users (email, password_hash, totp_secret, role) "
        "VALUES (%s, 'x', '\\x00', 'lead') RETURNING id",
        (f"mig_{uuid.uuid4().hex[:8]}@t.test",),
    ).fetchone()[0]
    eng_id = conn.execute(
        "INSERT INTO engagements (name, mode, schema_name, owner_id) "
        "VALUES ('MIG', 'ctf', %s, %s) RETURNING id",
        (f"eng_{uuid.uuid4().hex[:8]}", str(user_id)),
    ).fetchone()[0]
    we_id = conn.execute(
        "INSERT INTO workflow_execution (engagement_id, workflow_id, version, status) "
        "VALUES (%s, 'recon', '2026.08', 'completed') RETURNING id",
        (str(eng_id),),
    ).fetchone()[0]
    pe_id = conn.execute(
        "INSERT INTO phase_execution (engagement_id, phase, status, completed_at) "
        "VALUES (%s, 'recon', 'completed', now()) RETURNING id",
        (str(eng_id),),
    ).fetchone()[0]
    conn.execute(
        "INSERT INTO checkpoint (engagement_id, phase_execution_id, "
        "workflow_execution_id, kind, status) VALUES (%s, %s, %s, 'auto', 'approved')",
        (str(eng_id), str(pe_id), str(we_id)),
    )
    return str(eng_id), str(pe_id)


def _column_names(conn: psycopg.Connection, table: str) -> set[str]:
    rows = conn.execute(
        "SELECT column_name FROM information_schema.columns WHERE table_name = %s",
        (table,),
    ).fetchall()
    return {r[0] for r in rows}


def _index_names(conn: psycopg.Connection, table: str) -> set[str]:
    rows = conn.execute(
        "SELECT indexname FROM pg_indexes WHERE tablename = %s", (table,)
    ).fetchall()
    return {r[0] for r in rows}


def _table_names(conn: psycopg.Connection) -> set[str]:
    rows = conn.execute(
        "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
    ).fetchall()
    return {r[0] for r in rows}


def _constraintdefs(conn: psycopg.Connection, table: str, contype: str) -> list[str]:
    rows = conn.execute(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conrelid = %s::regclass AND contype = %s",
        (table, contype),
    ).fetchall()
    return [r[0] for r in rows]


def _alembic_version(conn: psycopg.Connection) -> str:
    return conn.execute("SELECT version_num FROM alembic_version").fetchone()[0]


def test_revision_chain_single_head() -> None:
    """La chaîne v001→…→v006→v007 est linéaire ; v007 est le seul head."""
    script = ScriptDirectory(str(GATEWAY_DIR / "alembic"))
    assert script.get_current_head() == "v007"
    assert script.get_revision("v007").down_revision == "v006"
    assert list(script.get_heads()) == ["v007"]


def test_upgrade_fresh_db_schema_shape(mig_db) -> None:
    """Base vide v006 → head : forme complète du schéma P1a.5.1."""
    conn, db_name, host = mig_db
    _to_head(db_name, host)

    cols = _column_names(conn, "phase_execution")
    for column in (
        "heartbeat_at",
        "workflow_execution_id",
        "egress_epoch",
        "egress_token",
        "policy_version",
        "revocation_state",
        "cancel_requested_at",
        "idempotency_key",
        "attempt",
        "resumed_from",
    ):
        assert column in cols, f"colonne {column} manquante"

    indexes = _index_names(conn, "phase_execution")
    assert "phase_execution_active_uq" in indexes
    assert "phase_execution_idempotency_key_uq" in indexes
    assert "phase_execution_active_heartbeat_ix" in indexes

    # NB : PostgreSQL normalise `IN (...)` en `= ANY (ARRAY[...])` dans
    # pg_get_constraintdef — le filtre porte donc sur « status », pas « status IN ».
    checks = [c for c in _constraintdefs(conn, "phase_execution", "c") if "status" in c]
    assert any(
        "interrupted" in c and "cancelled" in c and "resumed" in c for c in checks
    ), checks
    assert any(
        "revocation_state" in c
        for c in _constraintdefs(conn, "phase_execution", "c")
    )

    tables = _table_names(conn)
    assert "agent_task" in tables
    assert "egress_policy_log" in tables
    assert "hypotheses" not in tables  # D-08 : table reportée, aucune v008

    task_checks = _constraintdefs(conn, "agent_task", "c")
    assert any(
        "pending" in c and "skipped" in c and "unknown" in c for c in task_checks
    )
    task_unique = _constraintdefs(conn, "agent_task", "u")
    assert any(
        "phase_execution_id" in c and "module_id" in c and "attempt" in c
        for c in task_unique
    )
    assert any("idempotency_key" in c for c in task_unique)
    assert "agent_task_phase_execution_status_ix" in _index_names(conn, "agent_task")

    log_unique = _constraintdefs(conn, "egress_policy_log", "u")
    assert any("engagement_id" in c and "policy_version" in c for c in log_unique)
    log_checks = _constraintdefs(conn, "egress_policy_log", "c")
    assert any(
        "published" in c and "revoked" in c and "expired" in c for c in log_checks
    )

    defaults = dict(
        conn.execute(
            "SELECT column_name, column_default FROM information_schema.columns "
            "WHERE table_name = 'phase_execution' AND column_name = 'attempt'"
        ).fetchall()
    )
    assert defaults.get("attempt") is not None and "1" in defaults["attempt"]


def test_conversion_existing_data_lossless(mig_db) -> None:
    """R-01/A7 : données existantes converties sans perte ; historique possible ensuite."""
    conn, db_name, host = mig_db
    eng_id, pe_id = _seed_execution_data(conn)
    _to_head(db_name, host)

    row = conn.execute(
        "SELECT status, attempt, heartbeat_at, workflow_execution_id, resumed_from, "
        "idempotency_key, revocation_state FROM phase_execution WHERE id = %s",
        (pe_id,),
    ).fetchone()
    assert row is not None
    assert row[0] == "completed"
    assert row[1] == 1
    assert row[2] is None and row[3] is None and row[4] is None
    assert row[5] is None and row[6] is None

    assert (
        conn.execute(
            "SELECT count(*) FROM checkpoint WHERE phase_execution_id = %s", (pe_id,)
        ).fetchone()[0]
        == 1
    )
    assert conn.execute("SELECT count(*) FROM workflow_execution").fetchone()[0] == 1

    # Après conversion : un nouveau run actif sur la même phase est possible
    # (l'état soldé a libéré la place) et cohabite avec l'historique.
    conn.execute(
        "INSERT INTO phase_execution (engagement_id, phase, status, attempt) "
        "VALUES (%s, 'recon', 'running', 2)",
        (eng_id,),
    )
    assert (
        conn.execute(
            "SELECT count(*) FROM phase_execution "
            "WHERE engagement_id = %s AND phase = 'recon'",
            (eng_id,),
        ).fetchone()[0]
        == 2
    )
    # Deux runs actifs sur la même phase : refus (index partiel).
    with pytest.raises(psycopg.Error):
        conn.execute(
            "INSERT INTO phase_execution (engagement_id, phase, status) "
            "VALUES (%s, 'recon', 'pending')",
            (eng_id,),
        )


def test_duplicate_active_runs_guard_fails_explicitly(mig_db) -> None:
    """R-01 : doublons actifs => échec explicite de la migration (schéma intact)."""
    conn, db_name, host = mig_db
    eng_id, _ = _seed_execution_data(conn)
    # Simulation d'une dérive hors bande : suppression de l'unicité totale à
    # v006, puis deux lignes actives pour (engagement, phase).
    conn.execute(
        "ALTER TABLE phase_execution "
        "DROP CONSTRAINT phase_execution_engagement_id_phase_key"
    )
    conn.execute(
        "UPDATE phase_execution SET status = 'running' "
        "WHERE engagement_id = %s",
        (eng_id,),
    )
    conn.execute(
        "INSERT INTO phase_execution (engagement_id, phase, status) "
        "VALUES (%s, 'recon', 'running')",
        (eng_id,),
    )
    # Alembic encapsule l'erreur psycopg dans une exception SQLAlchemy.
    with pytest.raises(SQLAlchemyError) as exc_info:
        _to_head(db_name, host)
    message = str(exc_info.value)
    assert "refusée" in message or "double" in message.lower()

    # La migration a échoué : aucun demi-migré. La base reste à v006 et
    # aucune table/colonne P1a.5.1 n'a été créée (la suppression d'unicité
    # faite par ce test simule la dérive hors bande : elle persiste, car
    # commitée avant la migration — le rollback d'Alembic ne la restaure pas,
    # ce n'est pas son rôle).
    assert _alembic_version(conn) == "v006"
    tables = _table_names(conn)
    assert "agent_task" not in tables
    assert "egress_policy_log" not in tables
    cols = _column_names(conn, "phase_execution")
    assert "heartbeat_at" not in cols
    assert "attempt" not in cols
    assert "resumed_from" not in cols


def test_rollback_clean_on_single_run_data(mig_db) -> None:
    """Rollback v007→v006 propre sur données sans historique multiple."""
    conn, db_name, host = mig_db
    _seed_execution_data(conn)
    _to_head(db_name, host)
    _to_v006(db_name, host)

    cols = _column_names(conn, "phase_execution")
    for column in (
        "heartbeat_at",
        "attempt",
        "resumed_from",
        "idempotency_key",
        "revocation_state",
    ):
        assert column not in cols
    indexes = _index_names(conn, "phase_execution")
    assert "phase_execution_active_uq" not in indexes
    assert "phase_execution_idempotency_key_uq" not in indexes
    tables = _table_names(conn)
    assert "agent_task" not in tables
    assert "egress_policy_log" not in tables

    checks = [c for c in _constraintdefs(conn, "phase_execution", "c") if "status" in c]
    assert any(
        "interrupted" not in c and "resumed" not in c and "pending" in c for c in checks
    ), checks
    with pytest.raises(psycopg.Error):
        conn.execute(
            "INSERT INTO phase_execution (engagement_id, phase, status) "
            "SELECT id, 'x', 'interrupted' FROM engagements LIMIT 1"
        )
    unique = _constraintdefs(conn, "phase_execution", "u")
    assert any("engagement_id" in c and "phase" in c for c in unique)
    assert conn.execute("SELECT count(*) FROM phase_execution").fetchone()[0] == 1
    assert _alembic_version(conn) == "v006"


def test_rollback_refused_with_history_fail_closed(mig_db) -> None:
    """Rollback fail-closed : l'historique multiple rend la conversion inverse impossible."""
    conn, db_name, host = mig_db
    eng_id, _ = _seed_execution_data(conn)
    _to_head(db_name, host)
    # Historique : second run (soldé completed) sur la même phase.
    conn.execute(
        "INSERT INTO phase_execution (engagement_id, phase, status, attempt) "
        "VALUES (%s, 'recon', 'completed', 2)",
        (eng_id,),
    )
    with pytest.raises(SQLAlchemyError) as exc_info:
        _to_v006(db_name, host)
    assert "rollback v007 refusé" in str(exc_info.value)
    # Base toujours à v007, données et tables intactes (rollback transactionnel).
    assert _alembic_version(conn) == "v007"
    assert conn.execute("SELECT count(*) FROM phase_execution").fetchone()[0] == 2
    assert conn.execute("SELECT count(*) FROM agent_task").fetchone()[0] == 0
