"""V002 — garde-fou TRUNCATE du journal d'audit (§13.4).

Le trigger append-only de V001 couvre UPDATE/DELETE ligne par ligne ; on lui
ajoute un trigger BEFORE TRUNCATE pour bloquer l'effacement global du journal.

Revision ID: v002
Revises: v001
"""

from alembic import op

revision = "v002"
down_revision = "v001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE TRIGGER audit_log_no_truncate_trg "
        "BEFORE TRUNCATE ON audit_log "
        "FOR EACH STATEMENT EXECUTE FUNCTION audit_log_no_mutate()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS audit_log_no_truncate_trg ON audit_log")
