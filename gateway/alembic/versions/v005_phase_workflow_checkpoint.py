"""V005 — tables d'exécution de phase, workflow et checkpoints (P1b.2).

Ajoute :
- phase_execution : suivi de l'exécution d'une phase par engagement (source de vérité PG)
- workflow_execution : suivi de l'exécution d'un workflow déclaratif
- checkpoint : points de reprise (humain ou auto) pour workflow/phase

Revision ID: v005
Revises: v004
"""

from alembic import op

revision = "v005"
down_revision = "v004"
branch_labels = None
depends_on = None

SCHEMA_SQL = r"""
CREATE TABLE phase_execution (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id       UUID NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    phase               TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','running','completed','failed','paused')),
    methodology_version TEXT,
    started_at          TIMESTAMPTZ,
    completed_at        TIMESTAMPTZ,
    error               TEXT,
    checkpoint_data     JSONB,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (engagement_id, phase)
);

CREATE TABLE workflow_execution (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id       UUID NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    workflow_id         TEXT NOT NULL,
    version             TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','running','completed','failed','paused')),
    current_module      TEXT,
    completed_modules   JSONB NOT NULL DEFAULT '[]',
    failed_module       TEXT,
    error               TEXT,
    context             JSONB,
    started_at          TIMESTAMPTZ,
    completed_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE checkpoint (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id           UUID NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    phase_execution_id      UUID REFERENCES phase_execution(id),
    workflow_execution_id   UUID REFERENCES workflow_execution(id),
    kind                    TEXT NOT NULL CHECK (kind IN ('human','auto')),
    module_id               TEXT,
    status                  TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','approved','rejected')),
    validator_id            UUID REFERENCES users(id),
    validated_at            TIMESTAMPTZ,
    notes                   TEXT,
    context                 JSONB,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX ix_phase_execution_engagement ON phase_execution (engagement_id);
CREATE INDEX ix_workflow_execution_engagement ON workflow_execution (engagement_id);
CREATE INDEX ix_checkpoint_engagement ON checkpoint (engagement_id);
CREATE INDEX ix_checkpoint_phase_execution ON checkpoint (phase_execution_id);
CREATE INDEX ix_checkpoint_workflow_execution ON checkpoint (workflow_execution_id);
"""

_DROP_ORDER = [
    "checkpoint",
    "workflow_execution",
    "phase_execution",
]


def _split_statements(sql: str):
    """Découpe le SQL en instructions, en respectant les blocs $$...$$."""
    buf: list[str] = []
    dollar_open = False
    for line in sql.splitlines():
        buf.append(line)
        if line.count("$$") % 2 == 1:
            dollar_open = not dollar_open
        if not dollar_open and line.rstrip().endswith(";"):
            stmt = "\n".join(buf).strip()
            if stmt:
                yield stmt
            buf = []
    tail = "\n".join(buf).strip()
    if tail:
        yield tail


def upgrade() -> None:
    for stmt in _split_statements(SCHEMA_SQL):
        op.execute(stmt)


def downgrade() -> None:
    for table in _DROP_ORDER:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
