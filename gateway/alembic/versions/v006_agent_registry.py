"""V006 — AgentRegistry et versioning immuable (P1b.8).

Ajoute :
- agent_registry : registre des agents (AgentSpec versionnés, prompts, permissions, LLM config)
- agent_versions : historique immuable des versions d'agents (provenance, hash, signature)

Revision ID: v006
Revises: v005
"""

from alembic import op

revision = "v006"
down_revision = "v005"
branch_labels = None
depends_on = None

SCHEMA_SQL = r"""
CREATE TABLE agent_registry (
    id                  TEXT PRIMARY KEY,
    version             TEXT NOT NULL,
    agent_type          TEXT NOT NULL,
    title               TEXT NOT NULL,
    description         TEXT,
    prompt_system       TEXT NOT NULL,
    modules             JSONB NOT NULL DEFAULT '[]',
    tools_mcp           JSONB NOT NULL DEFAULT '[]',
    permissions         JSONB NOT NULL DEFAULT '{}',
    depends_on          JSONB NOT NULL DEFAULT '[]',
    provenance          TEXT NOT NULL DEFAULT 'native',
    llm_config          JSONB NOT NULL DEFAULT '{}',
    config_schema       JSONB NOT NULL DEFAULT '{}',
    status              TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active','deprecated','disabled')),
    is_native           BOOLEAN NOT NULL DEFAULT false,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (id, version)
);

CREATE TABLE agent_versions (
    id                  BIGSERIAL PRIMARY KEY,
    agent_id            TEXT NOT NULL REFERENCES agent_registry(id) ON DELETE CASCADE,
    version             TEXT NOT NULL,
    prompt_system       TEXT NOT NULL,
    modules             JSONB NOT NULL DEFAULT '[]',
    tools_mcp           JSONB NOT NULL DEFAULT '[]',
    permissions         JSONB NOT NULL DEFAULT '{}',
    depends_on          JSONB NOT NULL DEFAULT '[]',
    provenance          TEXT NOT NULL,
    llm_config          JSONB NOT NULL DEFAULT '{}',
    config_schema       JSONB NOT NULL DEFAULT '{}',
    content_hash        TEXT NOT NULL,
    signature           TEXT,
    created_by          UUID REFERENCES users(id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (agent_id, version)
);

CREATE INDEX ix_agent_registry_type ON agent_registry (agent_type);
CREATE INDEX ix_agent_registry_status ON agent_registry (status);
CREATE INDEX ix_agent_registry_provenance ON agent_registry (provenance);
CREATE INDEX ix_agent_versions_agent_id ON agent_versions (agent_id);
CREATE INDEX ix_agent_versions_content_hash ON agent_versions (content_hash);
"""

_DROP_ORDER = [
    "agent_versions",
    "agent_registry",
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
