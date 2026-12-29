"""V004 — registre serveur des refresh tokens (P0.3).

Chaque refresh token émis est stocké par `jti`, rattaché à une session
(`session_id`) et à son utilisateur. La rotation marque l'ancien jeton comme
utilisé et en émet un nouveau dans la même session ; la révocation invalide
tous les jetons de la session (logout ou réutilisation détectée).

Revision ID: v004
Revises: v003
"""

from alembic import op

revision = "v004"
down_revision = "v003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE refresh_tokens (
            jti         UUID PRIMARY KEY,
            session_id  UUID NOT NULL,
            user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            issued_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
            expires_at  TIMESTAMPTZ NOT NULL,
            used_at     TIMESTAMPTZ,
            revoked_at  TIMESTAMPTZ,
            replaced_by UUID
        )
        """
    )
    op.execute("CREATE INDEX ix_refresh_tokens_session_id ON refresh_tokens (session_id)")
    op.execute("CREATE INDEX ix_refresh_tokens_user_id ON refresh_tokens (user_id)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS refresh_tokens")
