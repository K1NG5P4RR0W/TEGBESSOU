"""V003 — nom canonique de la contrainte d'unicité des autorisations.

V001 déclare `UNIQUE (engagement_id)` sans nom (PostgreSQL génère
`authorizations_engagement_id_key`) alors que le modèle ORM porte
`authorizations_engagement_uq` (§11, revue schéma P0.10a). On aligne le nom
sans supprimer la contrainte ni la table.

Revision ID: v003
Revises: v002
"""

from alembic import op

revision = "v003"
down_revision = "v002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE authorizations "
        "RENAME CONSTRAINT authorizations_engagement_id_key "
        "TO authorizations_engagement_uq"
    )


def downgrade() -> None:
    op.execute(
        "ALTER TABLE authorizations "
        "RENAME CONSTRAINT authorizations_engagement_uq "
        "TO authorizations_engagement_id_key"
    )
