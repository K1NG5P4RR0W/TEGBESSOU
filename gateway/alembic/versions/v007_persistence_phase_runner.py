"""V007 — socle de persistance du parcours Phase Runner (P1a.5.1).

Conception approuvée : `docs/P1A_5_0_CONCEPTION_PARCOURS_PHASE_RUNNER.md`
(révision P1a.5.0.3) §4, §5.1, §7, §16 (périmètre P1a.5.1).

Additif + conversion de contrainte, SANS changement de comportement runtime :
PhaseRunner continue de fonctionner ; les nouvelles colonnes sont renseignées
par les missions P1a.5.2+ (Run API, RunDriver, réconciliateur).

phase_execution (§5.1a) :
- suppression de `UNIQUE (engagement_id, phase)` au profit d'un index PARTIEL
  UNIQUE sur les états actifs (`pending/running/paused/interrupted`) : au plus
  un run actif par phase, historique complet des runs passés (A7) ;
- colonnes : `heartbeat_at`, `workflow_execution_id` (D-07 : une seule
  WorkflowExecution par run, référencée ici), `egress_epoch`, `egress_token`,
  `policy_version`, `revocation_state`, `cancel_requested_at`,
  `idempotency_key` (+ index partiel UNIQUE `(engagement_id, idempotency_key)`
  WHERE NOT NULL), `attempt` (défaut 1), `resumed_from` (lignée successeur, C2) ;
- extension du CHECK statut : + `interrupted`, `cancelled`, `resumed` (§4.1) ;
- CHECK `revocation_state` : vocabulaire §4.4 (not_needed/pending/confirmed/
  confirmed_by_reconciler/failed_incident), NULL autorisé (lignes existantes) ;
- garde R-01 : échec explicite si des lignes actives en double existent avant
  conversion (conversion sans perte impossible sinon).

agent_task (nouvelle, `public`, §5.1b) : une ligne par (run, module,
tentative) ; persistance PG des AgentTask AVANT soumission Arq ; unicités
`(phase_execution_id, module_id, attempt)` et `idempotency_key` ; index
réconciliateur `(phase_execution_id, status)` (§5.1d).

egress_policy_log (nouvelle, `public`, §5.1c) : allocation monotone de
policy_version + preuve persistante publication/activation/révocation ;
`run_id` en référence simple (NO ACTION) — la cascade de suppression d'un
engagement est ordonnée correctement par PostgreSQL (vérifié empiriquement).

Index réconciliateur (§5.1d) : `phase_execution (heartbeat_at) WHERE états
actifs` — le prédicat `now()` de la conception n'est pas immuable et ne peut
pas figurer dans un index ; la fraîcheur est filtrée à la requête par le
réconciliateur (P1a.5.4). Équivalent fonctionnel documenté.

La table `hypotheses` est REPORTÉE (arbitrage D-08 accepté, C5) : aucune
migration v008 dans cette mission.

Revision ID: v007
Revises: v006
"""

from alembic import op

revision = "v007"
down_revision = "v006"
branch_labels = None
depends_on = None

# Garde R-01 : la conversion exige qu'au plus une ligne ACTIVE existe par
# (engagement_id, phase). `interrupted`/`cancelled`/`resumed` n'existent pas
# au statut v006 : les états actifs y sont pending/running/paused.
_GUARD_DUPLICATES_SQL = """
DO $$
DECLARE
    dup_groups INT;
BEGIN
    SELECT count(*) INTO dup_groups FROM (
        SELECT engagement_id, phase
        FROM phase_execution
        WHERE status IN ('pending','running','paused')
        GROUP BY engagement_id, phase
        HAVING count(*) > 1
    ) d;
    IF dup_groups > 0 THEN
        RAISE EXCEPTION
            'migration v007 refusée : % groupe(s) de lignes actives en double pour (engagement_id, phase) ; conversion sans perte impossible',
            dup_groups;
    END IF;
END $$;
"""

# Suppression de l'unicité totale (engagement_id, phase), quel que soit son
# nom réel : le nom dépend du chemin de création (contrainte inline v005 :
# phase_execution_engagement_id_phase_key ; déclaration ORM :
# phase_execution_engagement_phase_uq). Détection par colonnes couvertes.
_DROP_LEGACY_UNIQUE_SQL = """
DO $$
DECLARE
    cname TEXT;
BEGIN
    SELECT c.conname INTO cname
    FROM pg_constraint c
    WHERE c.conrelid = 'phase_execution'::regclass
      AND c.contype = 'u'
      AND (
            SELECT array_agg(a.attname::text ORDER BY x.ord)
            FROM unnest(c.conkey) WITH ORDINALITY AS x(attnum, ord)
            JOIN pg_attribute a
              ON a.attrelid = c.conrelid AND a.attnum = x.attnum
          ) = ARRAY['engagement_id','phase']::text[]
    LIMIT 1;
    IF cname IS NOT NULL THEN
        EXECUTE format('ALTER TABLE phase_execution DROP CONSTRAINT %I', cname);
    END IF;
END $$;
"""

# Remplacement du CHECK statut par la version étendue (§4.1). Le nom réel du
# CHECK d'origine dépend du chemin de création (inline v005 :
# phase_execution_status_check) ; détection par définition.
_DROP_LEGACY_STATUS_CHECK_SQL = """
DO $$
DECLARE
    cname TEXT;
BEGIN
    SELECT conname INTO cname
    FROM pg_constraint
    WHERE conrelid = 'phase_execution'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%pending%'
    LIMIT 1;
    IF cname IS NOT NULL THEN
        EXECUTE format('ALTER TABLE phase_execution DROP CONSTRAINT %I', cname);
    END IF;
END $$;
"""

_ADD_PHASE_EXECUTION_COLUMNS_SQL = """
ALTER TABLE phase_execution
    ADD COLUMN heartbeat_at TIMESTAMPTZ,
    ADD COLUMN workflow_execution_id UUID REFERENCES workflow_execution(id),
    ADD COLUMN egress_epoch BIGINT,
    ADD COLUMN egress_token TEXT,
    ADD COLUMN policy_version INT,
    ADD COLUMN revocation_state TEXT,
    ADD COLUMN cancel_requested_at TIMESTAMPTZ,
    ADD COLUMN idempotency_key TEXT,
    ADD COLUMN attempt INT NOT NULL DEFAULT 1,
    ADD COLUMN resumed_from UUID REFERENCES phase_execution(id)
"""

_ADD_REVOCATION_STATE_CHECK_SQL = """
ALTER TABLE phase_execution
    ADD CONSTRAINT phase_execution_revocation_state_chk
    CHECK (revocation_state IS NULL OR revocation_state IN
           ('not_needed','pending','confirmed','confirmed_by_reconciler','failed_incident'))
"""

_ADD_EXTENDED_STATUS_CHECK_SQL = """
ALTER TABLE phase_execution
    ADD CONSTRAINT phase_execution_status_chk
    CHECK (status IN ('pending','running','completed','failed','paused',
                      'interrupted','cancelled','resumed'))
"""

# Index partiels (§5.1a, §5.1d).
_CREATE_ACTIVE_UNIQUE_INDEX_SQL = """
CREATE UNIQUE INDEX phase_execution_active_uq
    ON phase_execution (engagement_id, phase)
    WHERE status IN ('pending','running','paused','interrupted')
"""

_CREATE_IDEMPOTENCY_KEY_INDEX_SQL = """
CREATE UNIQUE INDEX phase_execution_idempotency_key_uq
    ON phase_execution (engagement_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL
"""

_CREATE_RECONCILER_INDEX_SQL = """
CREATE INDEX phase_execution_active_heartbeat_ix
    ON phase_execution (heartbeat_at)
    WHERE status IN ('pending','running','paused','interrupted')
"""

_CREATE_AGENT_TASK_TABLE_SQL = """
CREATE TABLE agent_task (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    phase_execution_id    UUID NOT NULL REFERENCES phase_execution(id) ON DELETE CASCADE,
    engagement_id         UUID NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    workflow_execution_id UUID REFERENCES workflow_execution(id),
    module_id             TEXT NOT NULL REFERENCES module_registry(id),
    agent_id              TEXT NOT NULL,
    agent_version         TEXT,
    attempt               INT NOT NULL DEFAULT 1,
    status                TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','queued','running','done','failed','killed',
                          'partial','cancelled','unknown','skipped')),
    idempotency_key       TEXT NOT NULL,
    task_input            JSONB NOT NULL,
    context_ref           TEXT,
    enqueued_at           TIMESTAMPTZ,
    started_at            TIMESTAMPTZ,
    finished_at           TIMESTAMPTZ,
    result_ref            TEXT,
    assets_count          INT,
    error                 TEXT,
    fencing_epoch         BIGINT,
    UNIQUE (phase_execution_id, module_id, attempt),
    UNIQUE (idempotency_key)
)
"""

_CREATE_AGENT_TASK_INDEX_SQL = """
CREATE INDEX agent_task_phase_execution_status_ix
    ON agent_task (phase_execution_id, status)
"""

_CREATE_EGRESS_POLICY_LOG_TABLE_SQL = """
CREATE TABLE egress_policy_log (
    id               BIGSERIAL PRIMARY KEY,
    engagement_id    UUID NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    policy_version   INT NOT NULL,
    policy_id        UUID NOT NULL,
    content_hash     TEXT NOT NULL,
    status           TEXT NOT NULL
        CHECK (status IN ('published','revoked','expired','failed')),
    published_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    activated_at     TIMESTAMPTZ,
    ack_content_hash TEXT,
    revoked_at       TIMESTAMPTZ,
    deactivated_at   TIMESTAMPTZ,
    run_id           UUID REFERENCES phase_execution(id),
    UNIQUE (engagement_id, policy_version)
)
"""

# Rollback — garde fail-closed : la conversion inverse n'est pas sans perte si
# l'historique produit plusieurs lignes par (engagement_id, phase) ou des
# états disparus du schéma d'origine (interrupted/cancelled/resumed).
_GUARD_ROLLBACK_SQL = """
DO $$
DECLARE
    bad_count INT;
BEGIN
    SELECT count(*) INTO bad_count
    FROM phase_execution pe
    WHERE pe.status NOT IN ('pending','running','completed','failed','paused')
       OR EXISTS (
            SELECT 1 FROM phase_execution x
            WHERE x.engagement_id = pe.engagement_id
              AND x.phase = pe.phase
              AND x.id <> pe.id
       );
    IF bad_count > 0 THEN
        RAISE EXCEPTION
            'rollback v007 refusé : % ligne(s) empêchent la restauration de UNIQUE (engagement_id, phase) sans perte (historique multiple ou états interrupted/cancelled/resumed)',
            bad_count;
    END IF;
END $$;
"""

_DROP_NEW_COLUMNS_SQL = """
ALTER TABLE phase_execution
    DROP CONSTRAINT IF EXISTS phase_execution_revocation_state_chk,
    DROP CONSTRAINT IF EXISTS phase_execution_status_chk,
    DROP COLUMN IF EXISTS heartbeat_at,
    DROP COLUMN IF EXISTS workflow_execution_id,
    DROP COLUMN IF EXISTS egress_epoch,
    DROP COLUMN IF EXISTS egress_token,
    DROP COLUMN IF EXISTS policy_version,
    DROP COLUMN IF EXISTS revocation_state,
    DROP COLUMN IF EXISTS cancel_requested_at,
    DROP COLUMN IF EXISTS idempotency_key,
    DROP COLUMN IF EXISTS attempt,
    DROP COLUMN IF EXISTS resumed_from
"""

_RESTORE_ORIGINAL_STATUS_CHECK_SQL = """
ALTER TABLE phase_execution
    ADD CONSTRAINT phase_execution_status_chk
    CHECK (status IN ('pending','running','completed','failed','paused'))
"""

# Restauration sans nom de contrainte : PostgreSQL réattribue
# phase_execution_engagement_id_phase_key, comme la création v005 d'origine.
_RESTORE_LEGACY_UNIQUE_SQL = "ALTER TABLE phase_execution ADD UNIQUE (engagement_id, phase)"


def upgrade() -> None:
    # 1. Garde R-01 : conversion sans perte impossible si doublons actifs.
    op.execute(_GUARD_DUPLICATES_SQL)
    # 2. Conversion de l'unicité totale en unicité partielle (états actifs).
    op.execute(_DROP_LEGACY_UNIQUE_SQL)
    op.execute(_DROP_LEGACY_STATUS_CHECK_SQL)
    op.execute(_ADD_EXTENDED_STATUS_CHECK_SQL)
    # 3. Colonnes P1a.5.1 (additif ; défauts sans changement de comportement).
    op.execute(_ADD_PHASE_EXECUTION_COLUMNS_SQL)
    op.execute(_ADD_REVOCATION_STATE_CHECK_SQL)
    # 4. Index partiels et index réconciliateur.
    op.execute(_CREATE_ACTIVE_UNIQUE_INDEX_SQL)
    op.execute(_CREATE_IDEMPOTENCY_KEY_INDEX_SQL)
    op.execute(_CREATE_RECONCILER_INDEX_SQL)
    # 5. Nouvelles tables de persistance du parcours.
    op.execute(_CREATE_AGENT_TASK_TABLE_SQL)
    op.execute(_CREATE_AGENT_TASK_INDEX_SQL)
    op.execute(_CREATE_EGRESS_POLICY_LOG_TABLE_SQL)


def downgrade() -> None:
    # 1. Tables nouvelles (référencent phase_execution/engagements).
    op.execute("DROP TABLE IF EXISTS egress_policy_log")
    op.execute("DROP TABLE IF EXISTS agent_task")
    # 2. Index partiels de phase_execution.
    op.execute("DROP INDEX IF EXISTS phase_execution_active_heartbeat_ix")
    op.execute("DROP INDEX IF EXISTS phase_execution_idempotency_key_uq")
    op.execute("DROP INDEX IF EXISTS phase_execution_active_uq")
    # 3. Garde fail-closed avant conversion inverse.
    op.execute(_GUARD_ROLLBACK_SQL)
    # 4. Colonnes et contraintes P1a.5.1.
    op.execute(_DROP_NEW_COLUMNS_SQL)
    # 5. Restauration du schéma v006 : CHECK 5 états + unicité totale.
    op.execute(_RESTORE_ORIGINAL_STATUS_CHECK_SQL)
    op.execute(_RESTORE_LEGACY_UNIQUE_SQL)
