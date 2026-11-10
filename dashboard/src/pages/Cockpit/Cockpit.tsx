import { Link, useParams } from "react-router-dom";
import { ArrowLeft, ChevronRight, Gauge, RotateCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { ApiError } from "../../api/client";
import type { AuthorizationSourceKind, ScopeDisposition } from "../../api/types";
import { Badge } from "../../design-system/components/Badge";
import { Button } from "../../design-system/components/Button";
import { EmptyState } from "../../design-system/components/EmptyState";
import { ErrorState } from "../../design-system/components/ErrorState";
import { Skeleton } from "../../design-system/components/Skeleton";
import { StatusChip } from "../../design-system/components/StatusChip";
import {
  useAuthorization,
  useEngagement,
  useEngagements,
  useScope,
} from "../../hooks/useEngagements";
import { MODE_LABELS, phaseLabel, shortId, statusLabel } from "../../lib/format";
import { PhaseProgress } from "../Engagements/PhaseProgress";
import styles from "./Cockpit.module.css";

const SOURCE_LABELS: Record<AuthorizationSourceKind, string> = {
  sow: "SoW (PDF, PNG, JPG)",
  program_url: "Lien de programme",
  program_text: "Texte des règles",
};

const SCOPE_DISPOSITION_LABELS: Record<ScopeDisposition, string> = {
  in_scope: "In scope",
  out_of_scope: "Hors scope",
  exclusion: "Exclusion",
};

const SCOPE_DISPOSITIONS: ScopeDisposition[] = ["in_scope", "out_of_scope", "exclusion"];

export function CockpitSelector(): JSX.Element {
  const { data, isPending, isError, error, refetch, isFetching } = useEngagements();
  const engagements = data ?? [];
  const errorStatus = error instanceof ApiError ? error.status : undefined;

  return (
    <div className={styles.page}>
      <header className={styles.header}>
        <div className={styles.identity}>
          <h1 className={styles.title}>Cockpit</h1>
          <p className={styles.subtitle}>
            Sélectionnez un engagement pour ouvrir son cockpit opérationnel.
          </p>
        </div>
      </header>

      <section className={styles.card} aria-busy={isPending || isFetching}>
        {isPending ? (
          <div className={styles.skeletonList} aria-label="Chargement des engagements">
            {Array.from({ length: 3 }, (_, index) => (
              <div key={index} className={styles.skeletonRow}>
                <Skeleton width="42%" height="16px" />
                <Skeleton width="18%" height="18px" />
              </div>
            ))}
          </div>
        ) : isError ? (
          <ErrorState
            title={errorStatus === 403 ? "Accès refusé" : "Impossible de charger les engagements"}
            description={
              errorStatus === 403
                ? "Votre rôle ne permet pas de consulter cette ressource."
                : error instanceof ApiError
                  ? error.detail
                  : "La gateway est peut-être indisponible. Réessayez dans un instant."
            }
            onRetry={() => void refetch()}
          />
        ) : engagements.length === 0 ? (
          <EmptyState
            title="Aucun engagement à afficher"
            description="Créez un engagement pour ouvrir ensuite son cockpit."
            action={
              <Link className={styles.secondaryLink} to="/engagements">
                Aller aux engagements
              </Link>
            }
          />
        ) : (
          <ul className={styles.engagementList} aria-label="Engagements disponibles pour le cockpit">
            {engagements.map((engagement) => (
              <li key={engagement.id}>
                <Link className={styles.engagementLink} to={`/cockpit/${engagement.id}`}>
                  <span className={styles.engagementIdentity}>
                    <span className={styles.engagementName}>{engagement.name}</span>
                    <span className={styles.engagementMeta}>
                      {MODE_LABELS[engagement.mode]} · {phaseLabel(engagement.current_phase)}
                    </span>
                  </span>
                  <StatusChip status={engagement.status} />
                  <ChevronRight size={16} className={styles.chevron} aria-hidden="true" />
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

export function Cockpit(): JSX.Element {
  const { engagementId } = useParams<{ engagementId: string }>();
  const engagementQuery = useEngagement(engagementId);
  const authorizationQuery = useAuthorization(engagementId);
  const scopeQuery = useScope(engagementId);
  const { data, isPending, isError, error, refetch } = engagementQuery;

  if (isPending) {
    return (
      <div className={styles.page}>
        <Skeleton width="120px" height="14px" />
        <div className={styles.card}>
          <Skeleton width="40%" height="22px" />
          <Skeleton width="60%" height="14px" />
          <Skeleton width="100%" height="72px" />
        </div>
      </div>
    );
  }

  if (isError) {
    if (error instanceof ApiError && error.status === 404) {
      return (
        <EmptyState
          title="Engagement introuvable"
          description="Cet engagement n'existe pas ou n'est plus accessible."
          action={
            <Link className={styles.secondaryLink} to="/cockpit">
              Retour aux cockpits
            </Link>
          }
        />
      );
    }
    return (
      <ErrorState
        title={
          error instanceof ApiError && error.status === 403
            ? "Accès refusé"
            : "Impossible de charger le cockpit"
        }
        description={
          error instanceof ApiError
            ? error.detail
            : "La gateway est peut-être indisponible. Réessayez dans un instant."
        }
        onRetry={() => void refetch()}
      />
    );
  }

  if (data === undefined) {
    return (
      <EmptyState
        title="Engagement introuvable"
        description="Aucune donnée n'a été renvoyée par l'API."
      />
    );
  }

  const authorization = authorizationQuery.data;
  const authorizationMissing =
    authorizationQuery.isError &&
    authorizationQuery.error instanceof ApiError &&
    authorizationQuery.error.status === 404;
  const authorized = data.has_authorization === true || authorization !== undefined;
  const authorizationLoading =
    authorizationQuery.isPending && data.has_authorization !== true;
  const authorizationUnavailable = authorizationQuery.isError && !authorizationMissing;
  const scope = scopeQuery.data ?? [];
  const scopeCounts: Record<ScopeDisposition, number> = {
    in_scope: 0,
    out_of_scope: 0,
    exclusion: 0,
  };
  for (const entry of scope) {
    scopeCounts[entry.disposition] += 1;
  }

  return (
    <div className={styles.page}>
      <Link className={styles.backLink} to="/cockpit">
        <ArrowLeft size={14} aria-hidden="true" />
        Cockpits
      </Link>

      <header className={styles.header}>
        <div className={styles.identity}>
          <h1 className={styles.title}>{data.name}</h1>
          <span className={styles.id}>{shortId(data.id)}</span>
        </div>
        <div className={styles.badges}>
          <Badge variant="neutral">{MODE_LABELS[data.mode]}</Badge>
          <StatusChip status={data.status} />
          <Link className={styles.detailLink} to={`/engagements/${data.id}`}>
            <Gauge size={14} aria-hidden="true" />
            Voir la fiche
          </Link>
        </div>
      </header>

      <section className={styles.card} aria-labelledby="cockpit-summary">
        <h2 id="cockpit-summary" className={styles.cardTitle}>
          État de l'engagement
        </h2>
        <dl className={styles.facts}>
          <div className={styles.fact}>
            <dt>Mode</dt>
            <dd>{MODE_LABELS[data.mode]}</dd>
          </div>
          <div className={styles.fact}>
            <dt>Statut</dt>
            <dd>{statusLabel(data.status)}</dd>
          </div>
          <div className={styles.fact}>
            <dt>Phase courante</dt>
            <dd>{phaseLabel(data.current_phase)}</dd>
          </div>
        </dl>
        <PhaseProgress currentPhase={data.current_phase} />
      </section>

      <div className={styles.grid}>
        <section className={styles.card} aria-labelledby="cockpit-authorization">
          <h2 id="cockpit-authorization" className={styles.cardTitle}>
            Autorisation
          </h2>
          {authorized ? (
            <div className={styles.statusBlock}>
              <span className={styles.authorized}>
                <ShieldCheck size={14} aria-hidden="true" />
                Enregistrée
              </span>
              {authorization !== undefined ? (
                <dl className={styles.compactFacts}>
                  <div className={styles.fact}>
                    <dt>Source</dt>
                    <dd>{SOURCE_LABELS[authorization.source_kind]}</dd>
                  </div>
                  <div className={styles.fact}>
                    <dt>Empreinte</dt>
                    <dd className={styles.hash}>{authorization.content_hash}</dd>
                  </div>
                  <div className={styles.fact}>
                    <dt>Fichier</dt>
                    <dd>{authorization.has_file ? "Oui" : "Non"}</dd>
                  </div>
                </dl>
              ) : null}
            </div>
          ) : authorizationLoading ? (
            <p className={styles.note}>Chargement de l'autorisation…</p>
          ) : authorizationUnavailable ? (
            <div className={styles.inlineError}>
              <p className={styles.errorText} role="alert">
                Impossible de charger l'autorisation.
              </p>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => void authorizationQuery.refetch()}
                disabled={authorizationQuery.isFetching}
              >
                <RotateCw size={14} aria-hidden="true" />
                {authorizationQuery.isFetching ? "Chargement…" : "Réessayer"}
              </Button>
            </div>
          ) : (
            <span className={styles.unauthorized}>
              <ShieldAlert size={14} aria-hidden="true" />
              Requise
            </span>
          )}
        </section>

        <section className={styles.card} aria-labelledby="cockpit-scope">
          <h2 id="cockpit-scope" className={styles.cardTitle}>
            Scope
          </h2>
          {scopeQuery.isPending ? (
            <p className={styles.note}>Chargement du scope…</p>
          ) : scopeQuery.isError ? (
            <div className={styles.inlineError}>
              <p className={styles.errorText} role="alert">
                Impossible de charger le scope.
              </p>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => void scopeQuery.refetch()}
                disabled={scopeQuery.isFetching}
              >
                <RotateCw size={14} aria-hidden="true" />
                {scopeQuery.isFetching ? "Chargement…" : "Réessayer"}
              </Button>
            </div>
          ) : scope.length === 0 ? (
            <p className={styles.note}>Aucune entrée de scope enregistrée.</p>
          ) : (
            <div className={styles.statusBlock}>
              <dl className={styles.counters}>
                {SCOPE_DISPOSITIONS.map((disposition) => (
                  <div key={disposition} className={styles.counter}>
                    <dt>{SCOPE_DISPOSITION_LABELS[disposition]}</dt>
                    <dd>{scopeCounts[disposition]}</dd>
                  </div>
                ))}
              </dl>
              <p className={styles.note}>
                {scope.length} entrée{scope.length > 1 ? "s" : ""} de scope au total.
              </p>
            </div>
          )}
        </section>
      </div>

      <section className={styles.card} aria-labelledby="cockpit-findings">
        <h2 id="cockpit-findings" className={styles.cardTitle}>
          Findings
        </h2>
        <div className={styles.placeholder}>
          <Badge variant="warning">Non disponible</Badge>
          <p className={styles.note}>
            La gateway n'expose pas encore d'endpoint findings. Aucune donnée n'est
            affichée pour ne pas simuler un état inexistant.
          </p>
        </div>
      </section>

      <section className={styles.card} aria-labelledby="cockpit-limits">
        <h2 id="cockpit-limits" className={styles.cardTitle}>
          Périmètre de cette vue
        </h2>
        <p className={styles.note}>
          Ce cockpit utilise <code>GET /engagements/&#123;id&#125;</code>,{" "}
          <code>GET /engagements/&#123;id&#125;/authorization</code> et{" "}
          <code>GET /engagements/&#123;id&#125;/scope</code>. La progression détaillée,
          les tâches et les findings ne sont pas encore exposés par l'API.
        </p>
      </section>
    </div>
  );
}
