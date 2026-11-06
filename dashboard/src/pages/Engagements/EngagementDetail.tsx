import { Link, useParams } from "react-router-dom";
import { ArrowLeft, ShieldAlert, ShieldCheck } from "lucide-react";
import { ApiError } from "../../api/client";
import { Badge } from "../../design-system/components/Badge";
import { EmptyState } from "../../design-system/components/EmptyState";
import { ErrorState } from "../../design-system/components/ErrorState";
import { Skeleton } from "../../design-system/components/Skeleton";
import { StatusChip } from "../../design-system/components/StatusChip";
import { useEngagement } from "../../hooks/useEngagements";
import { MODE_LABELS, phaseLabel, shortId, statusLabel } from "../../lib/format";
import styles from "./EngagementDetail.module.css";

const PHASES = [
  { id: "recon", label: "Reconnaissance" },
  { id: "scan", label: "Scan" },
  { id: "exploit", label: "Exploitation" },
  { id: "analyse", label: "Analyse" },
  { id: "report", label: "Rapport" },
];

function PhaseProgress({ currentPhase }: { currentPhase: string | null }): JSX.Element {
  const normalized = currentPhase?.toLowerCase() ?? "";
  const currentIndex = PHASES.findIndex(
    (phase) => phase.id === normalized || (phase.id === "analyse" && normalized === "analysis"),
  );

  return (
    <ol className={styles.phases} aria-label="Phases de l'engagement">
      {PHASES.map((phase, index) => {
        const isCurrent = index === currentIndex;
        return (
          <li
            key={phase.id}
            className={`${styles.phaseStep} ${isCurrent ? styles.current : styles.upcoming}`}
            aria-current={isCurrent ? "step" : undefined}
          >
            <span className={styles.phaseDot} aria-hidden="true" />
            <span className={styles.phaseText}>{phase.label}</span>
          </li>
        );
      })}
    </ol>
  );
}

export function EngagementDetail(): JSX.Element {
  const { engagementId } = useParams<{ engagementId: string }>();
  const { data, isPending, isError, error, refetch } = useEngagement(engagementId);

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
            <Link className={styles.backLink} to="/engagements">
              Retour aux engagements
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
            : "Impossible de charger l'engagement"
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

  const authorized = data.has_authorization === true;

  return (
    <div className={styles.page}>
      <Link className={styles.backLink} to="/engagements">
        <ArrowLeft size={14} aria-hidden="true" />
        Engagements
      </Link>

      <header className={styles.header}>
        <div className={styles.identity}>
          <h1 className={styles.title}>{data.name}</h1>
          <span className={styles.id}>{shortId(data.id)}</span>
        </div>
        <div className={styles.badges}>
          <Badge variant="neutral">{MODE_LABELS[data.mode]}</Badge>
          <StatusChip status={data.status} />
        </div>
      </header>

      <section className={styles.card} aria-labelledby="engagement-summary">
        <h2 id="engagement-summary" className={styles.cardTitle}>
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
          <div className={styles.fact}>
            <dt>Autorisation</dt>
            <dd>
              {authorized ? (
                <span className={styles.authorized}>
                  <ShieldCheck size={14} aria-hidden="true" />
                  Enregistrée
                </span>
              ) : (
                <span className={styles.unauthorized}>
                  <ShieldAlert size={14} aria-hidden="true" />
                  Requise
                </span>
              )}
            </dd>
          </div>
        </dl>

        <PhaseProgress currentPhase={data.current_phase} />
      </section>

      {data.status === "draft" ? (
        <p
          className={`${styles.callout} ${authorized ? styles.calloutInfo : styles.calloutWarning}`}
          role="status"
        >
          {authorized
            ? "L'autorisation est enregistrée. L'activation doit être déclenchée explicitement par un lead depuis l'assistant de configuration."
            : "L'activation restera bloquée tant qu'aucune autorisation n'aura été enregistrée (règle backend)."}
        </p>
      ) : null}

      <section className={styles.card} aria-labelledby="contract-limits">
        <h2 id="contract-limits" className={styles.cardTitle}>
          Périmètre de cette page
        </h2>
        <p className={styles.note}>
          Cette vue n'utilise que les champs réellement renvoyés par{" "}
          <code>GET /engagements/&#123;id&#125;</code> : identifiant, nom, mode, statut, phase
          courante et présence de l'autorisation. Les champs client, propriétaire, dates, findings
          et progression ne sont pas encore exposés par ce contrat : aucune valeur n'est simulée.
          Les actions de configuration (autorisation, scope, activation, clôture, purge) seront
          branchées avec l'assistant dédié.
        </p>
      </section>
    </div>
  );
}
