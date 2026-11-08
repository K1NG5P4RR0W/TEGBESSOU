import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, RotateCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { ApiError } from "../../api/client";
import type {
  AuthorizationSourceKind,
  ScopeDisposition,
  ScopeKind,
} from "../../api/types";
import { useAuth } from "../../auth/AuthProvider";
import { Badge } from "../../design-system/components/Badge";
import { Button } from "../../design-system/components/Button";
import { EmptyState } from "../../design-system/components/EmptyState";
import { ErrorState } from "../../design-system/components/ErrorState";
import { Skeleton } from "../../design-system/components/Skeleton";
import { StatusChip } from "../../design-system/components/StatusChip";
import {
  useActivateEngagement,
  useAuthorization,
  useEngagement,
  useScope,
} from "../../hooks/useEngagements";
import { MODE_LABELS, phaseLabel, shortId, statusLabel } from "../../lib/format";
import styles from "./EngagementDetail.module.css";

const PHASES = [
  { id: "recon", label: "Reconnaissance" },
  { id: "scan", label: "Scan" },
  { id: "exploit", label: "Exploitation" },
  { id: "analyse", label: "Analyse" },
  { id: "report", label: "Rapport" },
];

const SOURCE_LABELS: Record<AuthorizationSourceKind, string> = {
  sow: "SoW (PDF, PNG, JPG)",
  program_url: "Lien de programme",
  program_text: "Texte des règles",
};

const SCOPE_KIND_LABELS: Record<ScopeKind, string> = {
  domain: "Domaine",
  ip: "IP",
  cidr: "CIDR",
  contract: "Contrat",
};

const SCOPE_DISPOSITION_LABELS: Record<ScopeDisposition, string> = {
  in_scope: "In scope",
  out_of_scope: "Hors scope",
  exclusion: "Exclusion",
};

const SCOPE_DISPOSITION_BADGE: Record<
  ScopeDisposition,
  "success" | "warning" | "danger"
> = {
  in_scope: "success",
  out_of_scope: "warning",
  exclusion: "danger",
};

function activationErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    switch (error.status) {
      case 400:
        return error.detail !== ""
          ? error.detail
          : "L'engagement ne peut pas être activé : autorisation requise.";
      case 403:
        return "Votre rôle ne permet pas d'activer cet engagement (lead requis).";
      case 404:
        return "Engagement introuvable.";
      case 409:
        return error.detail !== ""
          ? error.detail
          : "L'engagement est déjà activé ou clos.";
      default:
        return error.detail;
    }
  }
  return "L'activation a échoué. Vérifiez la connexion à la gateway.";
}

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
  const { can } = useAuth();
  const canActivate = can("activateEngagement");
  const { data, isPending, isError, error, refetch } = useEngagement(engagementId);
  const authorizationQuery = useAuthorization(engagementId);
  const scopeQuery = useScope(engagementId);
  const activateMutation = useActivateEngagement();
  const [activationError, setActivationError] = useState<string | null>(null);

  async function handleActivate(): Promise<void> {
    if (data === undefined || data.status !== "draft" || !canActivate) {
      return;
    }
    setActivationError(null);
    try {
      await activateMutation.mutateAsync(data.id);
    } catch (activationFailure) {
      setActivationError(activationErrorMessage(activationFailure));
    }
  }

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

  const authorization = authorizationQuery.data;
  const authorizationMissing =
    authorizationQuery.isError &&
    authorizationQuery.error instanceof ApiError &&
    authorizationQuery.error.status === 404;
  const authorized = data.has_authorization === true || authorization !== undefined;
  const authorizationLoading =
    authorizationQuery.isPending && data.has_authorization !== true;
  const authorizationUnavailable =
    authorizationQuery.isError && !authorizationMissing;
  const scope = scopeQuery.data ?? [];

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
              ) : authorizationLoading ? (
                <span className={styles.muted}>Chargement…</span>
              ) : authorizationUnavailable ? (
                <span className={styles.errorText}>Indisponible</span>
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
          {authorizationLoading
            ? "Vérification de l'autorisation en cours…"
            : authorized
              ? canActivate
                ? "L'autorisation est enregistrée. Vous pouvez activer l'engagement ci-dessous."
                : "L'autorisation est enregistrée. L'activation doit être déclenchée par un lead."
              : "L'activation restera bloquée tant qu'aucune autorisation n'aura été enregistrée (règle backend)."}
        </p>
      ) : null}

      <section className={styles.card} aria-labelledby="engagement-authorization">
        <h2 id="engagement-authorization" className={styles.cardTitle}>
          Autorisation
        </h2>
        {authorization !== undefined ? (
          <dl className={styles.facts}>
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
        ) : authorizationLoading ? (
          <p className={styles.note}>Chargement de l'autorisation…</p>
        ) : authorizationUnavailable ? (
          <div className={styles.inlineError}>
            <p className={styles.errorText} role="alert">
              Impossible de charger les détails de l'autorisation.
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
          <p className={styles.note}>
            Aucune autorisation enregistrée. L'activation restera bloquée tant que ce
            prérequis n'est pas rempli.
          </p>
        )}
      </section>

      <section className={styles.card} aria-labelledby="engagement-scope">
        <h2 id="engagement-scope" className={styles.cardTitle}>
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
        ) : scope.length > 0 ? (
          <div className={styles.scopeTableWrapper}>
            <table className={styles.scopeTable}>
              <caption className={styles.srOnly}>
                Entrées de scope de l'engagement
              </caption>
              <thead>
                <tr>
                  <th scope="col">Type</th>
                  <th scope="col">Valeur</th>
                  <th scope="col">Disposition</th>
                </tr>
              </thead>
              <tbody>
                {scope.map((entry) => (
                  <tr key={entry.id}>
                    <td>{SCOPE_KIND_LABELS[entry.kind]}</td>
                    <td className={styles.scopeValue}>{entry.value}</td>
                    <td>
                      <Badge variant={SCOPE_DISPOSITION_BADGE[entry.disposition]}>
                        {SCOPE_DISPOSITION_LABELS[entry.disposition]}
                      </Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className={styles.note}>Aucune entrée de scope enregistrée.</p>
        )}
      </section>

      {data.status === "draft" ? (
        <section className={styles.card} aria-labelledby="engagement-activation">
          <h2 id="engagement-activation" className={styles.cardTitle}>
            Activation
          </h2>
          {activationError !== null ? (
            <p className={styles.errorText} role="alert">
              {activationError}
            </p>
          ) : null}
          {canActivate ? (
            <div className={styles.actions}>
              <Button
                type="button"
                onClick={() => void handleActivate()}
                disabled={activateMutation.isPending || !authorized}
              >
                {activateMutation.isPending ? "Activation…" : "Activer l'engagement"}
              </Button>
              {!authorized ? (
                <span className={styles.note}>
                  {authorizationLoading
                    ? "Vérification de l'autorisation…"
                    : authorizationUnavailable
                      ? "L'état de l'autorisation est indisponible."
                      : "Une autorisation est requise avant activation."}
                </span>
              ) : null}
            </div>
          ) : (
            <p className={styles.note}>L'activation doit être déclenchée par un lead.</p>
          )}
        </section>
      ) : null}

      <section className={styles.card} aria-labelledby="contract-limits">
        <h2 id="contract-limits" className={styles.cardTitle}>
          Périmètre de cette page
        </h2>
        <p className={styles.note}>
          Cette vue utilise <code>GET /engagements/&#123;id&#125;</code>,{" "}
          <code>GET /engagements/&#123;id&#125;/authorization</code> et{" "}
          <code>GET /engagements/&#123;id&#125;/scope</code>. Les champs client,
          propriétaire, dates, findings et progression ne sont pas encore exposés par
          ces contrats : aucune valeur n'est simulée. L'activation d'un brouillon est
          disponible pour un lead lorsque l'autorisation est enregistrée.
        </p>
      </section>
    </div>
  );
}
