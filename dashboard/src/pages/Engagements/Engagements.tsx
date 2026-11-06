import { useId, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ChevronRight, Plus, Search, SlidersHorizontal } from "lucide-react";
import { useAuth } from "../../auth/AuthProvider";
import { ApiError } from "../../api/client";
import type { EngagementMode, EngagementStatus } from "../../api/types";
import { Badge } from "../../design-system/components/Badge";
import { Button } from "../../design-system/components/Button";
import { EmptyState } from "../../design-system/components/EmptyState";
import { ErrorState } from "../../design-system/components/ErrorState";
import { Input } from "../../design-system/components/Input";
import { Select } from "../../design-system/components/Select";
import { Skeleton } from "../../design-system/components/Skeleton";
import { StatusChip } from "../../design-system/components/StatusChip";
import { useEngagements } from "../../hooks/useEngagements";
import { MODE_LABELS, phaseLabel, shortId } from "../../lib/format";
import { CreateEngagementModal } from "./CreateEngagementModal";
import styles from "./Engagements.module.css";

type StatusFilter = EngagementStatus | "all";
type ModeFilter = EngagementMode | "all";

const MODES = Object.keys(MODE_LABELS) as EngagementMode[];
const STATUSES: EngagementStatus[] = ["draft", "active", "paused", "closed"];

export function Engagements(): JSX.Element {
  const { can } = useAuth();
  const navigate = useNavigate();
  const { data, isPending, isError, error, refetch, isFetching } = useEngagements();
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [modeFilter, setModeFilter] = useState<ModeFilter>("all");
  const [createOpen, setCreateOpen] = useState(false);
  const searchId = useId();
  const statusId = useId();
  const modeId = useId();

  const canCreate = can("createEngagement");

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return (data ?? []).filter((engagement) => {
      const matchesSearch =
        needle === "" ||
        engagement.name.toLowerCase().includes(needle) ||
        engagement.id.toLowerCase().includes(needle);
      const matchesStatus = statusFilter === "all" || engagement.status === statusFilter;
      const matchesMode = modeFilter === "all" || engagement.mode === modeFilter;
      return matchesSearch && matchesStatus && matchesMode;
    });
  }, [data, search, statusFilter, modeFilter]);

  const hasActiveFilters = search !== "" || statusFilter !== "all" || modeFilter !== "all";
  const errorStatus = error instanceof ApiError ? error.status : undefined;

  function resetFilters(): void {
    setSearch("");
    setStatusFilter("all");
    setModeFilter("all");
  }

  return (
    <div className={styles.page}>
      <header className={styles.header}>
        <div>
          <h1 className={styles.title}>Engagements</h1>
          <p className={styles.subtitle}>
            Missions autorisées, leur mode, leur statut et leur phase courante.
          </p>
        </div>
        <span
          title={canCreate ? undefined : "Rôle lead requis pour créer un engagement."}
          className={styles.createWrap}
        >
          <Button
            type="button"
            disabled={!canCreate}
            onClick={() => setCreateOpen(true)}
            aria-describedby={canCreate ? undefined : "create-permission"}
          >
            <Plus size={16} aria-hidden="true" />
            Nouvel engagement
          </Button>
        </span>
      </header>
      {!canCreate ? (
        <p id="create-permission" className={styles.permissionNote}>
          Votre rôle autorise la consultation, pas la création d'engagements.
        </p>
      ) : null}

      <section className={styles.toolbar} aria-label="Filtres des engagements">
        <div className={styles.searchField}>
          <label className={styles.srOnly} htmlFor={searchId}>
            Rechercher un engagement
          </label>
          <Search size={15} className={styles.searchIcon} aria-hidden="true" />
          <Input
            id={searchId}
            type="search"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Rechercher par nom ou identifiant…"
            className={styles.searchInput}
            autoComplete="off"
          />
        </div>
        <div className={styles.filterField}>
          <label className={styles.filterLabel} htmlFor={statusId}>
            Statut
          </label>
          <Select
            id={statusId}
            value={statusFilter}
            onChange={(event) => setStatusFilter(event.target.value as StatusFilter)}
          >
            <option value="all">Tous les statuts</option>
            {STATUSES.map((status) => (
              <option key={status} value={status}>
                {status === "draft"
                  ? "Brouillon"
                  : status === "active"
                    ? "Actif"
                    : status === "paused"
                      ? "En pause"
                      : "Clos"}
              </option>
            ))}
          </Select>
        </div>
        <div className={styles.filterField}>
          <label className={styles.filterLabel} htmlFor={modeId}>
            Mode
          </label>
          <Select
            id={modeId}
            value={modeFilter}
            onChange={(event) => setModeFilter(event.target.value as ModeFilter)}
          >
            <option value="all">Tous les modes</option>
            {MODES.map((mode) => (
              <option key={mode} value={mode}>
                {MODE_LABELS[mode]}
              </option>
            ))}
          </Select>
        </div>
        {hasActiveFilters ? (
          <Button variant="secondary" size="sm" type="button" onClick={resetFilters}>
            <SlidersHorizontal size={14} aria-hidden="true" />
            Réinitialiser
          </Button>
        ) : null}
      </section>

      <section className={styles.panel} aria-busy={isPending || isFetching}>
        {isPending ? (
          <div className={styles.skeletonList} aria-label="Chargement des engagements">
            {Array.from({ length: 5 }, (_, index) => (
              <div key={index} className={styles.skeletonRow}>
                <Skeleton width="24%" height="14px" />
                <Skeleton width="14%" height="18px" />
                <Skeleton width="14%" height="14px" />
                <Skeleton width="16%" height="14px" />
                <Skeleton width="10%" height="14px" />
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
                  : "La gateway est peut-être indisponible. Vérifiez votre connexion puis réessayez."
            }
            onRetry={() => void refetch()}
          />
        ) : filtered.length === 0 ? (
          hasActiveFilters ? (
            <EmptyState
              title="Aucun engagement ne correspond aux filtres"
              description="Ajustez la recherche ou réinitialisez les filtres."
              action={
                <Button variant="secondary" size="sm" type="button" onClick={resetFilters}>
                  Réinitialiser les filtres
                </Button>
              }
            />
          ) : (
            <EmptyState
              title="Aucun engagement"
              description={
                canCreate
                  ? "Créez un premier engagement pour démarrer une mission autorisée."
                  : "Aucun engagement n'est accessible pour le moment."
              }
              action={
                canCreate ? (
                  <Button type="button" onClick={() => setCreateOpen(true)}>
                    <Plus size={16} aria-hidden="true" />
                    Nouvel engagement
                  </Button>
                ) : undefined
              }
            />
          )
        ) : (
          <div className={styles.tableWrap}>
            <table className={styles.table}>
              <caption className={styles.srOnly}>
                Liste des engagements accessibles avec leur mode, statut et phase courante.
              </caption>
              <thead>
                <tr>
                  <th scope="col">Engagement</th>
                  <th scope="col">Mode</th>
                  <th scope="col">Statut</th>
                  <th scope="col">Phase courante</th>
                  <th scope="col" className={styles.actionColumn}>
                    <span className={styles.srOnly}>Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((engagement) => (
                  <tr key={engagement.id}>
                    <td>
                      <Link className={styles.nameLink} to={`/engagements/${engagement.id}`}>
                        {engagement.name}
                      </Link>
                      <span className={styles.id}>{shortId(engagement.id)}</span>
                    </td>
                    <td>
                      <Badge variant="neutral">{MODE_LABELS[engagement.mode]}</Badge>
                    </td>
                    <td>
                      <StatusChip status={engagement.status} />
                    </td>
                    <td className={styles.phase}>{phaseLabel(engagement.current_phase)}</td>
                    <td className={styles.actionColumn}>
                      <Link
                        className={styles.openLink}
                        to={`/engagements/${engagement.id}`}
                        aria-label={`Ouvrir l'engagement ${engagement.name}`}
                      >
                        <ChevronRight size={16} aria-hidden="true" />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {!isPending && !isError && data !== undefined ? (
        <p className={styles.footerCount}>
          {filtered.length} sur {data.length} engagement{data.length > 1 ? "s" : ""}
        </p>
      ) : null}

      <CreateEngagementModal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={(engagement) => navigate(`/engagements/${engagement.id}`)}
      />
    </div>
  );
}
